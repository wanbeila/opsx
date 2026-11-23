// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package schedule runs built-in operations declared by installation
// packages. The operator view is the job name and the next planned time.
// There is no cron field and no way to submit one.
package schedule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Shown is one row the UI lists. Cron is intentionally absent.
type Shown struct {
	Name    string
	NextRun time.Time
}

// Options selects the agent module names that may be dispatched and the
// node that receives the task. Exec runs the built-in; a nil Exec only
// records the task.
type Options struct {
	Modules []string
	NodeID  string
	Exec    func(context.Context, pkgformat.Job) error
}

// Runner stores package jobs and dispatches the ones that are due.
type Runner struct {
	db      *store.Store
	modules map[string]struct{}
	nodeID  string
	exec    func(context.Context, pkgformat.Job) error
}

// New binds a runner to the control-plane store.
func New(st *store.Store, opts Options) *Runner {
	modules := make(map[string]struct{}, len(opts.Modules))
	for _, name := range opts.Modules {
		modules[name] = struct{}{}
	}
	nodeID := opts.NodeID
	if nodeID == "" {
		nodeID = "local"
	}
	return &Runner{db: st, modules: modules, nodeID: nodeID, exec: opts.Exec}
}

// Save replaces the stored package jobs. The next planned time is next.
// An interval shorter than one minute is refused and nothing is written.
func (s *Runner) Save(ctx context.Context, jobs []pkgformat.Job, next time.Time) error {
	for _, job := range jobs {
		if job.Every < time.Minute {
			return errors.New("定时任务间隔不能小于 1 分钟")
		}
		if job.Name == "" || job.Builtin == "" {
			return fmt.Errorf("schedule: job requires name and builtin")
		}
	}
	tx, err := s.db.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_jobs`); err != nil {
		return err
	}
	for _, job := range jobs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO package_jobs (id, name, every_ms, builtin, next_run) VALUES (?, ?, ?, ?, ?)`,
			job.Name, job.Name, job.Every.Milliseconds(), job.Builtin, next.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Apply parses a jobs node and stores it. A cron field returns
// "不提供任意 crontab" and leaves the table unchanged.
func (s *Runner) Apply(ctx context.Context, node yaml.Node, next time.Time) error {
	jobs, err := pkgformat.ParseJobs(node)
	if err != nil {
		return err
	}
	return s.Save(ctx, jobs, next)
}

type storedJob struct {
	name    string
	every   time.Duration
	builtin string
	next    int64
}

// Due dispatches jobs whose planned time is at or before now. A builtin
// that is not in the module set returns 未知模块 and does not insert a
// task. A failed run keeps the following planned time at this slot plus
// the original interval.
func (s *Runner) Due(ctx context.Context, now time.Time) ([]pkgformat.Job, error) {
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT name, every_ms, builtin, next_run FROM package_jobs WHERE next_run <= ? ORDER BY name`,
		now.UnixMilli())
	if err != nil {
		return nil, err
	}
	var due []storedJob
	unknown := false
	for rows.Next() {
		var row storedJob
		var everyMS int64
		if err := rows.Scan(&row.name, &everyMS, &row.builtin, &row.next); err != nil {
			rows.Close()
			return nil, err
		}
		row.every = time.Duration(everyMS) * time.Millisecond
		if _, ok := s.modules[row.builtin]; !ok {
			unknown = true
			continue
		}
		due = append(due, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	out := make([]pkgformat.Job, 0, len(due))
	var execErr error
	for _, row := range due {
		job := pkgformat.Job{Name: row.name, Every: row.every, Builtin: row.builtin}
		if err := s.dispatch(ctx, job, row.next, now); err != nil && execErr == nil {
			execErr = err
		}
		next := row.next + row.every.Milliseconds()
		if _, err := s.db.DB().ExecContext(ctx, `UPDATE package_jobs SET next_run = ? WHERE name = ?`, next, row.name); err != nil {
			return out, err
		}
		out = append(out, job)
	}
	if unknown {
		return out, errors.New("未知模块")
	}
	return out, execErr
}

func (s *Runner) dispatch(ctx context.Context, job pkgformat.Job, planned int64, now time.Time) error {
	spec, err := json.Marshal([]struct {
		ID     string `json:"id"`
		Module string `json:"module"`
	}{{ID: job.Name, Module: job.Builtin}})
	if err != nil {
		return err
	}
	task := store.Task{
		ID:        fmt.Sprintf("%s-%d", job.Name, planned),
		NodeID:    s.nodeID,
		Instance:  job.Name,
		Status:    store.TaskStatusPending,
		Spec:      spec,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.db.CreateTask(ctx, task); err != nil {
		return err
	}
	if s.exec == nil {
		return nil
	}
	if err := s.exec(ctx, job); err != nil {
		if updateErr := s.db.UpdateTaskStatus(ctx, task.ID, store.TaskStatusFailed, now); updateErr != nil {
			return updateErr
		}
		return err
	}
	return nil
}

// Shown lists every stored package job and its next planned time.
func (s *Runner) Shown(ctx context.Context) ([]Shown, error) {
	rows, err := s.db.DB().QueryContext(ctx, `SELECT name, next_run FROM package_jobs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Shown
	for rows.Next() {
		var name string
		var next int64
		if err := rows.Scan(&name, &next); err != nil {
			return nil, err
		}
		out = append(out, Shown{Name: name, NextRun: time.UnixMilli(next).UTC()})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
