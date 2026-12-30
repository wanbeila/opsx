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

package instancebackup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Use one budget for the whole operation, including the protective dump.
// An earlier caller deadline always takes precedence.
func (s *Service) taskContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.dueTimeout)
}

// withInstanceTask owns the deployment lock until all remote work has
// stopped. Restore calls runLocked inside fn for its protective backup.
func (s *Service) withInstanceTask(ctx context.Context, src Source, fn func(context.Context) error) error {
	return s.withTrackedInstanceTask(ctx, src, nil, fn)
}

// Publish the ID to restore auditing only after the task exists, even when
// the locked source or change checks fail before fn can run.
func (s *Service) withTrackedInstanceTask(ctx context.Context, src Source, taskID *string, fn func(context.Context) error) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.leaderContext != nil {
		term := s.leaderContext()
		if term == nil || term.Err() != nil {
			return context.Canceled
		}
		stop := context.AfterFunc(term, cancel)
		defer stop()
	}

	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	if s.registerCancel != nil {
		unregister := s.registerCancel(id.String(), cancel)
		defer unregister()
	}
	// SSH deploy uses the deployment name, i.e. the final component
	// of the validated release directory. No directory locks the node.
	instance := ""
	if src.ReleaseDir != "" {
		instance = path.Base(src.ReleaseDir)
	}
	now := time.Now()
	t := store.Task{ID: id.String(), NodeID: src.NodeID, DeploymentID: src.DeploymentID, Instance: instance, Status: store.TaskStatusRunning,
		Spec: []byte("[]"), CreatedAt: now, UpdatedAt: now}
	if err := s.st.CreateTask(ctx, t); err != nil {
		return err
	}
	if taskID != nil {
		*taskID = t.ID
	}
	status := store.TaskStatusFailed
	defer func() {
		if ctx.Err() != nil {
			status = store.TaskStatusCancelled
			if !errors.Is(err, ctx.Err()) {
				err = errors.Join(err, ctx.Err())
			}
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if releaseErr := s.st.UpdateTaskStatus(cleanup, t.ID, status, time.Now()); releaseErr != nil {
			err = errors.Join(err, releaseErr)
		}
	}()

	current, err := s.resolveSource(ctx, src.DeploymentID)
	if err != nil {
		return err
	}
	if current != src {
		return errors.New("备份来源已变更，请重试")
	}
	ctx = change.WithEnvironment(ctx, src.Environment)
	if err := change.CheckOverride(ctx, s.st, time.Now()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(ctx); err != nil {
		return err
	}
	status = store.TaskStatusSucceeded
	return nil
}

// SchedulerPaused reports whether maintenance mode has disabled scheduling and pruning.
func (s *Service) SchedulerPaused() bool { return s.pauseInstanceBackups }

// RunDue skips standbys and reports each attempted schedule independently.
func (s *Service) RunDue(ctx context.Context, now time.Time) error {
	if s.pauseInstanceBackups {
		return nil
	}
	if s.leaderContext != nil {
		term := s.leaderContext()
		if term == nil {
			return nil
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(term, cancel)
		defer stop()
	}
	schedules, err := s.ListSchedules(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, sch := range schedules {
		if ctx.Err() != nil {
			return errors.Join(append(errs, ctx.Err())...)
		}
		due, err := s.due(ctx, sch, now)
		var b Backup
		if err == nil {
			if !due {
				continue
			}
			// A blocked dump must not consume the rest of this scheduling pass.
			work, cancel := s.taskContext(ctx)
			b, err = s.runSchedule(work, sch, now, true)
			cancel()
			if err == nil && b.ID == "" {
				continue
			}
		}
		err = errors.Join(err, s.auditScheduled(ctx, sch, b, err))
		if err != nil {
			errs = append(errs, fmt.Errorf("schedule %s node %s: %w", sch.ID, sch.NodeID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) due(ctx context.Context, sch Schedule, now time.Time) (bool, error) {
	kind := KindMetadata
	if s.resolve != nil {
		var err error
		kind, err = s.dataKind(sch.PackageID)
		if err != nil {
			return false, err
		}
	}
	var latest sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(created_at) FROM instance_backups
		WHERE schedule_id=? AND kind=? AND deployment_id=? AND node_id=?
		AND package_id=? AND database_name=? AND source_identity=?`,
		sch.ID, kind, sch.DeploymentID, sch.NodeID, sch.PackageID, sch.Database, sch.SourceIdentity).Scan(&latest)
	return !latest.Valid || now.Sub(time.UnixMilli(latest.Int64)) >= sch.Every, err
}

func (s *Service) auditScheduled(ctx context.Context, sch Schedule, b Backup, failure error) error {
	result := "success"
	params := map[string]string{"node_id": sch.NodeID, "deployment_id": sch.DeploymentID, "backup_id": b.ID}
	if failure != nil {
		result = "failed"
		params["reason"] = failure.Error()
	}
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return audit.Log(ctx, s.st, audit.Entry{Timestamp: time.Now(), Actor: "scheduler",
		Action: "instancebackup.scheduled", TargetType: "backup_schedule", TargetID: sch.ID,
		Params: string(body), Result: result})
}
