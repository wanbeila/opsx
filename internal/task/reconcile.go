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

package task

import (
	"context"
	"encoding/json"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

// DefaultReconcileWindow is how long Reconcile waits for fresh events on
// a running task after a session is (re)established before marking the
// task unknown.
const DefaultReconcileWindow = 10 * time.Second

// Option configures a Service at construction time.
type Option func(*Service)

// WithReconcileWindow overrides DefaultReconcileWindow. Non-positive
// values are ignored.
func WithReconcileWindow(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.reconcileWindow = d
		}
	}
}

// Reconcile settles the node's leftover tasks after a session is
// (re)established: pending tasks are dispatched to the now-online agent,
// and running tasks get a reconciliation window to report fresh events.
// A task still running with no new events when the window closes is
// marked unknown (the agent may have died mid-task). unknown is not
// terminal, so late events can still resolve it.
func (s *Service) Reconcile(ctx context.Context, nodeID string) {
	tasks, err := s.store.ActiveTasksByNode(ctx, nodeID)
	if err != nil {
		s.log.Error("task: reconcile active tasks", "node_id", nodeID, "err", err)
		return
	}
	for _, t := range tasks {
		switch t.Status {
		case store.TaskStatusPending:
			if sess, ok := s.sessions.Session(nodeID); ok {
				go s.dispatch(t, sess)
			}
		case store.TaskStatusRunning:
			s.watchRunning(ctx, t)
		}
	}
}

// watchRunning records the task's newest event seq and waits out the
// reconciliation window in the background before settling the task.
func (s *Service) watchRunning(ctx context.Context, t store.Task) {
	maxSeq, err := s.latestSeq(ctx, t.ID)
	if err != nil {
		s.log.Error("task: reconcile read events", "task_id", t.ID, "err", err)
		return
	}
	go func() {
		timer := time.NewTimer(s.reconcileWindow)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		s.settleRunning(t.ID, maxSeq)
	}()
}

// settleRunning marks a still-running task unknown when no events newer
// than maxSeq arrived during the reconciliation window.
func (s *Service) settleRunning(taskID string, maxSeq int64) {
	ctx := context.Background()
	t, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		s.log.Error("task: reconcile get task", "task_id", taskID, "err", err)
		return
	}
	if t.Status != store.TaskStatusRunning {
		return // fresh events already settled the task
	}
	seq, err := s.latestSeq(ctx, taskID)
	if err != nil {
		s.log.Error("task: reconcile read events", "task_id", taskID, "err", err)
		return
	}
	if seq != maxSeq {
		return // events arrived during the window; keep waiting for the terminal one
	}
	if err := s.store.UpdateTaskStatus(ctx, taskID, store.TaskStatusUnknown, time.Now()); err != nil {
		s.log.Error("task: mark unknown", "task_id", taskID, "err", err)
		return
	}
	s.log.Warn("task: no events during reconcile window, marked unknown",
		"task_id", taskID, "node_id", t.NodeID)
}

// latestSeq returns the highest event seq of a task (0 when it has none).
func (s *Service) latestSeq(ctx context.Context, taskID string) (int64, error) {
	evs, err := s.store.TaskEvents(ctx, taskID)
	if err != nil {
		return 0, err
	}
	if len(evs) == 0 {
		return 0, nil
	}
	return evs[len(evs)-1].Seq, nil
}

// RecordDenial logs and audits a task step the agent refused under its
// local policy.
func (s *Service) RecordDenial(nodeID string, d *agentv1.PolicyDenial) {
	s.log.Warn("task: policy denial reported",
		"node_id", nodeID,
		"task_id", d.GetTaskId(),
		"step_id", d.GetStepId(),
		"module", d.GetModule(),
		"reason", d.GetReason())
	params, _ := json.Marshal(struct {
		Module string `json:"module"`
		Reason string `json:"reason"`
	}{Module: d.GetModule(), Reason: d.GetReason()})
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      "node:" + nodeID,
		Action:     "policy.denial",
		TargetType: "task",
		TargetID:   d.GetTaskId(),
		Params:     string(params),
		Result:     "denied",
	}
	if err := audit.Log(context.Background(), s.store, entry); err != nil {
		s.log.Error("task: audit policy denial", "node_id", nodeID, "task_id", d.GetTaskId(), "err", err)
	}
}
