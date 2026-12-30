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

// Package task implements the control-plane task orchestration service:
// task creation with per-instance locking, dispatch over live agent
// sessions, event ingestion with deduplication, and cancellation.
//
// The package deliberately does not import internal/server: sessions are
// abstracted behind AgentSession/SessionLookup so that internal/server can
// import this package when wiring the service (avoiding an import cycle).
package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Task event types that drive status transitions (spec 02 section 5).
// Other event types (step_started, log, step_succeeded, step_failed) are
// stored but do not change the task status.
const (
	EventTaskStarted   = "task_started"
	EventTaskSucceeded = "task_succeeded"
	EventTaskFailed    = "task_failed"
	EventTaskCancelled = "task_cancelled"
)

// ErrForeignNode is returned by IngestEvents when a reported event belongs
// to a task of another node (or to an unknown task). The whole batch is
// rejected so a misbehaving agent cannot inject events by mixing them.
var ErrForeignNode = errors.New("task does not belong to reporting node")

// AgentSession is a live agent connection exposing the agent gRPC client.
// internal/server adapts its Session to this interface when wiring the
// service.
type AgentSession interface {
	AgentClient() agentv1.AgentServiceClient
}

// SessionLookup finds the live session of a node, if any.
type SessionLookup interface {
	Session(nodeID string) (AgentSession, bool)
}

// Service orchestrates tasks on the control plane.
type Service struct {
	store              *store.Store
	sessions           SessionLookup
	log                *slog.Logger
	reconcileWindow    time.Duration
	clockSkewThreshold time.Duration

	// secretsMu guards taskSecrets, the known secret plaintexts of
	// in-flight tasks used to mask event messages (spec 04 section 8).
	// Entries are registered before dispatch (CreateWithPreflightSecrets)
	// and removed once a task reaches a terminal status.
	secretsMu   sync.Mutex
	taskSecrets map[string][]string

	localCancels sync.Map // task ID -> context.CancelFunc
}

// NewService creates a task service. A nil logger falls back to
// slog.Default(); options (see reconcile.go and preflight.go) tune
// reconnect and preflight behavior.
func NewService(st *store.Store, sessions SessionLookup, logger *slog.Logger, opts ...Option) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Service{
		store:              st,
		sessions:           sessions,
		log:                logger,
		reconcileWindow:    DefaultReconcileWindow,
		clockSkewThreshold: DefaultClockSkewThreshold,
		taskSecrets:        make(map[string][]string),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Create persists a new pending task for the node and, when the node is
// online, dispatches it to the agent in the background. The task ID is a
// UUIDv7; Spec is the JSON-serialized step list. CreateTask enforces the
// (node_id, instance) lock and returns store.ErrTaskLocked on conflict.
// An offline node leaves the task pending for later dispatch.
func (s *Service) Create(ctx context.Context, nodeID, instance string, steps []*agentv1.Step) (store.Task, error) {
	t, err := s.createRecord(ctx, nodeID, instance, steps)
	if err != nil {
		return store.Task{}, err
	}
	s.dispatchPending(t)
	return t, nil
}

// CreateLifecycle persists the operation and its exact deployment node
// before the Agent can report a result.
func (s *Service) CreateLifecycle(ctx context.Context, node store.DeploymentNode, instance, action string, steps []*agentv1.Step) (store.Task, error) {
	switch action {
	case "start", "stop", "restart", "uninstall":
	default:
		return store.Task{}, fmt.Errorf("task: unsupported lifecycle action %q", action)
	}
	t, err := newPendingTask(node.NodeID, instance, steps)
	if err != nil {
		return store.Task{}, err
	}
	t.DeploymentID = node.DeploymentID
	t.LifecycleAction = action
	if err := s.store.CreateLifecycleTask(ctx, t, node); err != nil {
		return store.Task{}, err
	}
	s.dispatchPending(t)
	return t, nil
}

func (s *Service) dispatchPending(t store.Task) {
	if sess, ok := s.sessions.Session(t.NodeID); ok {
		go s.dispatch(t, sess)
	}
}

// createRecord persists a new pending task without dispatching it.
func (s *Service) createRecord(ctx context.Context, nodeID, instance string, steps []*agentv1.Step) (store.Task, error) {
	t, err := newPendingTask(nodeID, instance, steps)
	if err != nil {
		return store.Task{}, err
	}
	if err := s.store.CreateTask(ctx, t); err != nil {
		return store.Task{}, err
	}
	return t, nil
}

func newPendingTask(nodeID, instance string, steps []*agentv1.Step) (store.Task, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return store.Task{}, fmt.Errorf("task: generate task id: %w", err)
	}
	spec, err := json.Marshal(steps)
	if err != nil {
		return store.Task{}, fmt.Errorf("task: marshal steps: %w", err)
	}
	now := time.Now()
	return store.Task{
		ID: u.String(), NodeID: nodeID, Instance: instance, Status: store.TaskStatusPending,
		Spec: spec, CreatedAt: now, UpdatedAt: now,
	}, nil
}

// dispatch streams RunTask events from the agent into the store. It runs
// in its own goroutine with a background context so the stream outlives
// the creating request. Terminal status is set by the terminal event via
// IngestEvents; a stream error (or EOF without a terminal event) leaves
// the status untouched so reconnect reconciliation can settle it later.
func (s *Service) dispatch(t store.Task, sess AgentSession) {
	ctx := context.Background()
	var spec agentv1.TaskSpec
	if err := json.Unmarshal(t.Spec, &spec.Steps); err != nil {
		// A corrupt spec can never run; retrying would not help.
		s.log.Error("task: decode spec failed", "task_id", t.ID, "err", err)
		if err := s.store.UpdateTaskStatus(ctx, t.ID, store.TaskStatusFailed, time.Now()); err != nil {
			s.log.Error("task: mark failed", "task_id", t.ID, "err", err)
		}
		return
	}
	spec.TaskId = t.ID
	spec.Instance = t.Instance

	ready, err := s.store.TaskReadyForDispatch(ctx, t.ID)
	if err != nil {
		s.log.Error("task: check dispatch", "task_id", t.ID, "err", err)
		return
	}
	if !ready {
		return
	}
	stream, err := sess.AgentClient().RunTask(ctx, &spec)
	if err != nil {
		// The node may have gone offline between lookup and call; leave
		// the task pending for dispatch on the next session.
		s.log.Warn("task: dispatch failed", "task_id", t.ID, "node_id", t.NodeID, "err", err)
		return
	}
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			return
		}
		if err != nil {
			s.log.Warn("task: event stream ended", "task_id", t.ID, "node_id", t.NodeID, "err", err)
			return
		}
		if err := s.IngestEvents(t.NodeID, []*agentv1.TaskEvent{ev}); err != nil {
			s.log.Error("task: ingest event", "task_id", t.ID, "node_id", t.NodeID, "seq", ev.GetSeq(), "err", err)
		}
	}
}

// IngestEvents stores events reported by a node and applies the status
// transitions they imply: task_started → running, task_succeeded/failed/
// cancelled → the matching terminal status. Every event's task must belong
// to nodeID; a foreign or unknown task rejects the whole batch with
// ErrForeignNode (or store.ErrNotFound). Events are deduplicated on
// (task_id, seq) by the store, and tasks already in a terminal status keep
// it, so replayed events cannot resurrect finished tasks.
func (s *Service) IngestEvents(nodeID string, evs []*agentv1.TaskEvent) error {
	if len(evs) == 0 {
		return nil
	}
	ctx := context.Background()

	// Verify ownership of every event before writing anything.
	tasks := make(map[string]store.Task)
	records := make([]store.TaskEventRecord, 0, len(evs))
	for _, ev := range evs {
		taskID := ev.GetTaskId()
		t, ok := tasks[taskID]
		if !ok {
			var err error
			t, err = s.store.GetTask(ctx, taskID)
			if err != nil {
				return fmt.Errorf("task: ingest events: %w", err)
			}
			tasks[taskID] = t
			if isTerminal(t.Status) {
				// A replayed terminal event: drop any lingering secrets.
				s.clearTaskSecrets(taskID)
			}
		}
		if t.NodeID != nodeID {
			return fmt.Errorf("%w: task %s belongs to node %s, not %s", ErrForeignNode, taskID, t.NodeID, nodeID)
		}
		rec := eventRecord(ev)
		// Mask known secret plaintexts out of the message before it is
		// persisted (spec 04 section 8: 日志打码).
		rec.Message = s.maskMessage(taskID, rec.Message)
		records = append(records, rec)
	}
	inserted, err := s.store.AppendTaskEvents(ctx, records)
	if err != nil {
		return fmt.Errorf("task: ingest events: %w", err)
	}

	// Apply status transitions in event order, skipping tasks that
	// already reached a terminal status.
	for _, ev := range evs {
		status, ok := statusForEvent(ev.GetType())
		if !ok {
			continue
		}
		t := tasks[ev.GetTaskId()]
		if isTerminal(t.Status) {
			continue
		}
		// A conflicting duplicate cannot drive a transition. An identical
		// replay can retry a status transaction that previously failed.
		if inserted < len(records) {
			stored, err := s.store.TaskEventType(ctx, t.ID, ev.GetSeq())
			if err != nil {
				return fmt.Errorf("task: verify replay: %w", err)
			}
			if stored != ev.GetType() {
				continue
			}
		}
		if err := s.store.UpdateTaskStatus(ctx, t.ID, status, time.Now()); err != nil {
			return fmt.Errorf("task: update status: %w", err)
		}
		t.Status = status
		tasks[t.ID] = t
		if isTerminal(status) {
			// The task is finished: bound the in-memory plaintext lifetime.
			s.clearTaskSecrets(t.ID)
			if t.Instance != "" && t.LifecycleAction == "" {
				depStatus := store.DeploymentNodeStatusFailed
				if status == store.TaskStatusSucceeded {
					depStatus = store.DeploymentNodeStatusRunning
				}
				_ = s.store.UpdateDeploymentNodeStatusIfDeploying(ctx, t.Instance, t.NodeID, depStatus, time.Now())
			}
		}
	}
	return nil
}

// RegisterLocalCancel lets a control-plane worker stop its operation before
// it releases the instance lock. Register before publishing the task row.
func (s *Service) RegisterLocalCancel(id string, cancel context.CancelFunc) func() {
	s.localCancels.Store(id, cancel)
	return func() { s.localCancels.Delete(id) }
}

// RunningLocally remains true while a cancelled worker is shutting down.
func (s *Service) RunningLocally(id string) bool {
	_, ok := s.localCancels.Load(id)
	return ok
}

// Cancel cancels a task. When the node is online the agent is asked to
// cancel via CancelTask and the task's task_cancelled event sets the final
// status; when offline the status is set to cancelled directly (the agent
// may still finish, but idempotency keys protect re-execution). Cancelling
// an already terminal task is a no-op.
func (s *Service) Cancel(ctx context.Context, taskID string) error {
	if cancel, ok := s.localCancels.Load(taskID); ok {
		cancel.(context.CancelFunc)()
		return nil
	}
	t, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	if isTerminal(t.Status) {
		return nil
	}
	if sess, ok := s.sessions.Session(t.NodeID); ok {
		if _, err := sess.AgentClient().CancelTask(ctx, &agentv1.CancelRequest{TaskId: taskID}); err != nil {
			return fmt.Errorf("task: cancel on node %s: %w", t.NodeID, err)
		}
		return nil
	}
	return s.store.UpdateTaskStatus(ctx, taskID, store.TaskStatusCancelled, time.Now())
}

// Get returns the task and its events in ascending seq order.
func (s *Service) Get(ctx context.Context, id string) (store.Task, []store.TaskEventRecord, error) {
	t, err := s.store.GetTask(ctx, id)
	if err != nil {
		return store.Task{}, nil, err
	}
	evs, err := s.store.TaskEvents(ctx, id)
	if err != nil {
		return store.Task{}, nil, err
	}
	return t, evs, nil
}

// List returns tasks filtered by node and/or status; empty values do not
// filter.
func (s *Service) List(ctx context.Context, nodeID, status string) ([]store.Task, error) {
	return s.store.ListTasks(ctx, nodeID, status)
}

// eventRecord converts a wire event to its storage representation. A zero
// timestamp (unset by the agent) falls back to the receive time.
func eventRecord(ev *agentv1.TaskEvent) store.TaskEventRecord {
	ts := ev.GetTimestamp()
	timestamp := time.Now()
	if ts > 0 {
		timestamp = time.UnixMilli(ts)
	}
	return store.TaskEventRecord{
		TaskID:    ev.GetTaskId(),
		StepID:    ev.GetStepId(),
		Seq:       ev.GetSeq(),
		Type:      ev.GetType(),
		Timestamp: timestamp,
		Message:   ev.GetMessage(),
		ExitCode:  ev.GetExitCode(),
		Result:    ev.GetResult(),
	}
}

// statusForEvent maps a status-driving event type to its task status.
func statusForEvent(eventType string) (string, bool) {
	switch eventType {
	case EventTaskStarted:
		return store.TaskStatusRunning, true
	case EventTaskSucceeded:
		return store.TaskStatusSucceeded, true
	case EventTaskFailed:
		return store.TaskStatusFailed, true
	case EventTaskCancelled:
		return store.TaskStatusCancelled, true
	default:
		return "", false
	}
}

// isTerminal reports whether a task status is final. unknown is not
// terminal: late events may still resolve it.
func isTerminal(status string) bool {
	switch status {
	case store.TaskStatusSucceeded, store.TaskStatusFailed, store.TaskStatusCancelled:
		return true
	default:
		return false
	}
}
