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
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// Task event types, mirroring the TaskEvent.type comment in agent.proto.
const (
	EventTaskStarted   = "task_started"
	EventStepStarted   = "step_started"
	EventLog           = "log"
	EventStepSucceeded = "step_succeeded"
	EventStepFailed    = "step_failed"
	EventTaskSucceeded = "task_succeeded"
	EventTaskFailed    = "task_failed"
	EventTaskCancelled = "task_cancelled"
)

// CachedTask.Status values.
const (
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// ErrTooManyTasks is returned by Run when ActiveCount has reached the
// executor's concurrency limit.
var ErrTooManyTasks = errors.New("task: too many concurrent tasks")

// CachedTask is the durable record of one task, persisted as JSON at
// <stateDir>/tasks/<task_id>.json. Events holds every event emitted by
// the latest run (seq starts at 1 per run); AckSeq is the highest seq
// the control plane has acknowledged, used by the reconnect re-report
// scan. StepResults maps idempotency keys to the result of their last
// successful execution and survives across runs, so re-delivered tasks
// replay succeeded steps instead of executing them again.
type CachedTask struct {
	Spec        *agentv1.TaskSpec          `json:"spec"`
	Status      string                     `json:"status"`
	Events      []*agentv1.TaskEvent       `json:"events"`
	AckSeq      int64                      `json:"ack_seq"`
	StepResults map[string]json.RawMessage `json:"step_results,omitempty"`
}

// StepRunner executes one step without calling Module.Execute. The
// network process installs a runner that only writes the step to the
// execution socket. A nil runner keeps the in-process module call used
// by the execution process and by unit tests.
type StepRunner func(ctx context.Context, taskID string, step *agentv1.Step, emit func(line string)) (json.RawMessage, error)

// Executor runs task specs step by step with local policy checks,
// per-step timeouts, cancellation, idempotent replay and durable event
// persistence. It is safe for concurrent use.
type Executor struct {
	reg           *Registry
	stateDir      string
	maxConcurrent int
	logger        *slog.Logger

	// mu guards active and all cached-task file writes.
	mu     sync.Mutex
	active map[string]*activeTask

	// stepRunner, when set, replaces Module.Execute. Stored atomically
	// so SetStepRunner can race with Run.
	stepRunner atomic.Value // stepRunnerBox
}

type stepRunnerBox struct{ fn StepRunner }

// activeTask is the in-flight state of one Run call.
type activeTask struct {
	cancel context.CancelFunc
	cached *CachedTask
	// emitMu serializes persist+emit per task so a slow emit callback
	// (e.g. a blocked gRPC stream) cannot reorder events or stall other
	// tasks' file writes, Cancel or ActiveCount.
	emitMu sync.Mutex
}

// NewExecutor builds an executor persisting task state under stateDir.
// maxConcurrent bounds simultaneously running tasks; values <= 0 reject
// every Run with ErrTooManyTasks. A nil logger falls back to
// slog.Default().
func NewExecutor(reg *Registry, stateDir string, maxConcurrent int, logger *slog.Logger) *Executor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Executor{
		reg:           reg,
		stateDir:      stateDir,
		maxConcurrent: maxConcurrent,
		logger:        logger,
		active:        make(map[string]*activeTask),
	}
}

// SetStepRunner installs the step body used instead of Module.Execute.
// The network process sets a runner that dispatches to the execution
// socket and does not run the module in this process. Passing nil
// restores in-process execution.
func (e *Executor) SetStepRunner(runner StepRunner) {
	e.stepRunner.Store(stepRunnerBox{fn: runner})
}

func (e *Executor) currentRunner() StepRunner {
	v := e.stepRunner.Load()
	if v == nil {
		return nil
	}
	box, _ := v.(stepRunnerBox)
	return box.fn
}

// Run executes spec's steps in order, emitting events through emit
// (which may be nil). Every event is persisted to the task's cache file
// before it is emitted, so a disconnect never loses events. Steps whose
// idempotency key already succeeded in an earlier run are replayed from
// the stored result without executing. Each step is policy-checked and
// run under Step.TimeoutSeconds (0 uses the module's DefaultTimeout).
//
// Run returns nil on task success. A step failure emits step_failed and
// task_failed and returns the wrapped step error (policy denials wrap
// ErrPolicyDenied). Cancel or parent-context cancellation emits
// task_cancelled and returns an error wrapping context.Canceled.
// ErrTooManyTasks is returned immediately when the concurrency limit is
// reached; re-running a task ID that is still active is also rejected.
func (e *Executor) Run(ctx context.Context, spec *agentv1.TaskSpec, emit func(*agentv1.TaskEvent)) error {
	if spec == nil {
		return errors.New("task: nil spec")
	}
	if _, err := e.taskFile(spec.TaskId); err != nil {
		return err
	}

	e.mu.Lock()
	if len(e.active) >= e.maxConcurrent {
		e.mu.Unlock()
		return ErrTooManyTasks
	}
	if _, ok := e.active[spec.TaskId]; ok {
		e.mu.Unlock()
		return fmt.Errorf("task: %s is already running", spec.TaskId)
	}
	results, err := e.loadStepResultsLocked(spec.TaskId)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	taskCtx, cancel := context.WithCancel(ctx)
	at := &activeTask{
		cancel: cancel,
		cached: &CachedTask{
			Spec:        spec,
			Status:      StatusRunning,
			StepResults: results,
		},
	}
	e.active[spec.TaskId] = at
	e.mu.Unlock()

	defer func() {
		cancel()
		e.mu.Lock()
		delete(e.active, spec.TaskId)
		e.mu.Unlock()
	}()

	if err := e.record(at, &agentv1.TaskEvent{Type: EventTaskStarted}, emit); err != nil {
		return err
	}

	runErr := e.runSteps(taskCtx, at, emit)

	// Terminal state. Cancellation wins over a step error so a Cancel
	// racing with a failing step still reports task_cancelled.
	var terminal *agentv1.TaskEvent
	e.mu.Lock()
	switch {
	case taskCtx.Err() != nil:
		at.cached.Status = StatusCancelled
		terminal = &agentv1.TaskEvent{Type: EventTaskCancelled, Message: taskCtx.Err().Error()}
		runErr = fmt.Errorf("task %s: %w", spec.TaskId, taskCtx.Err())
	case runErr != nil:
		at.cached.Status = StatusFailed
		terminal = &agentv1.TaskEvent{Type: EventTaskFailed, Message: runErr.Error()}
	default:
		at.cached.Status = StatusSucceeded
		terminal = &agentv1.TaskEvent{Type: EventTaskSucceeded}
	}
	e.mu.Unlock()

	if err := e.record(at, terminal, emit); err != nil {
		return err
	}
	return runErr
}

// runSteps executes the steps sequentially, emitting step-level events.
// Terminal task events are left to Run.
func (e *Executor) runSteps(ctx context.Context, at *activeTask, emit func(*agentv1.TaskEvent)) error {
	for _, step := range at.cached.Spec.Steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		if step == nil {
			return errors.New("task: nil step")
		}

		// Idempotent replay: a previously succeeded step with the same
		// key is not executed again; its stored result is re-emitted.
		if key := step.IdempotencyKey; key != "" {
			e.mu.Lock()
			result, ok := at.cached.StepResults[key]
			e.mu.Unlock()
			if ok {
				ev := &agentv1.TaskEvent{
					StepId:  step.Id,
					Type:    EventStepSucceeded,
					Message: "replayed cached result",
					Result:  result,
				}
				if err := e.record(at, ev, emit); err != nil {
					return err
				}
				continue
			}
		}

		if err := e.record(at, &agentv1.TaskEvent{StepId: step.Id, Type: EventStepStarted}, emit); err != nil {
			return err
		}
		if err := e.runStep(ctx, at, step, emit); err != nil {
			return err
		}
	}
	return nil
}

// runStep policy-checks and executes one step, recording its outcome.
func (e *Executor) runStep(ctx context.Context, at *activeTask, step *agentv1.Step, emit func(*agentv1.TaskEvent)) error {
	taskID := at.cached.Spec.TaskId
	mod, err := e.reg.Must(step.Module)
	if err == nil {
		err = e.reg.CheckPolicy(step.Module, step.Args)
	}
	if err == nil {
		timeout := mod.DefaultTimeout()
		if step.TimeoutSeconds > 0 {
			timeout = time.Duration(step.TimeoutSeconds) * time.Second
		}
		stepCtx, cancel := context.WithTimeout(ctx, timeout)
		logFn := func(line string) {
			ev := &agentv1.TaskEvent{StepId: step.Id, Type: EventLog, Message: line}
			if lerr := e.record(at, ev, emit); lerr != nil {
				// Log lines are best effort; a later structural event
				// persist will still fail the task if the disk is broken.
				e.logger.Error("task: persist log event failed",
					"task_id", taskID, "step_id", step.Id, "error", lerr)
			}
		}
		var result json.RawMessage
		if runner := e.currentRunner(); runner != nil {
			// Network process: the step is written to the execution
			// socket. Module.Execute stays in the execution process.
			result, err = runner(stepCtx, taskID, step, logFn)
		} else {
			result, err = mod.Execute(stepCtx, step.Args, logFn)
		}
		cancel()
		if err == nil {
			e.mu.Lock()
			if step.IdempotencyKey != "" {
				at.cached.StepResults[step.IdempotencyKey] = result
			}
			e.mu.Unlock()
			ev := &agentv1.TaskEvent{StepId: step.Id, Type: EventStepSucceeded, Result: result}
			return e.record(at, ev, emit)
		}
	}

	if ctx.Err() != nil {
		// The task was cancelled; Run emits task_cancelled.
		return ctx.Err()
	}
	ev := &agentv1.TaskEvent{StepId: step.Id, Type: EventStepFailed, Message: err.Error()}
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) {
		ev.ExitCode = int32(exit.ExitCode())
	}
	if rerr := e.record(at, ev, emit); rerr != nil {
		return rerr
	}
	return fmt.Errorf("task %s step %s (%s): %w", taskID, step.Id, step.Module, err)
}

// record assigns the event's task ID, seq and timestamp, appends it to
// the cached task, persists the file, and only then emits. The persist
// happens under e.mu; the emit callback runs outside e.mu (but inside
// the per-task emitMu) so a blocked callback cannot stall other tasks.
// Callers must not hold e.mu.
func (e *Executor) record(at *activeTask, ev *agentv1.TaskEvent, emit func(*agentv1.TaskEvent)) error {
	at.emitMu.Lock()
	defer at.emitMu.Unlock()

	e.mu.Lock()
	ev.TaskId = at.cached.Spec.TaskId
	ev.Seq = int64(len(at.cached.Events)) + 1
	ev.Timestamp = time.Now().UnixMilli()
	at.cached.Events = append(at.cached.Events, ev)
	err := e.persistLocked(at.cached)
	e.mu.Unlock()
	if err != nil {
		return fmt.Errorf("task: persist event: %w", err)
	}
	if emit != nil {
		emit(ev)
	}
	return nil
}

// Cancel cancels the running step context of taskID, if any. The task
// terminates with a task_cancelled event and Run returns an error
// wrapping context.Canceled. Cancelling an unknown or finished task is
// a no-op.
func (e *Executor) Cancel(taskID string) {
	e.mu.Lock()
	at := e.active[taskID]
	e.mu.Unlock()
	if at != nil {
		at.cancel()
	}
}

// ActiveCount returns the number of currently running tasks.
func (e *Executor) ActiveCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.active)
}

// IsActive reports whether taskID is currently running. The reconnect
// re-report uses it to tell live tasks from process-restart residue.
func (e *Executor) IsActive(taskID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.active[taskID]
	return ok
}

// LoadCached reads the persisted record of taskID. It returns an error
// wrapping os.ErrNotExist when the task has no cache file.
func (e *Executor) LoadCached(taskID string) (*CachedTask, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.loadCachedLocked(taskID)
}

// ListCached returns every persisted task record, ordered by task ID,
// for the reconnect re-report scan. A missing tasks directory yields an
// empty list.
func (e *Executor) ListCached() ([]*CachedTask, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(e.stateDir, "tasks"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("task: read state dir: %w", err)
	}
	var out []*CachedTask
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		c, err := e.loadCachedLocked(strings.TrimSuffix(name, ".json"))
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// MarkAcked records that the control plane has acknowledged events up
// to seq. AckSeq only ever increases. It works for both finished and
// still-running tasks.
func (e *Executor) MarkAcked(taskID string, seq int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if at, ok := e.active[taskID]; ok {
		if seq <= at.cached.AckSeq {
			return nil
		}
		at.cached.AckSeq = seq
		return e.persistLocked(at.cached)
	}
	c, err := e.loadCachedLocked(taskID)
	if err != nil {
		return err
	}
	if seq <= c.AckSeq {
		return nil
	}
	c.AckSeq = seq
	return e.persistLocked(c)
}

// RemoveCached deletes the task's cache file. Removing a missing file
// is a no-op. A still-running task re-persists its state on the next
// event, so removal only makes sense for terminal tasks.
func (e *Executor) RemoveCached(taskID string) error {
	path, err := e.taskFile(taskID)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("task: remove cached task: %w", err)
	}
	return nil
}

// taskFile validates taskID as a single safe path element and returns
// its cache file path, preventing path traversal via control-plane IDs.
// Both separator styles are rejected on every platform.
func (e *Executor) taskFile(taskID string) (string, error) {
	if taskID == "" || taskID == "." || taskID == ".." ||
		strings.ContainsAny(taskID, `/\`) || filepath.Base(taskID) != taskID {
		return "", fmt.Errorf("task: invalid task id %q", taskID)
	}
	return filepath.Join(e.stateDir, "tasks", taskID+".json"), nil
}

// loadCachedLocked reads and parses a cache file. e.mu must be held.
func (e *Executor) loadCachedLocked(taskID string) (*CachedTask, error) {
	path, err := e.taskFile(taskID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c CachedTask
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("task: parse cached task %s: %w", taskID, err)
	}
	if c.StepResults == nil {
		c.StepResults = make(map[string]json.RawMessage)
	}
	return &c, nil
}

// loadStepResultsLocked loads the idempotency records of a previous run
// of taskID. A missing file means a first run; any other read or parse
// error fails closed so succeeded steps are never blindly re-executed.
// e.mu must be held.
func (e *Executor) loadStepResultsLocked(taskID string) (map[string]json.RawMessage, error) {
	c, err := e.loadCachedLocked(taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]json.RawMessage), nil
		}
		return nil, err
	}
	return c.StepResults, nil
}

// persistLocked atomically writes c as JSON via a temp file and rename,
// so a crash mid-write cannot leave a corrupt cache file. e.mu must be
// held.
func (e *Executor) persistLocked(c *CachedTask) error {
	dir := filepath.Join(e.stateDir, "tasks")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("task: create state dir: %w", err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("task: marshal cached task: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("task: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("task: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("task: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("task: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, c.Spec.TaskId+".json")); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("task: rename temp file: %w", err)
	}
	return nil
}
