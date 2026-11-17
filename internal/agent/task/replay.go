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
	"fmt"
	"log/slog"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// restartFailureMessage is the task_failed message appended to tasks
// that were still running when the agent process died.
const restartFailureMessage = "agent 重启，任务中断"

// Replay re-reports task events that were persisted while the control
// plane was unreachable (or before an agent restart). It scans every
// cached task once per call:
//
//  1. A cached running task that is no longer active is process-restart
//     residue: it can never finish, so a task_failed event is appended
//     and persisted before anything is sent. Live tasks (RunTask keeps
//     running across disconnects) are never marked failed.
//  2. Events with seq > AckSeq are sent on a ReportTaskEvents stream,
//     one stream per task.
//  3. The server's Ack advances AckSeq to the highest sent seq; fully
//     acknowledged terminal tasks are removed from the cache.
//
// Unacknowledged events are kept for the next reconnect. Replay returns
// ctx.Err() when the context is cancelled; any other failure aborts the
// scan and is returned wrapped, leaving the remaining tasks for the next
// call. A nil logger falls back to slog.Default().
func Replay(ctx context.Context, client agentv1.ControlServiceClient, exec *Executor, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cached, err := exec.ListCached()
	if err != nil {
		return fmt.Errorf("task: replay scan: %w", err)
	}
	for _, c := range cached {
		if err := ctx.Err(); err != nil {
			return err
		}
		taskID := c.Spec.GetTaskId()
		if c.Status == StatusRunning && !exec.IsActive(taskID) {
			c, err = failResidue(exec, taskID)
			if err != nil {
				return fmt.Errorf("task: replay %s: %w", taskID, err)
			}
			if c.Status == StatusFailed {
				logger.Info("task: restart residue marked failed", "task_id", taskID)
			}
		}
		if err := replayTask(ctx, client, exec, c); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return fmt.Errorf("task: replay %s: %w", taskID, err)
		}
	}
	return nil
}

// replayTask sends one cached task's unacknowledged events on a fresh
// ReportTaskEvents stream. The Ack covers the whole stream, so on
// success AckSeq advances to the highest sent seq and a terminal task's
// cache is removed. Events are only pruned after the Ack; any failure
// keeps them for the next reconnect.
func replayTask(ctx context.Context, client agentv1.ControlServiceClient, exec *Executor, c *CachedTask) error {
	taskID := c.Spec.GetTaskId()
	var pending []*agentv1.TaskEvent
	var maxSeq int64
	for _, ev := range c.Events {
		if ev.GetSeq() > c.AckSeq {
			pending = append(pending, ev)
			maxSeq = ev.GetSeq()
		}
	}
	if len(pending) == 0 {
		// Already fully acknowledged (e.g. the Ack landed but the
		// process died before pruning): terminal caches can go.
		if isTerminalStatus(c.Status) && c.AckSeq >= lastSeq(c) {
			return exec.RemoveCached(taskID)
		}
		return nil
	}

	stream, err := client.ReportTaskEvents(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	for _, ev := range pending {
		if err := stream.Send(ev); err != nil {
			_ = stream.CloseSend()
			return fmt.Errorf("send seq %d: %w", ev.GetSeq(), err)
		}
	}
	if _, err := stream.CloseAndRecv(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err := exec.MarkAcked(taskID, maxSeq); err != nil {
		return fmt.Errorf("mark acked: %w", err)
	}
	if isTerminalStatus(c.Status) {
		return exec.RemoveCached(taskID)
	}
	return nil
}

// failResidue appends a task_failed event to a process-restart residue
// (a cached running task that is no longer active) and persists the
// result. The active re-check and the write share the executor lock, so
// a task that (re)started after the scan is never marked failed and two
// concurrent scans cannot append the event twice. It returns the current
// cached record.
func failResidue(exec *Executor, taskID string) (*CachedTask, error) {
	exec.mu.Lock()
	defer exec.mu.Unlock()
	c, err := exec.loadCachedLocked(taskID)
	if err != nil {
		return nil, err
	}
	if _, ok := exec.active[taskID]; ok || c.Status != StatusRunning {
		return c, nil
	}
	c.Events = append(c.Events, &agentv1.TaskEvent{
		TaskId:    taskID,
		Seq:       int64(len(c.Events)) + 1,
		Type:      EventTaskFailed,
		Message:   restartFailureMessage,
		Timestamp: time.Now().UnixMilli(),
	})
	c.Status = StatusFailed
	if err := exec.persistLocked(c); err != nil {
		return nil, fmt.Errorf("persist restart failure: %w", err)
	}
	return c, nil
}

// isTerminalStatus reports whether status is a final task state.
func isTerminalStatus(status string) bool {
	switch status {
	case StatusSucceeded, StatusFailed, StatusCancelled:
		return true
	default:
		return false
	}
}

// lastSeq returns the highest event seq of c, or 0 when it has none.
func lastSeq(c *CachedTask) int64 {
	if len(c.Events) == 0 {
		return 0
	}
	return c.Events[len(c.Events)-1].GetSeq()
}
