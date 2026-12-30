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

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrTaskLocked is returned when creating a task while another
// pending/running task already holds the (node_id, instance) lock.
var ErrTaskLocked = errors.New("instance already has an active task")

// Task status values (spec 02 section 5).
const (
	TaskStatusPending   = "pending"
	TaskStatusRunning   = "running"
	TaskStatusSucceeded = "succeeded"
	TaskStatusFailed    = "failed"
	TaskStatusCancelled = "cancelled"
	TaskStatusUnknown   = "unknown"
)

// Task is a unit of work dispatched to an agent. At most one
// pending/running task may exist per (NodeID, Instance); an empty
// Instance locks the whole node.
type Task struct {
	ID              string
	NodeID          string
	DeploymentID    string // Fixed source for lifecycle, backup and restore tasks.
	LifecycleAction string
	Instance        string
	Status          string
	Spec            []byte // JSON-serialized step list
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TaskEventRecord is one event reported by an agent for a task. Seq is
// monotonic from 1 within a task; (TaskID, Seq) is the deduplication key.
type TaskEventRecord struct {
	TaskID    string
	StepID    string // empty for task-level events
	Seq       int64
	Type      string
	Timestamp time.Time
	Message   string
	ExitCode  int32
	Result    []byte // JSON step result, used for idempotent replay
}

// taskColumns is the canonical column list used by task queries; it must
// stay in sync with scanTask.
const taskColumns = `id, node_id, deployment_id, lifecycle_action, instance, status, spec, created_at, updated_at`

// taskEventColumns is the canonical column list used by task event
// queries; it must stay in sync with scanTaskEvent.
const taskEventColumns = `task_id, seq, step_id, type, timestamp, message, exit_code, result`

// CreateTask inserts a new task after checking the instance lock inside
// the same transaction: if a pending/running task already exists for the
// same (node_id, instance), it returns ErrTaskLocked. An empty instance
// means a node-level lock: it conflicts with every active task on the
// node, and an active node-level task blocks every new task on the node.
// An empty Status defaults to pending.
func (s *Store) CreateTask(ctx context.Context, t Task) error {
	if t.LifecycleAction != "" {
		return errors.New("store: lifecycle task requires a deployment node snapshot")
	}
	return s.createTask(ctx, t, nil)
}

// CreateLifecycleTask binds the task only if the node used to build its
// steps is still current. A stale snapshot rolls back the task insert.
func (s *Store) CreateLifecycleTask(ctx context.Context, t Task, node DeploymentNode) error {
	if t.LifecycleAction == "" || t.DeploymentID != node.DeploymentID || t.NodeID != node.NodeID {
		return errors.New("store: lifecycle task does not match deployment node")
	}
	return s.createTask(ctx, t, &node)
}

func (s *Store) createTask(ctx context.Context, t Task, node *DeploymentNode) error {
	if t.Status == "" {
		t.Status = TaskStatusPending
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create task %q: %w", t.ID, err)
	}
	defer tx.Rollback()

	// PostgreSQL can run concurrent transactions on different connections.
	// Serialize check-and-insert per node, including node-wide requests.
	// SQLite already uses a single connection.
	if _, pg := s.db.Driver().(pgDialectDriver); pg {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "opsx-task:"+t.NodeID); err != nil {
			return fmt.Errorf("store: lock task node %q: %w", t.NodeID, err)
		}
	}

	var active int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM tasks
		 WHERE node_id = ? AND status IN (?, ?)
		   AND (? = '' OR instance = '' OR instance = ?)`,
		t.NodeID, TaskStatusPending, TaskStatusRunning, t.Instance, t.Instance).Scan(&active); err != nil {
		return fmt.Errorf("store: create task %q: %w", t.ID, err)
	}
	if active > 0 {
		return ErrTaskLocked
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tasks (`+taskColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.NodeID, t.DeploymentID, t.LifecycleAction, t.Instance, t.Status, t.Spec, t.CreatedAt.UnixMilli(), t.UpdatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("store: create task %q: %w", t.ID, err)
	}
	if node != nil {
		res, err := tx.ExecContext(ctx, `UPDATE deployment_nodes SET lifecycle_task_id = ?
			WHERE deployment_id = ? AND node_id = ? AND updated_at = ? AND lifecycle_task_id = ?
			AND EXISTS (SELECT 1 FROM deployments WHERE id = ? AND name = ?)`,
			t.ID, t.DeploymentID, t.NodeID, node.UpdatedAt.UnixMilli(), node.LifecycleTaskID, t.DeploymentID, t.Instance)
		if err := checkUpdated(res, err, "bind lifecycle task", t.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create task %q: %w", t.ID, err)
	}
	return nil
}

// GetTask returns the task with the given id, or ErrNotFound.
func (s *Store) GetTask(ctx context.Context, id string) (Task, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+taskColumns+` FROM tasks WHERE id = ?`, id)
	t, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	if err != nil {
		return Task{}, fmt.Errorf("store: get task %q: %w", id, err)
	}
	return t, nil
}

// ListTasks returns tasks ordered newest first (ties broken by id).
// Empty nodeID or status values do not filter.
func (s *Store) ListTasks(ctx context.Context, nodeID, status string) ([]Task, error) {
	query := `SELECT ` + taskColumns + ` FROM tasks WHERE 1 = 1`
	args := make([]any, 0, 2)
	if nodeID != "" {
		query += ` AND node_id = ?`
		args = append(args, nodeID)
	}
	if status != "" {
		query += ` AND status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list tasks: %w", err)
	}
	defer rows.Close()
	tasks := make([]Task, 0)
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list tasks: %w", err)
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list tasks: %w", err)
	}
	return tasks, nil
}

// UpdateTaskStatus sets the task status and refreshes updated_at. It
// returns ErrNotFound when no task has the given id.
func (s *Store) UpdateTaskStatus(ctx context.Context, id, status string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Serialize competing results on the task row. Late terminal events can
	// resolve unknown, but a replayed task_started must not reacquire the lock.
	var deploymentID, nodeID, action, current string
	query := `SELECT deployment_id, node_id, lifecycle_action, status FROM tasks WHERE id = ?`
	if _, pg := s.db.Driver().(pgDialectDriver); pg {
		query += " FOR UPDATE"
	}
	err = tx.QueryRowContext(ctx, query, id).Scan(&deploymentID, &nodeID, &action, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: read task status %q: %w", id, err)
	}
	if action != "" {
		switch current {
		case TaskStatusSucceeded, TaskStatusFailed, TaskStatusCancelled:
			return nil
		case TaskStatusUnknown:
			if status == TaskStatusRunning {
				return nil
			}
		}
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?`,
		status, now.UnixMilli(), id)
	if err := checkUpdated(res, err, "update task status", id); err != nil {
		return err
	}
	if action != "" && status == TaskStatusSucceeded {
		node := DeploymentNode{DeploymentID: deploymentID, NodeID: nodeID, LifecycleTaskID: id}
		if _, _, err := s.applyLifecycleSuccess(ctx, tx, node, action, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TaskReadyForDispatch rechecks the pending task and its original target in
// one read. A failed read leaves the task pending for the next reconnect.
func (s *Store) TaskReadyForDispatch(ctx context.Context, id string) (bool, error) {
	var status string
	var valid bool
	err := s.db.QueryRowContext(ctx, `SELECT status, lifecycle_action = '' OR EXISTS (
		SELECT 1 FROM deployment_nodes dn JOIN deployments d ON d.id = dn.deployment_id
		WHERE dn.deployment_id = tasks.deployment_id AND dn.node_id = tasks.node_id AND dn.lifecycle_task_id = tasks.id
	) FROM tasks WHERE id = ?`, id).Scan(&status, &valid)
	if err != nil || status != TaskStatusPending {
		return false, err
	}
	if !valid {
		_, err := s.db.ExecContext(ctx, `UPDATE tasks SET status = ?, updated_at = ? WHERE id = ? AND status = ?`,
			TaskStatusCancelled, time.Now().UnixMilli(), id, TaskStatusPending)
		return false, err
	}
	return true, nil
}

// AppendTaskEvents inserts events, ignoring duplicates on the
// (task_id, seq) primary key, and returns the number of rows actually
// inserted. All inserts happen in one transaction.
func (s *Store) AppendTaskEvents(ctx context.Context, evs []TaskEventRecord) (int, error) {
	if len(evs) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: append task events: %w", err)
	}
	defer tx.Rollback()
	inserted := 0
	for _, ev := range evs {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO task_events (`+taskEventColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			ev.TaskID, ev.Seq, ev.StepID, ev.Type, ev.Timestamp.UnixMilli(), ev.Message, ev.ExitCode, ev.Result)
		if err != nil {
			return 0, fmt.Errorf("store: append task event %q seq %d: %w", ev.TaskID, ev.Seq, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("store: append task event %q seq %d: %w", ev.TaskID, ev.Seq, err)
		}
		inserted += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: append task events: %w", err)
	}
	return inserted, nil
}

// TaskEventType returns the event type that won deduplication for this sequence.
func (s *Store) TaskEventType(ctx context.Context, taskID string, seq int64) (string, error) {
	var typ string
	err := s.db.QueryRowContext(ctx, `SELECT type FROM task_events WHERE task_id = ? AND seq = ?`, taskID, seq).Scan(&typ)
	return typ, err
}

// RedactTaskEventResults replaces the JSON result of every step_succeeded
// event for a task. Drift checks use it to drop file bodies after the
// control plane has copied them into drift records.
func (s *Store) RedactTaskEventResults(ctx context.Context, taskID string, result []byte) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE task_events SET result = ? WHERE task_id = ? AND type = 'step_succeeded'`,
		result, taskID); err != nil {
		return fmt.Errorf("store: redact task %q results: %w", taskID, err)
	}
	return nil
}

// TaskEvents returns the events of a task in ascending seq order.
func (s *Store) TaskEvents(ctx context.Context, taskID string) ([]TaskEventRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+taskEventColumns+` FROM task_events WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		return nil, fmt.Errorf("store: task events %q: %w", taskID, err)
	}
	defer rows.Close()
	evs := make([]TaskEventRecord, 0)
	for rows.Next() {
		ev, err := scanTaskEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("store: task events %q: %w", taskID, err)
		}
		evs = append(evs, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: task events %q: %w", taskID, err)
	}
	return evs, nil
}

// ActiveTasksByNode returns the pending/running tasks of a node, oldest
// first (ties broken by id).
func (s *Store) ActiveTasksByNode(ctx context.Context, nodeID string) ([]Task, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+taskColumns+` FROM tasks
		 WHERE node_id = ? AND status IN (?, ?) ORDER BY created_at, id`,
		nodeID, TaskStatusPending, TaskStatusRunning)
	if err != nil {
		return nil, fmt.Errorf("store: active tasks by node %q: %w", nodeID, err)
	}
	defer rows.Close()
	tasks := make([]Task, 0)
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, fmt.Errorf("store: active tasks by node %q: %w", nodeID, err)
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: active tasks by node %q: %w", nodeID, err)
	}
	return tasks, nil
}

// RecoverOrphanSSHTasks reconciles in-flight SSH-node tasks and deploying
// deployment_nodes rows left behind by an unclean control-plane restart.
// Unlike resident Agent nodes (which reconcile via reconnect), SSH tasks run
// solely inside the control-plane process and can never finish after a restart.
func (s *Store) RecoverOrphanSSHTasks(ctx context.Context, now time.Time) (int, int, error) {
	return s.RecoverOrphanSSHTasksExcept(ctx, now, nil)
}

// RecoverOrphanSSHTasksExcept leaves workers still owned by this process
// alone, even if the same process regains the lease during cancellation.
// live runs inside a transaction and must not query the store.
func (s *Store) RecoverOrphanSSHTasksExcept(ctx context.Context, now time.Time, live func(string) bool) (int, int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("store: recover orphan ssh tasks: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT t.id FROM tasks t
		 JOIN nodes n ON n.id = t.node_id
		 WHERE n.access_mode = ? AND t.status IN (?, ?)`,
		AccessModeSSH, TaskStatusPending, TaskStatusRunning)
	if err != nil {
		return 0, 0, fmt.Errorf("store: query orphan ssh tasks: %w", err)
	}
	var taskIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, fmt.Errorf("store: scan orphan ssh task: %w", err)
		}
		if live == nil || !live(id) {
			taskIDs = append(taskIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, fmt.Errorf("store: iterate orphan ssh tasks: %w", err)
	}
	rows.Close()

	nowMs := now.UnixMilli()
	recovered := 0
	for _, id := range taskIDs {
		// A local worker can finish between the query and the liveness check.
		res, err := tx.ExecContext(ctx,
			`UPDATE tasks SET status = ?, updated_at = ? WHERE id = ? AND status IN (?, ?)`,
			TaskStatusFailed, nowMs, id, TaskStatusPending, TaskStatusRunning)
		if err != nil {
			return 0, 0, fmt.Errorf("store: mark orphan task %q failed: %w", id, err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return 0, 0, err
		} else if n == 0 {
			continue
		}
		recovered++
		var maxSeq int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM task_events WHERE task_id = ?`, id).Scan(&maxSeq); err != nil {
			return 0, 0, fmt.Errorf("store: max seq for orphan task %q: %w", id, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO task_events (`+taskEventColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			id, maxSeq+1, "", "task_failed", nowMs, "控制面重启，SSH 任务已中断", 1, nil); err != nil {
			return 0, 0, fmt.Errorf("store: append orphan task event %q: %w", id, err)
		}
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE deployment_nodes SET status = ?, updated_at = CASE WHEN updated_at >= ? THEN updated_at + 1 ELSE ? END
		 WHERE status = ? AND node_id IN (SELECT id FROM nodes WHERE access_mode = ?)
		   AND NOT EXISTS (SELECT 1 FROM tasks t JOIN deployments d ON d.name = t.instance
		         WHERE d.id = deployment_nodes.deployment_id AND t.node_id = deployment_nodes.node_id
		           AND t.status IN (?, ?))`,
		DeploymentNodeStatusFailed, nowMs, nowMs, DeploymentNodeStatusDeploying, AccessModeSSH, TaskStatusPending, TaskStatusRunning)
	if err != nil {
		return 0, 0, fmt.Errorf("store: recover orphan ssh deployments: %w", err)
	}
	depCount, _ := res.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit orphan ssh recovery: %w", err)
	}
	return recovered, int(depCount), nil
}

// scanTask decodes one tasks row. It accepts both *sql.Row and *sql.Rows.
func scanTask(row interface{ Scan(dest ...any) error }) (Task, error) {
	var t Task
	var createdAt, updatedAt int64
	err := row.Scan(&t.ID, &t.NodeID, &t.DeploymentID, &t.LifecycleAction, &t.Instance, &t.Status, &t.Spec, &createdAt, &updatedAt)
	if err != nil {
		return Task{}, err
	}
	t.CreatedAt = time.UnixMilli(createdAt)
	t.UpdatedAt = time.UnixMilli(updatedAt)
	return t, nil
}

// scanTaskEvent decodes one task_events row. It accepts both *sql.Row and
// *sql.Rows.
func scanTaskEvent(row interface{ Scan(dest ...any) error }) (TaskEventRecord, error) {
	var ev TaskEventRecord
	var timestamp int64
	err := row.Scan(&ev.TaskID, &ev.Seq, &ev.StepID, &ev.Type, &timestamp, &ev.Message, &ev.ExitCode, &ev.Result)
	if err != nil {
		return TaskEventRecord{}, err
	}
	ev.Timestamp = time.UnixMilli(timestamp)
	return ev, nil
}
