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
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// testTask builds a pending task record with the given identity and
// creation time. Times use whole milliseconds because storage precision
// is Unix milliseconds.
func testTask(id, nodeID, instance string, createdAt time.Time) Task {
	return Task{
		ID:        id,
		NodeID:    nodeID,
		Instance:  instance,
		Status:    TaskStatusPending,
		Spec:      []byte(`[{"id":"s1","module":"exec.command"}]`),
		CreatedAt: createdAt,
		UpdatedAt: createdAt,
	}
}

func TestMigrationsCreateTasksTables(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "tasks")
	requireTable(t, s, "task_events")

	cols := tableColumns(t, s, "tasks")
	for _, name := range []string{"id", "node_id", "instance", "status", "spec", "created_at", "updated_at"} {
		require.Contains(t, cols, name, "tasks must have column %s", name)
	}
	require.Equal(t, 1, cols["id"].pk, "id must be the primary key")
	require.Equal(t, "BLOB", cols["spec"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	for _, name := range []string{"node_id", "instance", "status", "created_at", "updated_at"} {
		require.True(t, cols[name].notNull, "tasks.%s must be NOT NULL", name)
	}
	requireIndex(t, s, "idx_tasks_node_status")

	evCols := tableColumns(t, s, "task_events")
	for _, name := range []string{"task_id", "seq", "step_id", "type", "timestamp", "message", "exit_code", "result"} {
		require.Contains(t, evCols, name, "task_events must have column %s", name)
	}
	require.Equal(t, 1, evCols["task_id"].pk, "task_id must be part of the composite primary key")
	require.Equal(t, 2, evCols["seq"].pk, "seq must be part of the composite primary key")
	require.Equal(t, "INTEGER", evCols["timestamp"].typ, "timestamp must store Unix milliseconds")
	require.Equal(t, "BLOB", evCols["result"].typ)
	for _, name := range []string{"task_id", "seq", "step_id", "type", "timestamp", "message", "exit_code"} {
		require.True(t, evCols[name].notNull, "task_events.%s must be NOT NULL", name)
	}
}

func TestCreateTaskLocksPerInstance(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateTask(ctx, testTask("t1", "n1", "app", now)))

	// A second task on the same (node, instance) is locked out.
	err := s.CreateTask(ctx, testTask("t2", "n1", "app", now))
	require.ErrorIs(t, err, ErrTaskLocked)

	// A different instance on the same node is fine.
	require.NoError(t, s.CreateTask(ctx, testTask("t3", "n1", "db", now)))

	// The same instance on a different node is fine.
	require.NoError(t, s.CreateTask(ctx, testTask("t4", "n2", "app", now)))

	// Running tasks hold the lock too.
	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusRunning, now.Add(time.Second)))
	require.ErrorIs(t, s.CreateTask(ctx, testTask("t5", "n1", "app", now)), ErrTaskLocked)

	// Terminal states release the lock.
	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusSucceeded, now.Add(2*time.Second)))
	require.NoError(t, s.CreateTask(ctx, testTask("t6", "n1", "app", now)))

	// A rejected creation must not leave a row behind.
	_, err = s.GetTask(ctx, "t2")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestCreateTaskNodeLevelLock(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	// An empty instance locks the whole node.
	require.NoError(t, s.CreateTask(ctx, testTask("t1", "n1", "", now)))
	require.ErrorIs(t, s.CreateTask(ctx, testTask("t2", "n1", "", now)), ErrTaskLocked)
	require.ErrorIs(t, s.CreateTask(ctx, testTask("t3", "n1", "app", now)), ErrTaskLocked)

	// Other nodes are unaffected.
	require.NoError(t, s.CreateTask(ctx, testTask("t4", "n2", "app", now)))

	// Conversely, any active task on the node blocks a new node-level task.
	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusSucceeded, now.Add(time.Second)))
	require.NoError(t, s.CreateTask(ctx, testTask("t5", "n1", "app", now)))
	require.ErrorIs(t, s.CreateTask(ctx, testTask("t6", "n1", "", now)), ErrTaskLocked)

	// Once the instance task finishes, a node-level task can be created.
	require.NoError(t, s.UpdateTaskStatus(ctx, "t5", TaskStatusFailed, now.Add(2*time.Second)))
	require.NoError(t, s.CreateTask(ctx, testTask("t7", "n1", "", now)))
}

func TestAppendTaskEventsDedup(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateTask(ctx, testTask("t1", "n1", "app", now)))

	evs := []TaskEventRecord{
		{TaskID: "t1", Seq: 1, Type: "task_started", Timestamp: now},
		{TaskID: "t1", StepID: "s1", Seq: 2, Type: "log", Timestamp: now.Add(time.Millisecond), Message: "hello"},
		{TaskID: "t1", StepID: "s1", Seq: 3, Type: "step_succeeded", Timestamp: now.Add(2 * time.Millisecond), Result: []byte(`{"ok":true}`)},
	}
	inserted, err := s.AppendTaskEvents(ctx, evs)
	require.NoError(t, err)
	require.Equal(t, 3, inserted)

	// Replaying the same events inserts nothing.
	inserted, err = s.AppendTaskEvents(ctx, evs)
	require.NoError(t, err)
	require.Equal(t, 0, inserted)

	// A mix of duplicates and new events only inserts the new ones.
	inserted, err = s.AppendTaskEvents(ctx, []TaskEventRecord{
		evs[1], // duplicate seq 2
		{TaskID: "t1", Seq: 4, Type: "task_succeeded", Timestamp: now.Add(3 * time.Millisecond)},
	})
	require.NoError(t, err)
	require.Equal(t, 1, inserted)

	// seq is scoped per task: the same seq on another task is a new event.
	require.NoError(t, s.CreateTask(ctx, testTask("t2", "n1", "db", now)))
	inserted, err = s.AppendTaskEvents(ctx, []TaskEventRecord{
		{TaskID: "t2", Seq: 1, Type: "task_started", Timestamp: now},
	})
	require.NoError(t, err)
	require.Equal(t, 1, inserted)

	// Events come back in ascending seq order with all fields intact.
	got, err := s.TaskEvents(ctx, "t1")
	require.NoError(t, err)
	require.Len(t, got, 4)
	for i, ev := range got {
		require.Equal(t, int64(i+1), ev.Seq)
	}
	require.Equal(t, evs[0], got[0])
	require.Equal(t, evs[1], got[1])
	require.Equal(t, evs[2], got[2])

	// Empty input is a no-op; unknown tasks have no events.
	inserted, err = s.AppendTaskEvents(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, 0, inserted)
	got, err = s.TaskEvents(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestTaskLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	task := testTask("t1", "n1", "app", now)
	require.NoError(t, s.CreateTask(ctx, task))

	// Full round-trip.
	got, err := s.GetTask(ctx, "t1")
	require.NoError(t, err)
	require.Equal(t, task, got)

	_, err = s.GetTask(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// Status transitions refresh updated_at but keep created_at.
	later := now.Add(time.Minute)
	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusRunning, later))
	got, err = s.GetTask(ctx, "t1")
	require.NoError(t, err)
	require.Equal(t, TaskStatusRunning, got.Status)
	require.Equal(t, later.UnixMilli(), got.UpdatedAt.UnixMilli())
	require.Equal(t, now.UnixMilli(), got.CreatedAt.UnixMilli())
	require.ErrorIs(t, s.UpdateTaskStatus(ctx, "missing", TaskStatusRunning, later), ErrNotFound)

	// More tasks for filtering.
	require.NoError(t, s.CreateTask(ctx, testTask("t2", "n1", "db", now.Add(time.Second))))
	require.NoError(t, s.CreateTask(ctx, testTask("t3", "n2", "app", now.Add(2*time.Second))))
	require.NoError(t, s.UpdateTaskStatus(ctx, "t2", TaskStatusFailed, later))
	require.NoError(t, s.UpdateTaskStatus(ctx, "t3", TaskStatusSucceeded, later))

	// ListTasks filters by node and status; empty parameters do not filter.
	all, err := s.ListTasks(ctx, "", "")
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.Equal(t, "t3", all[0].ID, "newest first")
	require.Equal(t, "t2", all[1].ID)
	require.Equal(t, "t1", all[2].ID)

	byNode, err := s.ListTasks(ctx, "n1", "")
	require.NoError(t, err)
	require.Len(t, byNode, 2)
	require.Equal(t, "t2", byNode[0].ID)
	require.Equal(t, "t1", byNode[1].ID)

	byStatus, err := s.ListTasks(ctx, "", TaskStatusRunning)
	require.NoError(t, err)
	require.Len(t, byStatus, 1)
	require.Equal(t, "t1", byStatus[0].ID)

	both, err := s.ListTasks(ctx, "n1", TaskStatusFailed)
	require.NoError(t, err)
	require.Len(t, both, 1)
	require.Equal(t, "t2", both[0].ID)

	none, err := s.ListTasks(ctx, "n1", TaskStatusSucceeded)
	require.NoError(t, err)
	require.Empty(t, none)

	// ActiveTasksByNode returns only pending/running tasks.
	active, err := s.ActiveTasksByNode(ctx, "n1")
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, "t1", active[0].ID)

	// Terminal states (including unknown) drop out of the active set.
	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusCancelled, later))
	active, err = s.ActiveTasksByNode(ctx, "n1")
	require.NoError(t, err)
	require.Empty(t, active)

	require.NoError(t, s.UpdateTaskStatus(ctx, "t1", TaskStatusUnknown, later))
	active, err = s.ActiveTasksByNode(ctx, "n1")
	require.NoError(t, err)
	require.Empty(t, active)
}

func TestLifecycleConcurrentUninstall(t *testing.T) {
	testLifecycleConcurrentUninstall(t, openTestStore(t))
}

func testLifecycleConcurrentUninstall(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{ID: id, Name: id, Runtime: "compose", Targets: `{"group":"prod","nodes":["a","b","c"]}`}))
	t.Cleanup(func() {
		_, err := s.db.ExecContext(ctx, "DELETE FROM tasks WHERE deployment_id=?", id)
		require.NoError(t, err)
	})
	for _, node := range []string{"a", "b", "c"} {
		snapshot := DeploymentNode{DeploymentID: id, NodeID: node, Status: "running", UpdatedAt: time.Now()}
		require.NoError(t, s.UpsertDeploymentNode(ctx, snapshot))
		job := testTask(id+node, node, id, time.Now())
		job.DeploymentID = id
		job.LifecycleAction = "uninstall"
		require.NoError(t, s.CreateLifecycleTask(ctx, job, snapshot))
		dn, err := s.GetDeploymentNode(ctx, id, node)
		require.NoError(t, err)
		require.Equal(t, job.ID, dn.LifecycleTaskID)
		require.Equal(t, "uninstall", dn.LifecycleAction)
		require.Equal(t, "pending", dn.LifecycleStatus)
	}
	errs := make(chan error, 2)
	for _, node := range []string{"a", "b"} {
		go func() { errs <- s.UpdateTaskStatus(ctx, id+node, TaskStatusSucceeded, time.Now()) }()
	}
	first, second := <-errs, <-errs
	require.NoError(t, first)
	require.NoError(t, second)
	dep, err := s.GetDeployment(ctx, id)
	require.NoError(t, err)
	require.JSONEq(t, `{"group":"prod","nodes":["c"]}`, dep.Targets)
	nodes, err := s.ListDeploymentNodes(ctx, id)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "c", nodes[0].NodeID)
	require.NoError(t, s.UpdateTaskStatus(ctx, id+"c", TaskStatusSucceeded, time.Now()))
	_, err = s.GetDeployment(ctx, id)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestLifecycleBinding(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{ID: "d", Name: "app", Runtime: "compose", Targets: "{}"}))
	job := testTask("job", "n", "app", time.Now())
	job.DeploymentID = "d"
	job.LifecycleAction = "uninstall"
	snapshot := DeploymentNode{DeploymentID: "d", NodeID: "n", Status: "running", UpdatedAt: time.Now()}
	require.ErrorIs(t, s.CreateLifecycleTask(ctx, job, snapshot), ErrNotFound)
	_, err := s.GetTask(ctx, job.ID)
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, s.UpsertDeploymentNode(ctx, snapshot))
	for _, depID := range []string{"", "d"} {
		ordinary := testTask("backup"+depID, "n", "app", time.Now())
		ordinary.DeploymentID = depID
		require.NoError(t, s.CreateTask(ctx, ordinary))
		require.NoError(t, s.UpdateTaskStatus(ctx, ordinary.ID, TaskStatusSucceeded, time.Now()))
		dn, err := s.GetDeploymentNode(ctx, "d", "n")
		require.NoError(t, err)
		require.Empty(t, dn.LifecycleTaskID)
	}
	require.Error(t, s.CreateTask(ctx, job))
	require.NoError(t, s.CreateLifecycleTask(ctx, job, snapshot))
	require.NoError(t, s.UpdateTaskStatus(ctx, job.ID, TaskStatusFailed, time.Now()))
	require.NoError(t, s.UpdateTaskStatus(ctx, job.ID, TaskStatusSucceeded, time.Now()))
	dn, err := s.GetDeploymentNode(ctx, "d", "n")
	require.NoError(t, err)
	require.Equal(t, "running", dn.Status)
	require.Equal(t, "failed", dn.LifecycleStatus)
	// Failure changes only the binding. The original timestamp still matches.
	require.Equal(t, snapshot.UpdatedAt.UnixMilli(), dn.UpdatedAt.UnixMilli())
	job.ID = "next"
	require.ErrorIs(t, s.CreateLifecycleTask(ctx, job, snapshot), ErrNotFound)
	require.NoError(t, s.CreateLifecycleTask(ctx, job, dn))
}
