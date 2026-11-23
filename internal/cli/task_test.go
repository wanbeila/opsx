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

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// seedTaskStore creates a data directory with two tasks (one pending
// with events, one succeeded) and closes the store so the CLI can open
// it. It returns the data directory path.
func seedTaskStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	ctx := context.Background()
	now := time.Now()

	spec1, err := json.Marshal([]*agentv1.Step{{
		Id:             "s1",
		IdempotencyKey: "k1",
		Module:         "file.write",
		Args:           []byte(`{"path":"/tmp/opsx-cli.txt","content":"hi"}`),
		TimeoutSeconds: 30,
	}})
	require.NoError(t, err)
	require.NoError(t, st.CreateTask(ctx, store.Task{
		ID:        "task-1",
		NodeID:    "node-1",
		Instance:  "app",
		Status:    store.TaskStatusPending,
		Spec:      spec1,
		CreatedAt: now.Add(-time.Hour),
		UpdatedAt: now.Add(-time.Hour),
	}))

	spec2, err := json.Marshal([]*agentv1.Step{{
		Id:             "s1",
		IdempotencyKey: "k2",
		Module:         "exec.command",
		Args:           []byte(`{"command":["echo","ok"]}`),
	}})
	require.NoError(t, err)
	require.NoError(t, st.CreateTask(ctx, store.Task{
		ID:        "task-2",
		NodeID:    "node-2",
		Status:    store.TaskStatusSucceeded,
		Spec:      spec2,
		CreatedAt: now,
		UpdatedAt: now,
	}))

	_, err = st.AppendTaskEvents(ctx, []store.TaskEventRecord{
		{TaskID: "task-1", Seq: 1, Type: "task_started", Timestamp: now},
		{TaskID: "task-1", StepID: "s1", Seq: 2, Type: "log", Timestamp: now, Message: "writing file"},
	})
	require.NoError(t, err)
	require.NoError(t, st.Close())
	return dir
}

// runTaskCLI executes "opsx task <args...> --data-dir <dir>" in process
// and returns the captured stdout and the command error.
func runTaskCLI(t *testing.T, dataDir string, args ...string) (string, error) {
	t.Helper()
	root := NewServerCommand()
	root.SetArgs(append([]string{"task"}, append(args, "--data-dir", dataDir)...))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	err := root.Execute()
	return out.String(), err
}

func TestTaskCLIListGet(t *testing.T) {
	dir := seedTaskStore(t)

	// Table list shows both tasks, newest first.
	out, err := runTaskCLI(t, dir, "list")
	require.NoError(t, err)
	require.Contains(t, out, "ID")
	require.Contains(t, out, "task-1")
	require.Contains(t, out, "task-2")
	require.Contains(t, out, "pending")
	require.Contains(t, out, "succeeded")
	require.Less(t, strings.Index(out, "task-2"), strings.Index(out, "task-1"), "newest task first")

	// Filters narrow the list.
	out, err = runTaskCLI(t, dir, "list", "--node", "node-1")
	require.NoError(t, err)
	require.Contains(t, out, "task-1")
	require.NotContains(t, out, "task-2")

	out, err = runTaskCLI(t, dir, "list", "--status", "succeeded")
	require.NoError(t, err)
	require.Contains(t, out, "task-2")
	require.NotContains(t, out, "task-1")

	// JSON list decodes into task views with JSON-object args.
	out, err = runTaskCLI(t, dir, "list", "--json")
	require.NoError(t, err)
	var views []cliTaskView
	require.NoError(t, json.Unmarshal([]byte(out), &views), "output: %s", out)
	require.Len(t, views, 2)
	var first *cliTaskView
	for i := range views {
		if views[i].ID == "task-1" {
			first = &views[i]
		}
	}
	require.NotNil(t, first)
	require.Equal(t, "node-1", first.NodeID)
	require.Equal(t, "app", first.Instance)
	require.Equal(t, store.TaskStatusPending, first.Status)
	require.Len(t, first.Steps, 1)
	require.Equal(t, "file.write", first.Steps[0].Module)
	var args map[string]any
	require.NoError(t, json.Unmarshal(first.Steps[0].Args, &args), "args must be a JSON object: %s", first.Steps[0].Args)
	require.Equal(t, "/tmp/opsx-cli.txt", args["path"])

	// Get prints the task and its events.
	out, err = runTaskCLI(t, dir, "get", "task-1")
	require.NoError(t, err)
	require.Contains(t, out, "task-1")
	require.Contains(t, out, "node-1")
	require.Contains(t, out, "pending")
	require.Contains(t, out, "task_started")
	require.Contains(t, out, "writing file")

	// Get --json returns the task plus events in seq order.
	out, err = runTaskCLI(t, dir, "get", "task-1", "--json")
	require.NoError(t, err)
	var detail struct {
		Task   cliTaskView        `json:"task"`
		Events []cliTaskEventView `json:"events"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &detail), "output: %s", out)
	require.Equal(t, "task-1", detail.Task.ID)
	require.Len(t, detail.Events, 2)
	require.EqualValues(t, 1, detail.Events[0].Seq)
	require.Equal(t, "task_started", detail.Events[0].Type)
	require.EqualValues(t, 2, detail.Events[1].Seq)
	require.Equal(t, "s1", detail.Events[1].StepID)
	require.Equal(t, "writing file", detail.Events[1].Message)

	// A task without events reports so instead of an empty table.
	out, err = runTaskCLI(t, dir, "get", "task-2")
	require.NoError(t, err)
	require.Contains(t, out, "（无事件）")

	// Unknown ids fail with an actionable message.
	_, err = runTaskCLI(t, dir, "get", "no-such-task")
	require.Error(t, err)
	require.Contains(t, err.Error(), "不存在")

	// An uninitialized data directory is refused.
	_, err = runTaskCLI(t, t.TempDir(), "list")
	require.Error(t, err)
	require.Contains(t, err.Error(), "尚未初始化")
}
