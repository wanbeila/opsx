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

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// offlineSessions is a SessionLookup with no live sessions: tasks stay
// pending after Create and Cancel settles them directly in the store.
type offlineSessions struct{}

func (offlineSessions) Session(string) (task.AgentSession, bool) { return nil, false }

// newTaskTestRouter builds a CSRF-enabled router backed by a task
// service with no live agent sessions.
func newTaskTestRouter(t *testing.T, st *store.Store) http.Handler {
	t.Helper()
	svc := task.NewService(st, offlineSessions{}, nil)
	return NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
}

// taskCreateBody is a valid create-task request body for node-1.
func taskCreateBody(instance string) map[string]any {
	return map[string]any{
		"node_id":  "node-1",
		"instance": instance,
		"steps": []map[string]any{
			{
				"id":              "s1",
				"idempotency_key": "k1",
				"module":          "file.write",
				"args":            map[string]any{"path": "/tmp/opsx-test.txt", "content": "hello"},
				"timeout_seconds": 30,
			},
		},
	}
}

// postTask sends an authenticated, CSRF-protected POST with a JSON body.
func postTask(t *testing.T, h http.Handler, sess *auth.Session, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	blob, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(blob))), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// getTask sends an authenticated GET and returns the recorder.
func getTask(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// decodeTaskResponse extracts the "task" object of a create/get response.
func decodeTaskResponse(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body struct {
		Task map[string]any `json:"task"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	require.NotNil(t, body.Task, "body: %s", w.Body.String())
	return body.Task
}

func TestTaskAPICreateAndGet(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	// Create: 201 with the task, args kept as a JSON object.
	w := postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	created := decodeTaskResponse(t, w)
	taskID, _ := created["id"].(string)
	require.NotEmpty(t, taskID)
	require.Equal(t, "node-1", created["node_id"])
	require.Equal(t, "app", created["instance"])
	require.Equal(t, store.TaskStatusPending, created["status"])
	require.NotEmpty(t, created["created_at"])
	require.NotEmpty(t, created["updated_at"])
	steps, ok := created["steps"].([]any)
	require.True(t, ok, "steps must be an array: %v", created["steps"])
	require.Len(t, steps, 1)
	step := steps[0].(map[string]any)
	require.Equal(t, "s1", step["id"])
	require.Equal(t, "k1", step["idempotency_key"])
	require.Equal(t, "file.write", step["module"])
	require.EqualValues(t, 30, step["timeout_seconds"])
	args, ok := step["args"].(map[string]any)
	require.True(t, ok, "args must be a JSON object, got %v", step["args"])
	require.Equal(t, "/tmp/opsx-test.txt", args["path"])
	require.Equal(t, "hello", args["content"])

	// Exactly one audit record, written by the middleware (not the
	// handler), with a success result.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "task.create", entries[0].Action)
	require.Equal(t, "task", entries[0].TargetType)
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
	require.NoError(t, audit.VerifyChain(ctx, st))

	// The stored spec round-trips: args are the original JSON bytes.
	stored, err := st.GetTask(ctx, taskID)
	require.NoError(t, err)
	var storedSteps []*agentv1.Step
	require.NoError(t, json.Unmarshal(stored.Spec, &storedSteps))
	require.Len(t, storedSteps, 1)
	var storedArgs map[string]any
	require.NoError(t, json.Unmarshal(storedSteps[0].GetArgs(), &storedArgs))
	require.Equal(t, "/tmp/opsx-test.txt", storedArgs["path"])
	require.Equal(t, "hello", storedArgs["content"])

	// Get: task plus an empty (non-null) event list.
	w = getTask(t, h, sess, "/api/v1/tasks/"+taskID)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var detail struct {
		Task   map[string]any   `json:"task"`
		Events []map[string]any `json:"events"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	require.Equal(t, taskID, detail.Task["id"])
	require.NotNil(t, detail.Events)
	require.Empty(t, detail.Events)

	// Events appear in ascending seq order once reported.
	_, err = st.AppendTaskEvents(ctx, []store.TaskEventRecord{
		{TaskID: taskID, Seq: 1, Type: "task_started", Timestamp: time.Now()},
		{TaskID: taskID, StepID: "s1", Seq: 2, Type: "log", Timestamp: time.Now(), Message: "writing file"},
	})
	require.NoError(t, err)
	w = getTask(t, h, sess, "/api/v1/tasks/"+taskID)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	require.Len(t, detail.Events, 2)
	require.EqualValues(t, 1, detail.Events[0]["seq"])
	require.Equal(t, "task_started", detail.Events[0]["type"])
	require.EqualValues(t, 2, detail.Events[1]["seq"])
	require.Equal(t, "s1", detail.Events[1]["step_id"])
	require.Equal(t, "writing file", detail.Events[1]["message"])

	// List filters by node_id and status.
	createTestNode(t, st, testAPINode("node-2", store.StatusOffline, "prod"))
	body2 := taskCreateBody("")
	body2["node_id"] = "node-2"
	w = postTask(t, h, sess, "/api/v1/tasks", body2)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	listCases := []struct {
		query string
		want  int
	}{
		{"", 2},
		{"?node_id=node-1", 1},
		{"?node_id=node-2", 1},
		{"?status=pending", 2},
		{"?status=succeeded", 0},
		{"?node_id=node-1&status=pending", 1},
		{"?node_id=no-such-node", 0},
	}
	for _, tc := range listCases {
		w := getTask(t, h, sess, "/api/v1/tasks"+tc.query)
		require.Equal(t, http.StatusOK, w.Code, "query %s", tc.query)
		var list struct {
			Tasks []map[string]any `json:"tasks"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
		require.Len(t, list.Tasks, tc.want, "query %s", tc.query)
	}

	// Unknown task and unknown node yield 404 with the error shape.
	w = getTask(t, h, sess, "/api/v1/tasks/no-such-task")
	require.Equal(t, http.StatusNotFound, w.Code)
	var errBody map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errBody))
	require.NotEmpty(t, errBody["error"])

	unknownNode := taskCreateBody("")
	unknownNode["node_id"] = "no-such-node"
	w = postTask(t, h, sess, "/api/v1/tasks", unknownNode)
	require.Equal(t, http.StatusNotFound, w.Code)

	// Invalid bodies yield 400.
	badBodies := []map[string]any{
		{"steps": taskCreateBody("")["steps"]},             // missing node_id
		{"node_id": "node-1"},                              // missing steps
		{"node_id": "node-1", "steps": []map[string]any{}}, // empty steps
		{"node_id": "node-1", "steps": []map[string]any{{"idempotency_key": "k", "module": "file.write"}}}, // missing step id
		{"node_id": "node-1", "steps": []map[string]any{{"id": "s", "module": "file.write"}}},              // missing idempotency_key
		{"node_id": "node-1", "steps": []map[string]any{{"id": "s", "idempotency_key": "k"}}},              // missing module
		{"node_id": "node-1", "steps": []map[string]any{{"id": "s", "idempotency_key": "k", "module": "file.write", "args": []string{"not", "an", "object"}}}},
		{"node_id": "node-1", "steps": []map[string]any{{"id": "s", "idempotency_key": "k", "module": "file.write", "timeout_seconds": -1}}},
	}
	for i, body := range badBodies {
		w := postTask(t, h, sess, "/api/v1/tasks", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "case %d: %s", i, w.Body.String())
	}

	// A step without args defaults to an empty object.
	noArgs := taskCreateBody("no-args-instance")
	noArgs["steps"] = []map[string]any{{"id": "s1", "idempotency_key": "k1", "module": "exec.command"}}
	w = postTask(t, h, sess, "/api/v1/tasks", noArgs)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskNoArgs := decodeTaskResponse(t, w)
	stepNoArgs := taskNoArgs["steps"].([]any)[0].(map[string]any)
	argsNoArgs, ok := stepNoArgs["args"].(map[string]any)
	require.True(t, ok, "args must default to a JSON object, got %v", stepNoArgs["args"])
	require.Empty(t, argsNoArgs)
}

func TestTaskAPILockConflict409(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	// First task on (node-1, app) succeeds.
	w := postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	firstID := decodeTaskResponse(t, w)["id"].(string)

	// A second task on the same instance conflicts.
	w = postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusConflict, w.Code)
	var errBody map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errBody))
	require.Equal(t, "instance already has an active task", errBody["error"])

	// A different instance on the same node is fine.
	w = postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("other"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	// An empty instance locks the whole node and conflicts with any
	// active task on it.
	w = postTask(t, h, sess, "/api/v1/tasks", taskCreateBody(""))
	require.Equal(t, http.StatusConflict, w.Code)

	// Once the first task is cancelled its instance lock is released.
	w = postTask(t, h, sess, "/api/v1/tasks/"+firstID+"/cancel", nil)
	require.Equal(t, http.StatusNoContent, w.Code)
	w = postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
}

func TestTaskAPICancel(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	// CSRF protection applies to the cancel route.
	w := postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskID := decodeTaskResponse(t, w)["id"].(string)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tasks/"+taskID+"/cancel", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)

	// The node is offline, so cancel settles the task directly.
	w = postTask(t, h, sess, "/api/v1/tasks/"+taskID+"/cancel", nil)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Empty(t, w.Body.String())

	w = getTask(t, h, sess, "/api/v1/tasks/"+taskID)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, store.TaskStatusCancelled, decodeTaskResponse(t, w)["status"])

	// Cancelling a terminal task is an idempotent no-op.
	w = postTask(t, h, sess, "/api/v1/tasks/"+taskID+"/cancel", nil)
	require.Equal(t, http.StatusNoContent, w.Code)

	// Unknown ids yield 404.
	w = postTask(t, h, sess, "/api/v1/tasks/no-such-task/cancel", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// The middleware wrote exactly one audit record per request: one
	// task.create and three task.cancel (two success, one failure).
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 4)
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Action+"/"+e.Result]++
		if e.Action == "task.cancel" && e.TargetID == taskID {
			require.Equal(t, "task", e.TargetType)
		}
	}
	require.Equal(t, 1, counts["task.create/success"])
	require.Equal(t, 2, counts["task.cancel/success"])
	require.Equal(t, 1, counts["task.cancel/failure"])
	require.NoError(t, audit.VerifyChain(ctx, st))
}
