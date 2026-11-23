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
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestAllowlistSkipsApproval(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))
	require.NoError(t, st.SaveNodePolicySummary(context.Background(), "node-1", store.NodePolicySummary{
		ReadonlyAllowlist: []string{"df"},
	}))

	w := postTask(t, h, sess, "/api/v1/commands", map[string]any{
		"node_id": "node-1",
		"argv":    []string{"df", "-h"},
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "approval_required")

	tasks := listNodeTasks(t, st, "node-1")
	require.Len(t, tasks, 1)
	args := commandStepArgs(t, tasks[0])
	require.Equal(t, []string{"df", "-h"}, args.Argv)
	require.False(t, args.Approved, "allowlisted commands are not marked approved; the agent rechecks the local file")

	var params string
	require.NoError(t, st.DB().QueryRow(
		`SELECT params FROM audit_logs WHERE action = ? AND result = 'success'`, "command.exec",
	).Scan(&params))
	require.Contains(t, params, "df -h")
	require.Contains(t, params, "node-1")
}

func TestOtherCommandNeedsApproval(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	ops := sessionFor(t, st, "ops", "ops", authz.Scope{})
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))
	require.NoError(t, st.SaveNodePolicySummary(context.Background(), "node-1", store.NodePolicySummary{
		ReadonlyAllowlist: []string{"df"},
	}))

	body := map[string]any{
		"node_id": "node-1",
		"argv":    []string{"ls"},
	}
	w := postTask(t, h, sess, "/api/v1/commands", body)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	var pending struct {
		ID        string `json:"id"`
		Operation string `json:"operation"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pending))
	require.Equal(t, "command.exec", pending.Operation)
	require.NotEmpty(t, pending.ID)
	require.Empty(t, listNodeTasks(t, st, "node-1"))

	approve := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+pending.ID+"/approve", nil), ops)
	withCSRF(approve, newCSRFToken(t))
	aw := httptest.NewRecorder()
	h.ServeHTTP(aw, approve)
	require.Equal(t, http.StatusOK, aw.Code, aw.Body.String())

	again := postCommand(t, h, sess, body, pending.ID)
	require.Equal(t, http.StatusCreated, again.Code, again.Body.String())
	tasks := listNodeTasks(t, st, "node-1")
	require.Len(t, tasks, 1)
	args := commandStepArgs(t, tasks[0])
	require.Equal(t, []string{"ls"}, args.Argv)
	require.True(t, args.Approved, "the agent runs a non-allowlisted command only after approval")

	rec, err := st.GetApproval(context.Background(), pending.ID)
	require.NoError(t, err)
	require.Equal(t, "consumed", rec.Status)

	bypass := postTask(t, h, sess, "/api/v1/tasks", map[string]any{
		"node_id":  "node-1",
		"instance": "bypass",
		"steps": []map[string]any{{
			"id":              "s1",
			"idempotency_key": "k-bypass",
			"module":          "command.exec",
			"args":            map[string]any{"argv": []string{"ls"}, "approved": true},
		}},
	})
	require.Equal(t, http.StatusBadRequest, bypass.Code, bypass.Body.String())
	require.Len(t, listNodeTasks(t, st, "node-1"), 1)
}

func TestLockedCommandRestoresApproval(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	ops := sessionFor(t, st, "ops", "ops", authz.Scope{})
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	body := map[string]any{
		"node_id": "node-1",
		"argv":    []string{"ls"},
	}
	w := postTask(t, h, sess, "/api/v1/commands", body)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	var pending struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pending))

	approve := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+pending.ID+"/approve", nil), ops)
	withCSRF(approve, newCSRFToken(t))
	aw := httptest.NewRecorder()
	h.ServeHTTP(aw, approve)
	require.Equal(t, http.StatusOK, aw.Code, aw.Body.String())

	now := time.Now()
	require.NoError(t, st.CreateTask(context.Background(), store.Task{
		ID: "lock-adhoc", NodeID: "node-1", Instance: commandInstance,
		Status: store.TaskStatusPending, Spec: []byte("[]"),
		CreatedAt: now, UpdatedAt: now,
	}))

	again := postCommand(t, h, sess, body, pending.ID)
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	rec, err := st.GetApproval(context.Background(), pending.ID)
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
	require.Len(t, listNodeTasks(t, st, "node-1"), 1)
}

func TestAllowlistMatchesBasename(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))
	require.NoError(t, st.SaveNodePolicySummary(context.Background(), "node-1", store.NodePolicySummary{
		ReadonlyAllowlist: []string{"df"},
	}))

	w := postTask(t, h, sess, "/api/v1/commands", map[string]any{
		"node_id": "node-1",
		"argv":    []string{"/usr/bin/df", "-h"},
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	args := commandStepArgs(t, listNodeTasks(t, st, "node-1")[0])
	require.Equal(t, []string{"/usr/bin/df", "-h"}, args.Argv)
	require.False(t, args.Approved)
}

func TestAllowlistMissingSummaryRequiresApproval(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	w := postTask(t, h, sess, "/api/v1/commands", map[string]any{
		"node_id": "node-1",
		"argv":    []string{"df", "-h"},
	})
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "command.exec")
	require.Empty(t, listNodeTasks(t, st, "node-1"))
}

func TestShellNeverAccepted(t *testing.T) {
	st := openTestStore(t)
	h := newTaskTestRouter(t, st)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))
	require.NoError(t, st.SaveNodePolicySummary(context.Background(), "node-1", store.NodePolicySummary{
		ReadonlyAllowlist: []string{"bash", "powershell", "cmd"},
	}))

	for _, argv0 := range []string{"bash", "/bin/bash", "powershell.exe"} {
		w := postTask(t, h, sess, "/api/v1/commands", map[string]any{
			"node_id": "node-1",
			"argv":    []string{argv0, "-c", "id"},
		})
		require.Equal(t, http.StatusBadRequest, w.Code, "argv0 %s body %s", argv0, w.Body.String())
		require.Contains(t, w.Body.String(), "不通过 shell 执行")
	}
	require.Empty(t, listNodeTasks(t, st, "node-1"))
	var audits int
	require.NoError(t, st.DB().QueryRow(
		`SELECT COUNT(*) FROM audit_logs WHERE action = ? AND params LIKE ?`,
		"command.exec", "%bash%",
	).Scan(&audits))
	require.Equal(t, 2, audits, "a refused shell is still an audit record")
}

func postCommand(t *testing.T, h http.Handler, sess *auth.Session, body any, approvalID string) *httptest.ResponseRecorder {
	t.Helper()
	blob, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/commands", strings.NewReader(string(blob))), sess)
	req.Header.Set("Content-Type", "application/json")
	if approvalID != "" {
		req.Header.Set("X-Approval-Id", approvalID)
	}
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func listNodeTasks(t *testing.T, st *store.Store, nodeID string) []store.Task {
	t.Helper()
	tasks, err := st.ListTasks(context.Background(), nodeID, "")
	require.NoError(t, err)
	return tasks
}

type commandArgsView struct {
	Argv     []string `json:"argv"`
	Approved bool     `json:"approved"`
}

func commandStepArgs(t *testing.T, task store.Task) commandArgsView {
	t.Helper()
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(task.Spec, &steps))
	require.Len(t, steps, 1)
	require.Equal(t, "command.exec", steps[0].GetModule())
	var args commandArgsView
	require.NoError(t, json.Unmarshal(steps[0].GetArgs(), &args))
	return args
}
