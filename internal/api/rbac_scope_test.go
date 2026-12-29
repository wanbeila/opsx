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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func TestTasksBaselineAlertsAndStoreRBACScopeEnforcement(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	taskSvc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: taskSvc})

	// Seed nodes in two groups.
	createTestNode(t, st, testAPINode("node-prod", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-stage", store.StatusOnline, "staging"))

	// Seed tasks on both nodes.
	step := []*agentv1.Step{{Id: "s1", IdempotencyKey: "k1", Module: "health.wait", Args: []byte(`{}`)}}
	tProd, err := taskSvc.Create(ctx, "node-prod", "inst-prod", step)
	require.NoError(t, err)
	tStage, err := taskSvc.Create(ctx, "node-stage", "inst-stage", step)
	require.NoError(t, err)

	// Create a staging-scoped ops user and an auditor user.
	hash, err := auth.HashPassword("StrongPass!2026")
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username: "stage-ops", PasswordHash: hash, Role: "ops",
		Scope: authz.Scope{Groups: []string{"staging"}}, CreatedAt: time.Now(),
	}))
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username: "auditor-1", PasswordHash: hash, Role: "auditor", CreatedAt: time.Now(),
	}))

	stageSess, err := auth.CreateSession(ctx, st, "stage-ops")
	require.NoError(t, err)
	auditorSess, err := auth.CreateSession(ctx, st, "auditor-1")
	require.NoError(t, err)

	// 1. Scoped ops user sees only staging tasks in GET /tasks.
	w := doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/tasks", nil)
	require.Equal(t, http.StatusOK, w.Code)
	var listResp struct {
		Tasks []taskView `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	require.Len(t, listResp.Tasks, 1)
	require.Equal(t, tStage.ID, listResp.Tasks[0].ID)

	// 2. Scoped ops user gets 404 on out-of-scope GET /tasks/{prodID} and POST /tasks/{prodID}/cancel.
	w = doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/tasks/"+tProd.ID, nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = doAuthedJSON(t, h, stageSess, http.MethodPost, "/api/v1/tasks/"+tProd.ID+"/cancel", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// 3. Auditor gets 403 on alert-channels, alert-silences, and baseline/params.
	for _, p := range []string{"/api/v1/alert-channels", "/api/v1/alert-silences", "/api/v1/baseline/params?node_id=node-prod"} {
		w = doAuthedJSON(t, h, auditorSess, http.MethodGet, p, nil)
		require.Equal(t, http.StatusForbidden, w.Code, "path %s", p)
	}

	// 4. Scoped ops user gets 404 on out-of-scope baseline/params.
	w = doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/baseline/params?node_id=node-prod", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// 5. Enrollment-only session is rejected on /api/v1/store/spec.
	enrollSess, err := auth.CreateEnrollSession(ctx, st, "stage-ops")
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/store/spec", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: enrollSess.ID})
	wRec := httptest.NewRecorder()
	h.ServeHTTP(wRec, req)
	require.Equal(t, http.StatusForbidden, wRec.Code)
}
