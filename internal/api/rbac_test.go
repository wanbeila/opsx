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
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/store"
)

func sessionFor(t *testing.T, st *store.Store, username, role string, scope authz.Scope) *auth.Session {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username:     username,
		PasswordHash: []byte("test-hash"),
		Role:         role,
		CreatedAt:    time.UnixMilli(1_700_000_000_000),
		Scope:        scope,
	}))
	sess, err := auth.CreateSession(ctx, st, username)
	require.NoError(t, err)
	return sess
}

func TestReadonlyCannotDeleteNode(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	sess := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.JSONEq(t, `{"error":"forbidden"}`, w.Body.String())

	_, err := st.GetNode(context.Background(), "node-1")
	require.NoError(t, err)
}

func TestAdminKeepsNodeDelete(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)

	_, err := st.GetNode(context.Background(), "node-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestScopeHidesOtherGroups(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("edge-1", store.StatusOnline, "edge"))
	createTestNode(t, st, testAPINode("prod-1", store.StatusOnline, "prod"))
	sess := sessionFor(t, st, "ops", "ops", authz.Scope{Groups: []string{"edge"}})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Nodes []struct {
			ID string `json:"id"`
		} `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Nodes, 1)
	require.Equal(t, "edge-1", body.Nodes[0].ID)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/prod-1", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestScopeEmptyMeansAllGroups(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("edge-1", store.StatusOnline, "edge"))
	createTestNode(t, st, testAPINode("prod-1", store.StatusOnline, "prod"))
	sess := sessionFor(t, st, "ops", "ops", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Nodes []struct {
			ID string `json:"id"`
		} `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	ids := map[string]bool{}
	for _, n := range body.Nodes {
		ids[n.ID] = true
	}
	require.True(t, ids["edge-1"])
	require.True(t, ids["prod-1"])
}

func TestAuditorReadsAudit(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	auditor := sessionFor(t, st, "auditor", "auditor", authz.Scope{})
	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil), auditor)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil), reader)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestAuditorCannotUseSecret(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := sessionFor(t, st, "auditor", "auditor", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/site-secrets/example/rotate", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestReleaseCanImportPackage(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	release := sessionFor(t, st, "release", "release", authz.Scope{})
	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/import", nil), release)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.NotEqual(t, http.StatusForbidden, w.Code)

	req = withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/import", nil), reader)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestCreateReadonlyUser(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	body := []byte(`{"username":"reader","password":"Reader-pass-1!","role":"readonly","scope":{"groups":["edge"]}}`)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewReader(body)), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code)
	require.NotContains(t, w.Body.String(), "password_hash")

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), admin)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "password_hash")
	var listed struct {
		Users []struct {
			Username string `json:"username"`
			Role     string `json:"role"`
			Scope    struct {
				Groups      []string `json:"groups"`
				Deployments []string `json:"deployments"`
				Envs        []string `json:"envs"`
			} `json:"scope"`
		} `json:"users"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
	var found bool
	for _, u := range listed.Users {
		if u.Username != "reader" {
			continue
		}
		found = true
		require.Equal(t, "readonly", u.Role)
		require.Equal(t, []string{"edge"}, u.Scope.Groups)
		require.NotNil(t, u.Scope.Deployments)
		require.NotNil(t, u.Scope.Envs)
	}
	require.True(t, found)
}

func TestLastManagerStays(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	body := []byte(`{"role":"readonly"}`)

	req := withSession(httptest.NewRequest(http.MethodPatch, "/api/v1/users/admin", bytes.NewReader(body)), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)

	got, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, "admin", got.Role)
}

func TestUnknownRoleRejected(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	body := []byte(`{"username":"guest","password":"Reader-pass-1!","role":"guest"}`)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewReader(body)), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.False(t, strings.Contains(w.Body.String(), "password_hash"))
}

func enableSeparation(t *testing.T, h http.Handler, sess *auth.Session, assignments map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"assignments": assignments})
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/separation/enable", bytes.NewReader(body)), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestSeparationDisableRejectedByAPI(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})

	w := enableSeparation(t, h, admin, map[string]string{"admin": "secadmin"})
	require.Equal(t, http.StatusOK, w.Code)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/separation/disable", nil), admin)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)

	got, err := st.GetSetting(context.Background(), "separation_of_duties")
	require.NoError(t, err)
	require.Equal(t, "on", got)
}

func TestSeparationRejectsDailyRole(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	require.Equal(t, http.StatusOK, enableSeparation(t, h, admin, map[string]string{"admin": "secadmin"}).Code)

	req := withSession(httptest.NewRequest(http.MethodPatch, "/api/v1/users/admin", bytes.NewReader([]byte(`{"role":"ops"}`))), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)

	got, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, "secadmin", got.Role)
}

func TestSeparationEnableRequiresEveryUser(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	sessionFor(t, st, "reader", "readonly", authz.Scope{})

	w := enableSeparation(t, h, admin, map[string]string{"admin": "secadmin"})
	require.Equal(t, http.StatusBadRequest, w.Code)

	got, err := st.GetSetting(context.Background(), "separation_of_duties")
	if err == nil {
		require.Empty(t, got)
	} else {
		require.ErrorIs(t, err, store.ErrNotFound)
	}
}

func TestScopeBlocksOtherGroupUse(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("edge-1", store.StatusOnline, "edge"))
	createTestNode(t, st, testAPINode("prod-1", store.StatusOnline, "prod"))
	sess := sessionFor(t, st, "ops", "ops", authz.Scope{Groups: []string{"edge"}})
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/nodes/prod-1/maintenance", strings.NewReader(`{"until":"`+until+`","reason":"x"}`)), sess)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	body := `{"node_id":"prod-1","steps":[{"id":"s","idempotency_key":"k","module":"shell"}]}`
	req = withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tasks", strings.NewReader(body)), sess)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	req = withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tasks", strings.NewReader(strings.ReplaceAll(body, "prod-1", "edge-1"))), sess)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestEnvScopeRejectsUntaggedNodes(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	createTestNode(t, st, testAPINode("edge-1", store.StatusOnline, "edge"))
	sess := sessionFor(t, st, "ops", "ops", authz.Scope{Envs: []string{"prod"}})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestDeploymentScopeHidesOther(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"dep-a", "dep-b"} {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: id, Name: id, PackageID: "pkg", Runtime: "systemd",
			Targets: "{}", Values: "{}", Bind: "{}", Rollout: "{}",
			CreatedAt: time.UnixMilli(1_700_000_000_000), UpdatedAt: time.UnixMilli(1_700_000_000_000),
		}))
	}
	deps := deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default())
	h := NewRouter(st, RouterOptions{Deployments: deps})
	sess := sessionFor(t, st, "release", "release", authz.Scope{Deployments: []string{"dep-a"}})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/deployments/dep-b", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/deployments", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "dep-a")
	require.NotContains(t, w.Body.String(), "dep-b")
}

func TestSeparationRequiresManager(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := sessionFor(t, st, "admin", "admin", authz.Scope{})
	w := enableSeparation(t, h, admin, map[string]string{"admin": "sysadmin"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	_, err := st.GetSetting(context.Background(), store.SeparationSetting)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestPhase1PackageEndpointsRBAC(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})
	release := sessionFor(t, st, "release", "release", authz.Scope{})
	sha := strings.Repeat("ab", 32)

	mutating := []struct{ method, path string }{
		{http.MethodDelete, "/api/v1/packages/pkg-1"},
		{http.MethodPost, "/api/v1/packages/build"},
		{http.MethodPost, "/api/v1/packages/sign"},
		{http.MethodPost, "/api/v1/artifacts"},
		{http.MethodDelete, "/api/v1/artifacts/" + sha},
		{http.MethodPost, "/api/v1/bundles/import"},
		{http.MethodPost, "/api/v1/signing-keys"},
		{http.MethodDelete, "/api/v1/signing-keys/key-1"},
	}
	for _, rt := range mutating {
		req := withSession(httptest.NewRequest(rt.method, rt.path, nil), reader)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusForbidden, w.Code, "readonly %s %s", rt.method, rt.path)
	}

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/signing-keys", nil), reader)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "readonly can list signing keys")

	req = withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/validate", nil), reader)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code, "readonly can validate packages, body: %s", w.Body.String())

	for _, rt := range mutating {
		req := withSession(httptest.NewRequest(rt.method, rt.path, nil), release)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.NotEqual(t, http.StatusForbidden, w.Code, "release %s %s", rt.method, rt.path)
	}
}

func TestOpsCannotManageUsers(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := sessionFor(t, st, "ops", "ops", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}
