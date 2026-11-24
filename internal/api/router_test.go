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
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent/task"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// TestMain silences the request logger so test output stays readable.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

// openTestStore opens a fresh store in a temporary directory and
// registers cleanup.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "api.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

// newSession creates a live login session for "admin" directly in the
// store, bypassing the login handler. Middleware tests use it so they do
// not depend on a seeded user row or password hashing.
func newSession(t *testing.T, st *store.Store) *auth.Session {
	t.Helper()
	ctx := context.Background()
	_, err := st.GetUser(ctx, "admin")
	if errors.Is(err, store.ErrNotFound) {
		require.NoError(t, st.CreateUser(ctx, store.User{
			Username:     "admin",
			PasswordHash: []byte("test-hash"),
			Role:         "admin",
			CreatedAt:    time.Now(),
		}))
	} else {
		require.NoError(t, err)
	}
	sess, err := auth.CreateSession(ctx, st, "admin")
	require.NoError(t, err)
	return sess
}

// withSession attaches the session cookie to req.
func withSession(req *http.Request, sess *auth.Session) *http.Request {
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	return req
}

// withCSRF attaches a matching _csrf cookie and X-CSRF-Token header.
func withCSRF(req *http.Request, token string) *http.Request {
	req.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: token})
	req.Header.Set(auth.CSRFHeaderName, token)
	return req
}

// newCSRFToken generates a fresh CSRF token for tests.
func newCSRFToken(t *testing.T) string {
	t.Helper()
	token, err := auth.GenerateCSRFToken()
	require.NoError(t, err)
	return token
}

func TestRouterRequiresAuth(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)

	// Other protected routes behave the same. openapi.json is public
	// and covered by openapi_test.go.
	for _, path := range []string{
		"/api/v1/auth/me", "/api/v1/tokens", "/api/v1/audit/logs", "/api/v1/tasks",
		"/api/v1/packages", "/api/v1/packages/pkg-1", "/api/v1/artifacts", "/api/v1/trusted-keys",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusUnauthorized, w.Code, "path %s", path)
	}
}

func TestRouterAcceptsValidSession(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	// Auth passes and the nodes handler returns the (empty) list.
	require.Equal(t, http.StatusOK, w.Code)
}

// TestRouterRoutesRegistered checks every resource route in the table
// resolves (not 404/405) and reaches its handler. The auth routes are
// covered by auth_test.go. Without Enroll/TSDB/Tasks/Packages/Artifacts
// configured, token creation, metrics queries, task management, package
// import and the artifact list report 501; openapi.json serves the
// public spec.
func TestRouterRoutesRegistered(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	routes := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/api/v1/nodes", http.StatusOK},
		{http.MethodGet, "/api/v1/nodes/node-1", http.StatusNotFound},
		{http.MethodDelete, "/api/v1/nodes/node-1", http.StatusNotFound},
		{http.MethodPost, "/api/v1/tokens", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/tokens", http.StatusOK},
		{http.MethodDelete, "/api/v1/tokens/token-1", http.StatusNotFound},
		{http.MethodGet, "/api/v1/metrics/query", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/metrics/query_range", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/audit/logs", http.StatusOK},
		{http.MethodPost, "/api/v1/tasks", http.StatusBadRequest},
		{http.MethodGet, "/api/v1/tasks", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/tasks/task-1", http.StatusNotImplemented},
		{http.MethodPost, "/api/v1/tasks/task-1/cancel", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/packages", http.StatusOK},
		{http.MethodGet, "/api/v1/packages/pkg-1", http.StatusNotFound},
		{http.MethodDelete, "/api/v1/packages/pkg-1", http.StatusNotFound},
		{http.MethodPost, "/api/v1/packages/import", http.StatusNotImplemented},
		{http.MethodPost, "/api/v1/bundles/import", http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/artifacts", http.StatusNotImplemented},
		{http.MethodPost, "/api/v1/artifacts", http.StatusNotImplemented},
		{http.MethodDelete, "/api/v1/artifacts/" + strings.Repeat("a", 64), http.StatusNotImplemented},
		{http.MethodGet, "/api/v1/trusted-keys", http.StatusOK},
		{http.MethodPost, "/api/v1/trusted-keys", http.StatusBadRequest},
		{http.MethodDelete, "/api/v1/trusted-keys/key-1", http.StatusNotFound},
		{http.MethodGet, "/api/v1/openapi.json", http.StatusOK},
	}
	for _, rt := range routes {
		req := withSession(httptest.NewRequest(rt.method, rt.path, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, rt.want, w.Code, "%s %s", rt.method, rt.path)
	}
}

func TestRouterUnknownRouteReturns404(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/no-such-route", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestRouterMethodNotAllowedReturns405(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusMethodNotAllowed, w.Code)
}

// TestNoModuleRegisterRoute fails if POST /api/v1/modules is a success,
// or if that request changes the in-process module name set.
func TestNoModuleRegisterRoute(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	reg := task.NewRegistry("manage", nil, nil, "")
	reg.Register(task.NewExecCommand())
	before := append([]string(nil), reg.Names()...)
	slices.Sort(before)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/modules", strings.NewReader(`{"name":"extra.thing"}`)), sess)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	after := append([]string(nil), reg.Names()...)
	slices.Sort(after)
	want := []string{"exec.command"}
	if (w.Code >= 200 && w.Code < 300) || !slices.Equal(before, want) || !slices.Equal(after, want) {
		t.Fatalf("status = %d, modules %v -> %v, want non-2xx and names %v", w.Code, before, after, want)
	}
}
