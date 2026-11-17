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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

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
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

// newSession creates a live login session for "admin" directly in the
// store. The login handler is a placeholder until Task 7, so tests
// authenticate this way instead of calling POST /api/v1/auth/login.
func newSession(t *testing.T, st *store.Store) *auth.Session {
	t.Helper()
	sess, err := auth.CreateSession(context.Background(), st, "admin")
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

	// Other protected routes behave the same.
	for _, path := range []string{"/api/v1/auth/me", "/api/v1/tokens", "/api/v1/audit/logs", "/api/v1/openapi.json"} {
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
	// Auth passes; the handler is still a placeholder (Task 8).
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

// TestRouterRoutesRegistered checks every route in the table resolves
// (not 404/405). All handlers are placeholders until Tasks 7/8, so an
// authenticated request must reach the 501 placeholder.
func TestRouterRoutesRegistered(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	routes := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodGet, "/api/v1/auth/me"},
		{http.MethodGet, "/api/v1/nodes"},
		{http.MethodGet, "/api/v1/nodes/node-1"},
		{http.MethodDelete, "/api/v1/nodes/node-1"},
		{http.MethodPost, "/api/v1/tokens"},
		{http.MethodGet, "/api/v1/tokens"},
		{http.MethodDelete, "/api/v1/tokens/token-1"},
		{http.MethodGet, "/api/v1/metrics/query"},
		{http.MethodGet, "/api/v1/audit/logs"},
		{http.MethodGet, "/api/v1/openapi.json"},
	}
	for _, rt := range routes {
		req := withSession(httptest.NewRequest(rt.method, rt.path, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotImplemented, w.Code, "%s %s", rt.method, rt.path)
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
