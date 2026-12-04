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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestCSRFRejectsMissingToken(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	// Authenticate with a session created directly in the store, then
	// POST without X-CSRF-Token.
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(`{"group":"prod"}`)), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestCSRFRejectsMismatchedToken(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", nil), sess)
	req.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: newCSRFToken(t)})
	req.Header.Set(auth.CSRFHeaderName, newCSRFToken(t)) // different token
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestCSRFRejectsMissingCookie(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1", nil), sess)
	req.Header.Set(auth.CSRFHeaderName, newCSRFToken(t)) // header only, no cookie
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestCSRFExemptsLogin(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"test"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	// Missing CSRF must not cause 403 on login. (Unknown credentials
	// yield 401, but never 403.)
	require.NotEqual(t, http.StatusForbidden, w.Code)
}

func TestCSRFExemptsSafeMethods(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.NotEqual(t, http.StatusForbidden, w.Code)
}

func TestCSRFAllowsValidToken(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(`{"group":"prod"}`)), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.NotEqual(t, http.StatusForbidden, w.Code)
	require.Equal(t, http.StatusNotImplemented, w.Code) // no enrollment service configured
}

func TestCSRFDisabledIsPassThrough(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: false})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.NotEqual(t, http.StatusForbidden, w.Code)
}

func TestSessionAuthRejectsUnknownCookie(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "no-such-session"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestSessionAuthRejectsExpiredSession(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})

	// Write a session whose absolute lifetime has already elapsed.
	past := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	require.NoError(t, st.CreateLoginSession(context.Background(), store.LoginSession{
		ID:           "expired-session",
		Username:     "admin",
		CreatedAt:    past.Add(-24 * time.Hour),
		LastActiveAt: past.Add(-time.Minute),
		ExpiresAt:    past,
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "expired-session"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestSessionAuthRejectsIdleSession(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{SessionIdleTimeout: time.Hour})
	sess := newSession(t, st)

	// Backdate activity beyond the idle timeout.
	require.NoError(t, st.TouchLoginSession(context.Background(), sess.ID, time.Now().Add(-2*time.Hour)))

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestSessionAuthTouchesSession(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	original := sess.LastActiveAt

	// Storage precision is one millisecond; let the clock advance.
	time.Sleep(20 * time.Millisecond)
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	got, err := st.GetLoginSession(context.Background(), sess.ID)
	require.NoError(t, err)
	require.True(t, got.LastActiveAt.After(original), "accepted request must refresh LastActiveAt")
}

func TestAuditLogMiddlewareRecordsAction(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, TrustedProxies: []string{"192.0.2.0/24", "10.0.0.0/8"}})
	sess := newSession(t, st)

	// The session is created directly in the store; then create a token
	// through the API.
	body := `{"group":"prod","ttl":"1h","password":"hunter2","nested":{"secret":"deep-secret"}}`
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(body)), sess)
	withCSRF(req, newCSRFToken(t))
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotImplemented, w.Code) // no enrollment service configured

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	e := entries[0]
	require.Equal(t, "token.create", e.Action)
	require.Equal(t, "admin", e.Actor)
	require.Equal(t, "203.0.113.7", e.SourceIP)
	require.Equal(t, "token", e.TargetType)
	require.Equal(t, "failure", e.Result) // unconfigured service responds 501
	require.Contains(t, e.Params, "prod")
	require.Contains(t, e.Params, "***")
	require.NotContains(t, e.Params, "hunter2")
	require.NotContains(t, e.Params, "deep-secret")
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestAuditLogRecordsDeleteTarget(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-123", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "node.delete", entries[0].Action)
	require.Equal(t, "node", entries[0].TargetType)
	require.Equal(t, "node-123", entries[0].TargetID)
}

func TestAuditLogSkipsReadsAndAuthRoutes(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	// Reads are not audited (spec §11: login + mutating calls only).
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	h.ServeHTTP(httptest.NewRecorder(), req)
	// A malformed login body is rejected before any audit entry exists.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{}`)))
	// Login/logout audit entries are written by their handlers, not by
	// the middleware: the successful logout below must produce exactly
	// one user.logout record, with no duplicate from the middleware.
	req = withSession(httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil), sess)
	withCSRF(req, newCSRFToken(t))
	h.ServeHTTP(httptest.NewRecorder(), req)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "user.logout", entries[0].Action)
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
}

func TestAuditLogRecordsSuccessAndAnonymousActor(t *testing.T) {
	st := openTestStore(t)
	// Standalone middleware chain without SessionAuth: the actor falls
	// back to "anonymous" and a 2xx response maps to "success".
	r := chi.NewRouter()
	r.Use(AuditLog(st))
	r.Post("/api/v1/tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(`{"group":"prod"}`))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "token.create", entries[0].Action)
	require.Equal(t, "anonymous", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
}

func TestAuditLogPreservesLargeBody(t *testing.T) {
	st := openTestStore(t)
	var got int
	r := chi.NewRouter()
	r.Use(AuditLog(st))
	r.Post("/api/v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		got = len(b)
		w.WriteHeader(http.StatusOK)
	})

	// Larger than the audit capture cap: the handler must still receive
	// every byte, while params stay bounded.
	big := bytes.Repeat([]byte("a"), maxAuditBodyBytes+100)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tokens", bytes.NewReader(big))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, len(big), got)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Empty(t, entries[0].Params) // non-JSON body is not recorded
}

func TestMaskSecrets(t *testing.T) {
	in := `{"username":"admin","password":"p","api_key":"k","nested":{"secret":"s","keep":"v"},"list":[{"token":"t"}]}`
	out := maskSecrets([]byte(in))

	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &m))
	require.Equal(t, "admin", m["username"])
	require.Equal(t, "***", m["password"])
	require.Equal(t, "***", m["api_key"])
	nested := m["nested"].(map[string]any)
	require.Equal(t, "***", nested["secret"])
	require.Equal(t, "v", nested["keep"])
	list := m["list"].([]any)
	require.Equal(t, "***", list[0].(map[string]any)["token"])
}

func TestMaskSecretsNonJSON(t *testing.T) {
	require.Empty(t, maskSecrets(nil))
	require.Empty(t, maskSecrets([]byte("   ")))
	require.Empty(t, maskSecrets([]byte("password=hunter2")))
}

func TestSourceIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:54321"
	require.Equal(t, "192.0.2.10", sourceIP(req))

	// Untrusted peer cannot spoof X-Forwarded-For when TrustedProxies is empty.
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.1")
	require.Equal(t, "192.0.2.10", sourceIP(req))

	// Trusted proxy chain resolves the right-most untrusted IP.
	trusted, err := ParseTrustedProxies([]string{"192.0.2.10", "10.0.0.0/8"})
	require.NoError(t, err)
	require.Equal(t, "203.0.113.7", resolveClientIP(req, trusted))

	// Spoofed left-most entry is ignored when a real untrusted client sits to its right.
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.42, 10.0.0.5")
	require.Equal(t, "198.51.100.42", resolveClientIP(req, trusted))

	// Untrusted peer still cannot spoof even when TrustedProxies is non-empty.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "198.51.100.99:4444"
	req2.Header.Set("X-Forwarded-For", "203.0.113.7")
	require.Equal(t, "198.51.100.99", resolveClientIP(req2, trusted))
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	h := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, "max-age=31536000; includeSubDomains", w.Header().Get("Strict-Transport-Security"))
	require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	require.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	require.Equal(t, "strict-origin-when-cross-origin", w.Header().Get("Referrer-Policy"))
	require.NotEmpty(t, w.Header().Get("Permissions-Policy"))
}
