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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// seedAdmin creates the admin user with the given password.
func seedAdmin(t *testing.T, st *store.Store, password string) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(context.Background(), store.User{
		Username:     "admin",
		PasswordHash: hash,
		Role:         roleAdmin,
		CreatedAt:    time.Now().Truncate(time.Millisecond),
	}))
}

// loginRequest builds a POST /api/v1/auth/login request.
func loginRequest(username, password string) *http.Request {
	body, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		panic(err)
	}
	return httptest.NewRequest(http.MethodPost, loginPath, bytes.NewReader(body))
}

// doLogin performs one login attempt and returns the recorded response.
func doLogin(t *testing.T, h http.Handler, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, loginRequest(username, password))
	return w
}

// responseCookie extracts a named cookie from the response Set-Cookie
// headers, failing the test when it is absent.
func responseCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("response has no %s cookie", name)
	return nil
}

// loginError decodes the {"error": ...} body of a failed request.
func loginError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Error
}

// auditEntries lists every audit record written so far.
func auditEntries(t *testing.T, st *store.Store) []audit.StoredEntry {
	t.Helper()
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	return entries
}

func TestLoginSuccess(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})

	w := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		Username  string `json:"username"`
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, "admin", resp.Username)
	require.Len(t, resp.CSRFToken, 64, "csrf_token must be 64 hex characters")

	sessCookie := responseCookie(t, w, auth.SessionCookieName)
	require.NotEmpty(t, sessCookie.Value)
	require.True(t, sessCookie.HttpOnly)
	require.True(t, sessCookie.Secure)
	require.Equal(t, http.SameSiteStrictMode, sessCookie.SameSite)

	csrfCookie := responseCookie(t, w, auth.CSRFCookieName)
	require.Equal(t, resp.CSRFToken, csrfCookie.Value)
	require.False(t, csrfCookie.HttpOnly, "frontend JS must read the CSRF cookie")

	// The session is persisted and usable.
	_, err := st.GetLoginSession(context.Background(), sessCookie.Value)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), &auth.Session{ID: sessCookie.Value})
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, req)
	require.Equal(t, http.StatusOK, mw.Code)

	// Successful login stamps last_login_at and leaves no failure counter.
	user, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.NotNil(t, user.LastLoginAt)
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// Exactly one audit entry: user.login success with the password masked.
	entries := auditEntries(t, st)
	require.Len(t, entries, 1)
	e := entries[0]
	require.Equal(t, "user.login", e.Action)
	require.Equal(t, "admin", e.Actor)
	require.Equal(t, "user", e.TargetType)
	require.Equal(t, "admin", e.TargetID)
	require.Equal(t, "success", e.Result)
	require.Contains(t, e.Params, "admin")
	require.Contains(t, e.Params, "***")
	require.NotContains(t, e.Params, "correct-password")
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestLoginRejectWrongPassword(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{})

	w := doLogin(t, h, "admin", "wrong-password")
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Equal(t, "invalid username or password", loginError(t, w))

	// Unknown usernames get the identical error (no user enumeration).
	w = doLogin(t, h, "ghost", "wrong-password")
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Equal(t, "invalid username or password", loginError(t, w))

	// Both failures are counted and audited.
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	count, _, err = st.GetLoginFailures(context.Background(), "ghost")
	require.NoError(t, err)
	require.Equal(t, 1, count)

	entries := auditEntries(t, st)
	require.Len(t, entries, 2)
	for _, e := range entries {
		require.Equal(t, "user.login", e.Action)
		require.Equal(t, "failure", e.Result)
		require.NotContains(t, e.Params, "wrong-password")
	}
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestLoginLocksAfterFiveFailures(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{})

	for i := 0; i < maxLoginFailures; i++ {
		w := doLogin(t, h, "admin", "wrong-password")
		require.Equal(t, http.StatusUnauthorized, w.Code, "attempt %d", i+1)
	}

	// The sixth attempt is locked out even with the correct password.
	w := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	require.Equal(t, "too many login attempts, try again later", loginError(t, w))

	// Locked attempts do not extend the lockout: the counter stays at 5.
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, maxLoginFailures, count)

	// Once the window elapses since the last counted failure, the streak
	// resets and the correct password works again.
	_, err = st.DB().ExecContext(context.Background(),
		`UPDATE login_failures SET last_failure_at = ? WHERE username = ?`,
		time.Now().Add(-loginFailureWindow-time.Minute).UnixMilli(), "admin")
	require.NoError(t, err)
	w = doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	count, _, err = st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 0, count, "successful login must clear the failure counter")
}

func TestLoginRegeneratesSessionID(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{})

	w1 := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w1.Code)
	id1 := responseCookie(t, w1, auth.SessionCookieName).Value

	// Second login presents the first session cookie.
	req := loginRequest("admin", "correct-password")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: id1})
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req)
	require.Equal(t, http.StatusOK, w2.Code)
	id2 := responseCookie(t, w2, auth.SessionCookieName).Value

	require.NotEqual(t, id1, id2, "each login must issue a fresh session ID")

	// The previous session is destroyed (session fixation prevention).
	_, err := st.GetLoginSession(context.Background(), id1)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = st.GetLoginSession(context.Background(), id2)
	require.NoError(t, err)

	// The old cookie no longer authenticates; the new one does.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), &auth.Session{ID: id1})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), &auth.Session{ID: id2})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestLogoutClearsSession(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})

	w := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	sessCookie := responseCookie(t, w, auth.SessionCookieName)
	csrfToken := responseCookie(t, w, auth.CSRFCookieName).Value

	req := withSession(httptest.NewRequest(http.MethodPost, logoutPath, nil), &auth.Session{ID: sessCookie.Value})
	withCSRF(req, csrfToken)
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, req)
	require.Equal(t, http.StatusNoContent, lw.Code)

	// Both cookies are expired.
	for _, name := range []string{auth.SessionCookieName, auth.CSRFCookieName} {
		c := responseCookie(t, lw, name)
		require.Empty(t, c.Value, "%s must be cleared", name)
		require.Negative(t, c.MaxAge, "%s must be expired", name)
	}

	// The session is gone from the store.
	_, err := st.GetLoginSession(context.Background(), sessCookie.Value)
	require.ErrorIs(t, err, store.ErrNotFound)

	// The old cookie no longer authenticates.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), &auth.Session{ID: sessCookie.Value})
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, req)
	require.Equal(t, http.StatusUnauthorized, mw.Code)

	// Audit: user.login success followed by user.logout success, written
	// by the handlers (the middleware skips both routes).
	entries := auditEntries(t, st)
	require.Len(t, entries, 2)
	require.Equal(t, "user.logout", entries[0].Action) // newest first
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
	require.Equal(t, "user.login", entries[1].Action)
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestMeReturnsSessionUser(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{})

	w := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	sessCookie := responseCookie(t, w, auth.SessionCookieName)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), &auth.Session{ID: sessCookie.Value})
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, req)
	require.Equal(t, http.StatusOK, mw.Code)

	var resp struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	require.NoError(t, json.Unmarshal(mw.Body.Bytes(), &resp))
	require.Equal(t, "admin", resp.Username)
	require.Equal(t, "admin", resp.Role)
}

func TestLoginRejectsMalformedBody(t *testing.T) {
	st := openTestStore(t)
	seedAdmin(t, st, "correct-password")
	h := NewRouter(st, RouterOptions{})

	for _, body := range []string{`{}`, `{"username":"admin"}`, `not-json`, `{"username":"","password":"x"}`} {
		req := httptest.NewRequest(http.MethodPost, loginPath, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code, "body %s", body)
	}

	// Malformed requests are rejected before authentication: no failure
	// counters and no audit entries.
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 0, count)
	require.Empty(t, auditEntries(t, st))
}
