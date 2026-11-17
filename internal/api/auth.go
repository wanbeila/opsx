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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Login lockout policy: maxLoginFailures consecutive failures within
// loginFailureWindow lock the username until the window elapses since
// the last counted failure. Attempts rejected with 429 are not counted,
// so hammering a locked account cannot extend the lockout indefinitely.
const (
	maxLoginFailures   = 5
	loginFailureWindow = 15 * time.Minute
)

// maxLoginBodyBytes caps the login request body; credentials never need
// more, and the cap bounds the work spent on hostile payloads.
const maxLoginBodyBytes = 16 << 10 // 16 KiB

// authAPI implements the authentication endpoints. Login and logout own
// their audit entries (user.login / user.logout); the AuditLog
// middleware skips both routes to avoid double records.
type authAPI struct {
	st *store.Store
}

// login authenticates username/password, enforces the failure lockout
// and issues a fresh session plus CSRF token on success.
func (a *authAPI) login(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password required")
		return
	}
	ctx := r.Context()
	params := maskSecrets(body)

	count, last, err := a.st.GetLoginFailures(ctx, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if count > 0 && time.Since(last) >= loginFailureWindow {
		// The failure streak expired: start counting from zero again.
		if err := a.st.ClearLoginFailures(ctx, req.Username); err != nil {
			slog.Error("api: clear expired login failures", "username", req.Username, "error", err)
		}
		count = 0
	}
	if count >= maxLoginFailures {
		a.auditAuth(r, "user.login", req.Username, params, "failure")
		writeError(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}

	user, err := a.st.GetUser(ctx, req.Username)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Spend the same Argon2id work as for a known user so response
		// timing does not reveal whether the username exists.
		if h := dummyPasswordHash(); h != nil {
			_, _ = auth.ComparePassword(req.Password, h)
		}
		a.loginFailed(w, r, req.Username, params)
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	ok, err := auth.ComparePassword(req.Password, user.PasswordHash)
	if err != nil {
		slog.Error("api: compare password", "username", req.Username, "error", err)
	}
	if !ok {
		a.loginFailed(w, r, req.Username, params)
		return
	}

	if err := a.st.ClearLoginFailures(ctx, req.Username); err != nil {
		slog.Error("api: clear login failures", "username", req.Username, "error", err)
	}
	if err := a.st.UpdateUserLastLogin(ctx, req.Username, time.Now()); err != nil {
		slog.Error("api: update last login", "username", req.Username, "error", err)
	}

	// Regenerate the session on every login: destroy any session the
	// request presented and issue a fresh random ID, so a pre-set or
	// stolen session ID can never survive authentication (session
	// fixation prevention).
	if cookie, err := r.Cookie(auth.SessionCookieName); err == nil && cookie.Value != "" {
		if old, err := auth.GetSession(ctx, a.st, cookie.Value); err == nil {
			if err := old.Destroy(ctx, a.st); err != nil && !errors.Is(err, store.ErrNotFound) {
				slog.Error("api: destroy previous session", "error", err)
			}
		}
	}
	sess, err := auth.CreateSession(ctx, a.st, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	csrfToken, err := auth.GenerateCSRFToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	auth.SetSessionCookie(w, sess.ID)
	auth.SetCSRFCookie(w, csrfToken)
	a.auditAuth(r, "user.login", req.Username, params, "success")
	writeJSON(w, http.StatusOK, map[string]string{
		"username":   req.Username,
		"csrf_token": csrfToken,
	})
}

// loginFailed records the failure, audits it and answers with the
// uniform credential error (unknown username and wrong password are
// deliberately indistinguishable).
func (a *authAPI) loginFailed(w http.ResponseWriter, r *http.Request, username, params string) {
	if err := a.st.RecordLoginFailure(r.Context(), username); err != nil {
		slog.Error("api: record login failure", "username", username, "error", err)
	}
	a.auditAuth(r, "user.login", username, params, "failure")
	writeError(w, http.StatusUnauthorized, "invalid username or password")
}

// logout destroys the authenticated session and clears both cookies.
// It is idempotent: an already-destroyed session still yields success.
func (a *authAPI) logout(w http.ResponseWriter, r *http.Request) {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		// Defensive: SessionAuth rejects unauthenticated logout first.
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := sess.Destroy(r.Context(), a.st); err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	clearAuthCookies(w)
	a.auditAuth(r, "user.logout", sess.Username, "", "success")
	w.WriteHeader(http.StatusNoContent)
}

// me returns the username and role of the authenticated user.
func (a *authAPI) me(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeUser(w, http.StatusOK, user)
}

// auditAuth writes a user.login / user.logout audit entry. A failing
// audit write is logged but never alters the authentication response.
func (a *authAPI) auditAuth(r *http.Request, action, username, params, result string) {
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      username,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "user",
		TargetID:   username,
		Params:     params,
		Result:     result,
	}
	if err := audit.Log(r.Context(), a.st, entry); err != nil {
		slog.Error("api: write audit log", "action", action, "error", err)
	}
}

// clearAuthCookies expires the session and CSRF cookies with the same
// attributes they were set with, so browsers remove them.
func clearAuthCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// dummyPasswordHash lazily computes a valid Argon2id hash used to verify
// passwords of unknown usernames, equalizing response timing between
// "no such user" and "wrong password".
var dummyPasswordHash = sync.OnceValue(func() []byte {
	h, err := auth.HashPassword("opsx-dummy-password")
	if err != nil {
		slog.Error("api: generate dummy password hash", "error", err)
		return nil
	}
	return h
})
