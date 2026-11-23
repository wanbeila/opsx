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
	"net/url"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

func (a *authAPI) externalDB() auth.DB {
	return auth.DB{Store: a.st, Key: a.key}
}

// externalMethods tells the login page which external buttons to show.
// Empty issuer and LDAP URL leave both false, so the page stays the
// password form.
func (a *authAPI) externalMethods(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	oidc, err := a.st.GetSetting(ctx, auth.SettingOIDCIssuer)
	if errors.Is(err, store.ErrNotFound) {
		oidc = ""
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	ldap, err := a.st.GetSetting(ctx, auth.SettingLDAPURL)
	if errors.Is(err, store.ErrNotFound) {
		ldap = ""
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{
		"oidc": strings.TrimSpace(oidc) != "",
		"ldap": strings.TrimSpace(ldap) != "",
	})
}

func (a *authAPI) oidcStart(w http.ResponseWriter, r *http.Request) {
	redir, err := auth.BeginOIDC(r.Context(), a.externalDB())
	if errors.Is(err, auth.ErrOIDCDisabled) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		slog.Error("api: oidc start", "error", err)
		writeError(w, http.StatusBadGateway, "OIDC 暂时不可用")
		return
	}
	http.Redirect(w, r, redir, http.StatusFound)
}

func (a *authAPI) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("error") != "" {
		a.auditAuth(r, "user.login", "oidc", `{"provider":"oidc"}`, "failure")
		http.Redirect(w, r, "/login?error="+url.QueryEscape("OIDC 登录被拒绝"), http.StatusFound)
		return
	}
	id, err := auth.FinishOIDC(r.Context(), a.externalDB(), r.URL.Query().Get("code"), r.URL.Query().Get("state"))
	if err != nil {
		slog.Error("api: oidc callback", "error", err)
		a.auditAuth(r, "user.login", "oidc", `{"provider":"oidc"}`, "failure")
		http.Redirect(w, r, "/login?error="+url.QueryEscape(publicExternalError(err)), http.StatusFound)
		return
	}
	a.completeExternalLogin(w, r, id, `{"provider":"oidc"}`, true)
}

// completeExternalLogin turns the id from FinishOIDC or LoginLDAP into
// the same TOTP challenge, enroll session, or full session as password login.
func (a *authAPI) completeExternalLogin(w http.ResponseWriter, r *http.Request, id, params string, browser bool) {
	ctx := r.Context()
	if username, err := a.st.LoginChallengeUsername(ctx, id, time.Now()); err == nil {
		a.auditAuth(r, "user.login", username, params, "totp_required")
		if browser {
			http.Redirect(w, r, "/login?challenge="+url.QueryEscape(id), http.StatusFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"challenge":     id,
		})
		return
	}
	if sess, err := auth.GetSession(ctx, a.st, id); err == nil && sess.Purpose == "enroll" {
		csrfToken, err := auth.GenerateCSRFToken()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := a.st.ClearLoginFailures(ctx, sess.Username); err != nil {
			slog.Error("api: clear login failures", "username", sess.Username, "error", err)
		}
		auth.SetSessionCookie(w, sess.ID)
		auth.SetCSRFCookie(w, csrfToken)
		a.auditAuth(r, "user.login", sess.Username, params, "enrollment_required")
		if browser {
			http.Redirect(w, r, "/security", http.StatusFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"enrollment_required": true,
			"username":            sess.Username,
			"csrf_token":          csrfToken,
		})
		return
	}
	user, err := a.st.GetUser(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		a.auditAuth(r, "user.login", "external", params, "failure")
		if browser {
			http.Redirect(w, r, "/login?error="+url.QueryEscape("外部登录失败"), http.StatusFound)
			return
		}
		writeError(w, http.StatusUnauthorized, "外部登录失败")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if browser {
		a.acceptExternalUser(w, r, user.Username, params)
		return
	}
	a.finishLogin(w, r, user.Username, params, false)
}

// acceptExternalUser issues a full session and sends the browser to the app.
func (a *authAPI) acceptExternalUser(w http.ResponseWriter, r *http.Request, username, params string) {
	ctx := r.Context()
	if err := a.st.ClearLoginFailures(ctx, username); err != nil {
		slog.Error("api: clear login failures", "username", username, "error", err)
	}
	if err := a.st.UpdateUserLastLogin(ctx, username, time.Now()); err != nil {
		slog.Error("api: update last login", "username", username, "error", err)
	}
	if _, err := a.issueSession(w, r, username, false); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.auditAuth(r, "user.login", username, params, "success")
	http.Redirect(w, r, "/nodes", http.StatusFound)
}

func (a *authAPI) ldapLogin(w http.ResponseWriter, r *http.Request) {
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
	params := `{"provider":"ldap"}`
	count, last, err := a.st.GetLoginFailures(ctx, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if count > 0 && time.Since(last) >= loginFailureWindow {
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
	id, err := auth.LoginLDAP(ctx, a.externalDB(), req.Username, req.Password)
	switch {
	case errors.Is(err, auth.ErrLDAPDisabled):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		slog.Error("api: ldap login", "username", req.Username, "error", err)
		a.auditAuth(r, "user.login", req.Username, params, "failure")
		if errors.Is(err, auth.ErrExternalIdentityUnknown) || errors.Is(err, auth.ErrLDAPTLS) {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	a.completeExternalLogin(w, r, id, params, false)
}

func publicExternalError(err error) string {
	switch {
	case errors.Is(err, auth.ErrExternalIdentityUnknown),
		errors.Is(err, auth.ErrOIDCDisabled),
		errors.Is(err, auth.ErrOIDCState),
		errors.Is(err, auth.ErrLDAPDisabled),
		errors.Is(err, auth.ErrLDAPTLS):
		return err.Error()
	default:
		return "外部登录失败"
	}
}
