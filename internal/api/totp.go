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
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

func sixDigitCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// verifyStepUpTOTP requires a fresh 6-digit TOTP code from the session
// user before a signing operation. It writes the error response and
// returns false when the check fails. A false result from AdvanceTotpStep
// means this step was already accepted.
func verifyStepUpTOTP(w http.ResponseWriter, r *http.Request, st *store.Store, master seal.Key, code string) bool {
	if master == (seal.Key{}) {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return false
	}
	user, err := sessionUser(r, st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	if err != nil {
		slog.Error("api: step-up session user", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !sixDigitCode(code) {
		writeError(w, http.StatusBadRequest, "code must be 6 digits")
		return false
	}
	rec, err := st.GetTotp(r.Context(), user.Username)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	if err != nil {
		slog.Error("api: step-up totp", "username", user.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !rec.Enabled {
		writeError(w, http.StatusForbidden, "请先在「个人安全」开启两步验证（TOTP）后再执行签名操作")
		return false
	}
	raw, err := auth.OpenSecret(master, user.Username, rec.Secret, false)
	if err != nil {
		slog.Error("api: step-up open totp secret", "username", user.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	step, ok := auth.Verify(raw, code, time.Now(), rec.LastStep)
	if !ok {
		writeError(w, http.StatusUnauthorized, "验证码无效或已使用，请等待下一个动态码")
		return false
	}
	advanced, err := st.AdvanceTotpStep(r.Context(), user.Username, step)
	if err != nil {
		slog.Error("api: step-up advance totp", "username", user.Username, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !advanced {
		writeError(w, http.StatusUnauthorized, "验证码无效或已使用，请等待下一个动态码")
		return false
	}
	return true
}

// loginTotp completes a password login that stopped at the TOTP challenge.
func (a *authAPI) loginTotp(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !sixDigitCode(req.Code) {
		writeError(w, http.StatusBadRequest, "code must be 6 digits")
		return
	}
	if !a.hasMasterKey() {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return
	}
	ctx := r.Context()
	username, err := a.st.ConsumeLoginChallenge(ctx, req.Challenge, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	count, last, err := a.st.GetLoginFailures(ctx, username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if count > 0 && time.Since(last) >= loginFailureWindow {
		if err := a.st.ClearLoginFailures(ctx, username); err != nil {
			slog.Error("api: clear expired login failures", "username", username, "error", err)
		}
		count = 0
	}
	if count >= maxLoginFailures {
		a.auditAuth(r, "user.login", username, maskSecrets(body), "failure")
		writeError(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	rec, err := a.st.GetTotp(ctx, username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	raw, err := auth.OpenSecret(a.key, username, rec.Secret, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	step, ok := auth.Verify(raw, req.Code, time.Now(), rec.LastStep)
	if !ok {
		if err := a.st.RecordLoginFailure(ctx, username); err != nil {
			slog.Error("api: record login failure", "username", username, "error", err)
		}
		a.auditAuth(r, "user.login", username, maskSecrets(body), "failure")
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	advanced, err := a.st.AdvanceTotpStep(ctx, username, step)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !advanced {
		if err := a.st.RecordLoginFailure(ctx, username); err != nil {
			slog.Error("api: record login failure", "username", username, "error", err)
		}
		a.auditAuth(r, "user.login", username, maskSecrets(body), "failure")
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	if err := a.st.ClearLoginFailures(ctx, username); err != nil {
		slog.Error("api: clear login failures", "username", username, "error", err)
	}
	if err := a.st.UpdateUserLastLogin(ctx, username, time.Now()); err != nil {
		slog.Error("api: update last login", "username", username, "error", err)
	}
	if _, err := auth.LoginVendor(ctx, a.st, username); err != nil {
		if errors.Is(err, auth.ErrVendorExpired) || errors.Is(err, auth.ErrVendorNeedsTOTP) {
			a.auditAuth(r, "user.login", username, maskSecrets(body), "failure")
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	csrfToken, err := a.issueSession(w, r, username, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.auditAuth(r, "user.login", username, maskSecrets(body), "success")
	writeJSON(w, http.StatusOK, map[string]string{
		"username":   username,
		"csrf_token": csrfToken,
	})
}

func (a *authAPI) totpStatus(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rec, err := a.st.GetTotp(r.Context(), user.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": rec.Enabled})
}

func (a *authAPI) totpBegin(w http.ResponseWriter, r *http.Request) {
	if !a.hasMasterKey() {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return
	}
	user, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rec, err := a.st.GetTotp(r.Context(), user.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if rec.Enabled {
		writeError(w, http.StatusConflict, "totp already enabled")
		return
	}
	raw, encoded, err := auth.GenerateSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	blob, err := auth.SealSecret(a.key, user.Username, raw, true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := a.st.SetTotpPending(r.Context(), user.Username, blob); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      encoded,
		"otpauth_uri": auth.KeyURI(user.Username, encoded),
	})
}

func (a *authAPI) totpConfirm(w http.ResponseWriter, r *http.Request) {
	if !a.hasMasterKey() {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !sixDigitCode(req.Code) {
		writeError(w, http.StatusBadRequest, "code must be 6 digits")
		return
	}
	user, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	rec, err := a.st.GetTotp(r.Context(), user.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	raw, err := auth.OpenSecret(a.key, user.Username, rec.Pending, true)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	step, ok := auth.Verify(raw, req.Code, time.Now(), 0)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	sealed, err := auth.SealSecret(a.key, user.Username, raw, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := a.st.ConfirmTotp(r.Context(), user.Username, sealed, step); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if sess := SessionFromContext(r.Context()); sess != nil && sess.Purpose == "enroll" {
		if err := a.st.SetLoginSessionPurpose(r.Context(), sess.ID, "full"); err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": true})
}

func (a *authAPI) totpPolicy(w http.ResponseWriter, r *http.Request) {
	required, err := a.totpRequired(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"required": required})
}

func (a *authAPI) setTotpPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Required bool `json:"required"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx := r.Context()
	if !req.Required {
		if err := a.st.DeleteSetting(ctx, store.TotpRequiredSetting); err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"required": false})
		return
	}
	users, err := a.st.ListUsers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	for _, user := range users {
		if !authz.ManagementRole(user.Role) {
			continue
		}
		rec, err := a.st.GetTotp(ctx, user.Username)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !rec.Enabled {
			writeError(w, http.StatusConflict, "management users must enroll first")
			return
		}
	}
	if err := a.st.PutSetting(ctx, store.TotpRequiredSetting, "on"); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"required": true})
}

func (a *authAPI) totpDisable(w http.ResponseWriter, r *http.Request) {
	user, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	required, err := a.totpRequired(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if required && authz.ManagementRole(user.Role) {
		writeError(w, http.StatusForbidden, "totp required for this role")
		return
	}
	if !a.hasMasterKey() {
		writeError(w, http.StatusInternalServerError, "master key unavailable")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !sixDigitCode(req.Code) {
		writeError(w, http.StatusBadRequest, "code must be 6 digits")
		return
	}
	rec, err := a.st.GetTotp(r.Context(), user.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	raw, err := auth.OpenSecret(a.key, user.Username, rec.Secret, false)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	if _, ok := auth.Verify(raw, req.Code, time.Now(), rec.LastStep); !ok {
		writeError(w, http.StatusUnauthorized, "invalid code")
		return
	}
	if err := a.st.ClearTotp(r.Context(), user.Username); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": false})
}

func (a *authAPI) totpReset(w http.ResponseWriter, r *http.Request) {
	caller, err := sessionUser(r, a.st)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, auth.ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	username := chi.URLParam(r, "username")
	if username == caller.Username {
		writeError(w, http.StatusBadRequest, "reset your own totp with a code")
		return
	}
	if err := a.st.ClearTotp(r.Context(), username); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": false})
}

func (a *authAPI) totpRequired(r *http.Request) (bool, error) {
	val, err := a.st.GetSetting(r.Context(), store.TotpRequiredSetting)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return val == "on", nil
}
