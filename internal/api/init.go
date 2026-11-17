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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"unicode"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// initPath is the first-run initialization endpoint. Like login it is
// exempt from session authentication and CSRF protection (the operator
// has neither a session nor a CSRF cookie yet) and owns its audit entry
// (system.init), so the AuditLog middleware skips it.
const initPath = "/api/v1/init"

// initTokenHashSetting names the setting holding hex(sha256(token)) of
// the pending initialization token. It must stay in sync with
// internal/server (bootstrap.go), which issues the token.
const initTokenHashSetting = "init_token_hash"

// maxInitBodyBytes caps the init request body, mirroring login.
const maxInitBodyBytes = 16 << 10 // 16 KiB

// minAdminPasswordLen is the minimum administrator password length. The
// password must also contain upper- and lower-case letters, a digit and
// a special character (see validateAdminPassword).
const minAdminPasswordLen = 12

// initMu serializes initialization attempts within this process so two
// concurrent requests cannot both pass the "users table empty" check.
// The control plane is a single process; the users primary key is the
// backstop against any other writer.
var initMu sync.Mutex

// initHandler serves POST /api/v1/init: it verifies the one-time
// initialization token printed at first startup (or issued by
// "opsx init-token"), creates the admin account and consumes the token.
// Once any user exists it answers 403 so initialization cannot be
// repeated. There is no default password: the operator chooses one here.
func initHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInitBodyBytes))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req struct {
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if req.Token == "" || req.Password == "" {
			writeError(w, http.StatusBadRequest, "token and password required")
			return
		}
		params := maskSecrets(body)

		initMu.Lock()
		defer initMu.Unlock()
		ctx := r.Context()

		// Already initialized: refuse before looking at the token so a
		// stale or guessed token can never recreate the admin account.
		n, err := st.CountUsers(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if n > 0 {
			auditInit(r, st, "anonymous", params, "denied")
			writeError(w, http.StatusForbidden, "already initialized")
			return
		}

		storedHash, err := st.GetSetting(ctx, initTokenHashSetting)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if errors.Is(err, store.ErrNotFound) || !validInitToken(req.Token, storedHash) {
			auditInit(r, st, "anonymous", params, "denied")
			writeError(w, http.StatusForbidden, "invalid initialization token")
			return
		}

		if err := validateAdminPassword(req.Password); err != nil {
			auditInit(r, st, "anonymous", params, "failure")
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			slog.Error("api: hash admin password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := st.CreateUser(ctx, store.User{
			Username:     "admin",
			PasswordHash: hash,
			Role:         "admin",
			CreatedAt:    time.Now(),
		}); err != nil {
			// A concurrent writer outside this process may have won the
			// race; the primary key conflict means "already initialized".
			if n, countErr := st.CountUsers(ctx); countErr == nil && n > 0 {
				auditInit(r, st, "anonymous", params, "denied")
				writeError(w, http.StatusForbidden, "already initialized")
				return
			}
			slog.Error("api: create admin user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		// Consume the one-time token. A failed delete is logged but does
		// not fail initialization: the non-empty users table already
		// blocks any repeat attempt.
		if err := st.DeleteSetting(ctx, initTokenHashSetting); err != nil {
			slog.Error("api: consume init token", "error", err)
		}
		auditInit(r, st, "admin", params, "success")
		writeJSON(w, http.StatusOK, map[string]string{"username": "admin"})
	}
}

// validInitToken reports whether token matches the stored hash. The
// token is 32 random bytes in hex; only its SHA-256 hash is persisted,
// and the comparison is constant-time.
func validInitToken(token, storedHash string) bool {
	if len(token) != 64 {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(storedHash)) == 1
}

// validateAdminPassword enforces the administrator password policy: at
// least 12 characters including an upper-case letter, a lower-case
// letter, a digit and a special character.
func validateAdminPassword(password string) error {
	if len([]rune(password)) < minAdminPasswordLen {
		return errors.New("密码至少 12 位，且需包含大小写字母、数字和特殊字符")
	}
	var upper, lower, digit, special bool
	for _, c := range password {
		switch {
		case unicode.IsUpper(c):
			upper = true
		case unicode.IsLower(c):
			lower = true
		case unicode.IsDigit(c):
			digit = true
		default:
			special = true
		}
	}
	if !upper || !lower || !digit || !special {
		return errors.New("密码至少 12 位，且需包含大小写字母、数字和特殊字符")
	}
	return nil
}

// auditInit writes the system.init audit entry. The handler owns this
// record (the AuditLog middleware skips initPath); params arrive with
// the token and password already masked. A failing audit write is
// logged but never alters the initialization response.
func auditInit(r *http.Request, st *store.Store, actor, params, result string) {
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "system.init",
		TargetType: "system",
		TargetID:   "admin",
		Params:     params,
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write audit log", "action", "system.init", "error", err)
	}
}