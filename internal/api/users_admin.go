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
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

type userAccountView struct {
	Username    string      `json:"username"`
	Role        string      `json:"role"`
	Scope       authz.Scope `json:"scope"`
	TotpEnabled bool        `json:"totp_enabled"`
	Email       string      `json:"email"`
}

func listUsersHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		users, err := st.ListUsers(r.Context())
		if err != nil {
			slog.Error("api: list users", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]userAccountView, 0, len(users))
		for _, u := range users {
			rec, err := st.GetTotp(r.Context(), u.Username)
			if err != nil {
				slog.Error("api: list users totp", "username", u.Username, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, userAccountView{
				Username:    u.Username,
				Role:        u.Role,
				Scope:       u.Scope,
				TotpEnabled: rec.Enabled,
				Email:       u.Email,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": views})
	}
}

type createUserRequest struct {
	Username string      `json:"username"`
	Password string      `json:"password"`
	Role     string      `json:"role"`
	Scope    authz.Scope `json:"scope"`
	Email    string      `json:"email"`
}

func createUserHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createUserRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if req.Username == "" {
			writeError(w, http.StatusBadRequest, "username required")
			return
		}
		if !authz.KnownRole(req.Role) {
			writeError(w, http.StatusBadRequest, "unknown role")
			return
		}
		if rejectDailyRole(w, r, st, req.Role) {
			return
		}
		if err := validateAdminPassword(r.Context(), st, req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		email, err := normalizeUserEmail(req.Email)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			slog.Error("api: hash user password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		err = st.CreateUser(r.Context(), store.User{
			Username:     req.Username,
			PasswordHash: hash,
			Role:         req.Role,
			CreatedAt:    time.Now(),
			Scope:        req.Scope,
			Email:        email,
		})
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				writeError(w, http.StatusConflict, "user exists")
				return
			}
			slog.Error("api: create user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		created, err := st.GetUser(r.Context(), req.Username)
		if err != nil {
			slog.Error("api: read created user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, userAccountView{
			Username: created.Username,
			Role:     created.Role,
			Scope:    created.Scope,
			Email:    created.Email,
		})
	}
}

type patchUserRequest struct {
	Role  *string      `json:"role"`
	Scope *authz.Scope `json:"scope"`
	Email *string      `json:"email"`
}

func patchUserHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username := chi.URLParam(r, "username")
		var req patchUserRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		current, err := st.GetUser(r.Context(), username)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		if err != nil {
			slog.Error("api: get user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		nextRole := current.Role
		if req.Role != nil {
			nextRole = *req.Role
		}
		if !authz.KnownRole(nextRole) {
			writeError(w, http.StatusBadRequest, "unknown role")
			return
		}
		if rejectDailyRole(w, r, st, nextRole) {
			return
		}
		nextScope := current.Scope
		if req.Scope != nil {
			nextScope = *req.Scope
		}
		if !keepsAManager(w, r, st, username, nextRole) {
			return
		}
		if err := st.UpdateUserRole(r.Context(), username, nextRole, nextScope); err != nil {
			slog.Error("api: update user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if req.Email != nil {
			email, err := normalizeUserEmail(*req.Email)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := st.SetUserEmail(r.Context(), username, email); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					writeError(w, http.StatusConflict, "email exists")
					return
				}
				slog.Error("api: set user email", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		updated, err := st.GetUser(r.Context(), username)
		if err != nil {
			slog.Error("api: read updated user", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, userAccountView{
			Username: updated.Username,
			Role:     updated.Role,
			Scope:    updated.Scope,
			Email:    updated.Email,
		})
	}
}

// keepsAManager writes 400 when applying nextRole to username would leave
// nobody who can manage users. The check uses Allows, not a hard-coded
// role name.
func keepsAManager(w http.ResponseWriter, r *http.Request, st *store.Store, username, nextRole string) bool {
	users, err := st.ListUsers(r.Context())
	if err != nil {
		slog.Error("api: list users for manager check", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if managerCountAllows(users, username, nextRole) {
		return true
	}
	writeError(w, http.StatusBadRequest, "last user manager")
	return false
}

func normalizeUserEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	if email == "" {
		return "", nil
	}
	if strings.ContainsAny(email, " \t") || !strings.Contains(email, "@") {
		return "", errors.New("invalid email")
	}
	return email, nil
}

func managerCountAllows(users []store.User, username, nextRole string) bool {
	managers := 0
	for _, u := range users {
		role := u.Role
		if u.Username == username {
			role = nextRole
		}
		if authz.Allows(role, "user.manage") {
			managers++
		}
	}
	return managers > 0
}
