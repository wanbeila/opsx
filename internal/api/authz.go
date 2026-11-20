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
	"errors"
	"log/slog"
	"net/http"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

// requireAction lets the request through when the session's user may
// perform action. No session, or a session whose account is gone, is 401.
// A role that lacks the action is 403.
func requireAction(st *store.Store, action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		if !authz.Allows(user.Role, action) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loadActionUser reads the user behind the session. It writes the error
// response and returns false when the caller should stop.
func loadActionUser(w http.ResponseWriter, r *http.Request, st *store.Store) (store.User, bool) {
	user, err := sessionUser(r, st)
	if errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return store.User{}, false
	}
	if err != nil {
		slog.Error("api: load session user", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return store.User{}, false
	}
	return user, true
}

// scopeAllows reports whether the session user may touch res. It writes
// the error response and returns false when the user cannot be loaded.
func scopeAllows(w http.ResponseWriter, r *http.Request, st *store.Store, res authz.Resource) (bool, bool) {
	user, ok := loadActionUser(w, r, st)
	if !ok {
		return false, false
	}
	return authz.ScopeAllows(user.Role, user.Scope, res), true
}
