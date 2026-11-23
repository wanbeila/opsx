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

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

// requireAction lets the request through when the session's user may
// perform action. No session, or a session whose account is gone, is 401.
// A role that lacks the action is 403. Routes that are not tagged with an
// environment still reject a binding that names environments, because
// those resources have no environment to match.
func requireAction(st *store.Store, action string, next http.Handler) http.Handler {
	return requireActionEnv(st, action, false, next)
}

// requireDeploymentAction is requireAction for deployment routes. A
// binding that names environments is filtered per deployment instead of
// rejected before the handler runs. A binding with no environment still
// sees every environment.
func requireDeploymentAction(st *store.Store, action string, next http.Handler) http.Handler {
	return requireActionEnv(st, action, true, next)
}

func requireActionEnv(st *store.Store, action string, deploymentRoute bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		if !authz.Allows(user.Role, action) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if !deploymentRoute && !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{}) {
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

// requireNodeScope returns 404 when the node in the URL is outside the
// session user's group scope. Missing nodes are also 404.
func requireNodeScope(st *store.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: scope node", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireDeploymentScope returns 404 when the deployment id in the URL
// is outside the session user's deployment or environment scope.
func requireDeploymentScope(st *store.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := st.GetDeployment(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			// The row is gone. Callers who may name this id still reach the
			// handler, which reports 501, 404, or an approval conflict.
			// A binding that excludes the id is told it does not exist.
			if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: id}) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			slog.Error("api: scope deployment", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: rec.ID, Env: rec.Environment}) {
			writeError(w, http.StatusNotFound, "deployment not found")
			return
		}
		next.ServeHTTP(w, r)
	})
}
