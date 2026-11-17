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

// Package api implements the REST API of the opsx management interface:
// Chi routing plus session authentication, CSRF protection and audit
// logging middleware. Agent-facing endpoints (/api/v1/agent/*) are served
// elsewhere and are not part of this router.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Paths of the authentication endpoints. They are exempt from session
// authentication (login must be reachable without a session) and from
// CSRF protection (login is how a client obtains its first CSRF token).
const (
	loginPath  = "/api/v1/auth/login"
	logoutPath = "/api/v1/auth/logout"
)

// RouterOptions configures NewRouter.
type RouterOptions struct {
	// SessionIdleTimeout is how long a session may stay inactive before
	// requests carrying it are rejected with 401. Zero or negative means
	// the default auth.SessionIdleTimeout (30 minutes).
	SessionIdleTimeout time.Duration
	// CSRFEnabled turns on double-submit-cookie CSRF protection for
	// mutating requests. It should be true in production.
	CSRFEnabled bool
}

// NewRouter assembles the management REST API. The middleware chain is
// Recoverer → Logger → CSRF → SessionAuth → AuditLog; login is exempt
// from CSRF and session authentication inside those middlewares.
//
// The authentication endpoints are implemented (Task 7); the remaining
// handlers are placeholders returning 501 until Task 8 replaces them.
func NewRouter(st *store.Store, opts RouterOptions) http.Handler {
	idleTimeout := opts.SessionIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = auth.SessionIdleTimeout
	}

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(requestLogger)
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})

	authHandlers := &authAPI{st: st}

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(CSRF(opts.CSRFEnabled))
		r.Use(SessionAuth(st, idleTimeout))
		r.Use(AuditLog(st))

		r.Post("/auth/login", authHandlers.login)
		r.Post("/auth/logout", authHandlers.logout)
		r.Get("/auth/me", authHandlers.me)

		r.Get("/nodes", notImplemented)
		r.Get("/nodes/{id}", notImplemented)
		r.Delete("/nodes/{id}", notImplemented)

		r.Post("/tokens", notImplemented)
		r.Get("/tokens", notImplemented)
		r.Delete("/tokens/{id}", notImplemented)

		r.Get("/metrics/query", notImplemented)
		r.Get("/audit/logs", notImplemented)
		r.Get("/openapi.json", notImplemented)
	})
	return r
}

// notImplemented is the placeholder handler for the resource routes
// until the real implementations land in Task 8.
func notImplemented(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotImplemented, "not implemented")
}

// writeError sends a JSON error body {"error": msg}, the error shape used
// by all management API endpoints.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeJSON sends v as a JSON response body with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
