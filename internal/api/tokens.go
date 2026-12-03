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

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/store"
)

// createTokenRequest is the body of POST /api/v1/tokens. TTL is a Go
// duration string such as "1h"; empty selects enroll.DefaultTokenTTL.
type createTokenRequest struct {
	Group      string `json:"group"`
	TTL        string `json:"ttl"`
	Role       string `json:"role"`
	RelayGroup string `json:"relay_group"`
}

// createTokenHandler serves POST /api/v1/tokens: it creates a one-time
// join token bound to a group and returns the token together with the CA
// fingerprint agents need to pin the control plane. When no enrollment
// service is configured the endpoint reports 501.
//
// The AuditLog middleware already records token.create for this route;
// the handler must not write an audit entry itself.
func createTokenHandler(st *store.Store, svc *enroll.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "token service not configured")
			return
		}
		var req createTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		group := strings.TrimSpace(req.Group)
		if group == "" {
			writeError(w, http.StatusBadRequest, "group is required")
			return
		}
		var ttl time.Duration
		if req.TTL != "" {
			d, err := time.ParseDuration(req.TTL)
			if err != nil || d <= 0 {
				writeError(w, http.StatusBadRequest, `ttl must be a positive duration such as "1h"`)
				return
			}
			ttl = d
		}
		role := strings.TrimSpace(req.Role)
		if role == "" {
			role = "agent"
		}
		if role != "agent" && role != "relay" {
			writeError(w, http.StatusBadRequest, "role must be agent or relay")
			return
		}
		if role == "agent" && !isAccessModeAllowed(r.Context(), st, store.AccessModeAgent) {
			writeError(w, http.StatusForbidden, "当前系统策略已禁用常驻 Agent 接入模式")
			return
		}
		relayGroup := strings.TrimSpace(req.RelayGroup)
		if role == "relay" && relayGroup != "" {
			writeError(w, http.StatusBadRequest, "a relay token cannot bind a relay group")
			return
		}
		if relayGroup != "" {
			_, err := svc.Store.GetRelayGroup(r.Context(), relayGroup)
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "unknown relay group")
				return
			}
			if err != nil {
				slog.Error("api: relay group", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		token, err := svc.IssueToken(r.Context(), enroll.TokenSpec{
			Group: group, TTL: ttl, Role: role, RelayGroup: relayGroup,
		})
		if err != nil {
			slog.Error("api: create token", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var fingerprint string
		if svc.CA != nil {
			fingerprint = pki.Fingerprint(svc.CA.Cert)
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"token":          token,
			"ca_fingerprint": fingerprint,
		})
	}
}

// tokenView is the JSON representation of a join token in list responses.
// It deliberately carries no secret material: only the id (never the full
// "<id>.<secret>" token), group, expiry and usage timestamp.
type tokenView struct {
	ID        string     `json:"id"`
	Group     string     `json:"group"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at"`
}

// listTokensHandler serves GET /api/v1/tokens: all join tokens, newest
// first, without secrets.
func listTokensHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokens, err := st.ListJoinTokens(r.Context())
		if err != nil {
			slog.Error("api: list tokens", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]tokenView, 0, len(tokens))
		for _, t := range tokens {
			views = append(views, tokenView{
				ID:        t.ID,
				Group:     t.Group,
				ExpiresAt: t.ExpiresAt,
				UsedAt:    t.UsedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": views})
	}
}

// deleteTokenHandler serves DELETE /api/v1/tokens/{id}: it removes an
// unused join token (204). Unknown ids yield 404; already consumed tokens
// are kept as enrollment history and yield 409.
//
// The AuditLog middleware already records token.delete for this route;
// the handler must not write an audit entry itself.
func deleteTokenHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		err := st.DeleteJoinToken(r.Context(), id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "token not found")
		case errors.Is(err, store.ErrTokenUsed):
			writeError(w, http.StatusConflict, "token already used")
		case err != nil:
			slog.Error("api: delete token", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
