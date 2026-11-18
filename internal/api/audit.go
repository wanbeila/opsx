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
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Defaults and limits for GET /api/v1/audit/logs. Without explicit bounds
// the last 24 hours are returned; at most maxAuditLimit records per call.
const (
	defaultAuditWindow = 24 * time.Hour
	defaultAuditLimit  = 100
	maxAuditLimit      = 1000
)

// auditLogView is the JSON representation of one audit record. The hash
// chain links are internal integrity data and are not exposed.
type auditLogView struct {
	ID         int64     `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Actor      string    `json:"actor"`
	SourceIP   string    `json:"source_ip"`
	Action     string    `json:"action"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	Params     string    `json:"params"`
	Result     string    `json:"result"`
}

// listAuditLogsHandler serves
// GET /api/v1/audit/logs?start=<rfc3339>&end=<rfc3339>&limit=100:
// audit records with start <= timestamp <= end, newest first. start
// defaults to end minus 24h, end to now, limit to 100 (capped at 1000).
func listAuditLogsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		end, ok := timeParam(w, r, "end", time.Now())
		if !ok {
			return
		}
		start, ok := timeParam(w, r, "start", end.Add(-defaultAuditWindow))
		if !ok {
			return
		}
		if start.After(end) {
			writeError(w, http.StatusBadRequest, "start must not be after end")
			return
		}
		limit := defaultAuditLimit
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				writeError(w, http.StatusBadRequest, "limit must be a positive integer")
				return
			}
			limit = min(n, maxAuditLimit)
		}
		entries, err := audit.List(r.Context(), st, start, end, limit)
		if err != nil {
			slog.Error("api: list audit logs", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		logs := make([]auditLogView, 0, len(entries))
		for _, e := range entries {
			logs = append(logs, auditLogView{
				ID:         e.ID,
				Timestamp:  e.Timestamp,
				Actor:      e.Actor,
				SourceIP:   e.SourceIP,
				Action:     e.Action,
				TargetType: e.TargetType,
				TargetID:   e.TargetID,
				Params:     e.Params,
				Result:     e.Result,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
	}
}

// verifyAuditChainHandler serves POST /api/v1/audit/verify: it recomputes
// the audit hash chain and reports whether it is intact. A broken chain
// returns valid=false with the verification error message.
func verifyAuditChainHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := audit.VerifyChain(r.Context(), st)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"valid": true})
	}
}
