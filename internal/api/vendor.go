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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// VendorRecorder is the session recorder passed into vendor account
// creation. When nil, createVendorAccountHandler defaults to an audit-backed
// recorder so vendor accounts work out of the box even with Web Terminal disabled.
var VendorRecorder auth.Recorder

type auditVendorRecorder struct {
	st *store.Store
}

func (r auditVendorRecorder) Open(sessionID, nodeID, actor string) error {
	return r.write("vendor.session.open", sessionID, nodeID, actor, 0)
}

func (r auditVendorRecorder) Append(sessionID string, p []byte) error {
	return r.write("vendor.session.append", sessionID, "", "vendor", len(p))
}

func (r auditVendorRecorder) Close(sessionID string) error {
	return r.write("vendor.session.close", sessionID, "", "vendor", 0)
}

func (r auditVendorRecorder) write(action, sessionID, nodeID, actor string, bytes int) error {
	if r.st == nil {
		return nil
	}
	params, _ := json.Marshal(map[string]any{
		"session_id": sessionID,
		"node_id":    nodeID,
		"bytes":      bytes,
	})
	return audit.Log(context.Background(), r.st, audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		Action:     action,
		TargetType: "vendor_session",
		TargetID:   sessionID,
		Params:     string(params),
		Result:     "success",
	})
}

type vendorAccountRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	ExpiresAt  string `json:"expires_at"`
	ApprovalID string `json:"approval_id"`
}

func createVendorAccountHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := SessionFromContext(r.Context())
		if sess == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLoginBodyBytes))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req vendorAccountRequest
		if err := auth.DecodeVendorRequest(body, nil); err != nil {
			if errors.Is(err, auth.ErrVendorDialback) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		req.ApprovalID = strings.TrimSpace(req.ApprovalID)
		if req.Username == "" {
			writeError(w, http.StatusBadRequest, "username required")
			return
		}
		expires, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil || expires.IsZero() {
			writeError(w, http.StatusBadRequest, auth.ErrVendorExpiryRequired.Error())
			return
		}
		if err := validateAdminPassword(r.Context(), st, req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		rec := VendorRecorder
		if rec == nil {
			rec = auditVendorRecorder{st: st}
		}
		if err := auth.CreateVendorAccount(r.Context(), st, rec, req.ApprovalID, sess.Username, req.Username, expires); err != nil {
			if errors.Is(err, auth.ErrVendorExpiryRequired) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if errors.Is(err, auth.ErrVendorApproval) || errors.Is(err, auth.ErrVendorNeedsRecorder) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			slog.Error("api: create vendor account", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			slog.Error("api: hash vendor password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := st.UpdateUserPassword(r.Context(), req.Username, hash); err != nil {
			slog.Error("api: set vendor password", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		created, err := st.GetUser(r.Context(), req.Username)
		if err != nil {
			slog.Error("api: read vendor account", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, userAccountView{
			Username: created.Username,
			Role:     created.Role,
			Scope:    created.Scope,
		})
	}
}
