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
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// VendorRecorder is the terminal recorder passed into vendor account
// creation. It stays nil until the terminal plan supplies one. A nil
// recorder is refused once that check is in place.
var VendorRecorder auth.Recorder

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
		if err := auth.CreateVendorAccount(r.Context(), st, VendorRecorder, req.ApprovalID, sess.Username, req.Username, expires); err != nil {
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
