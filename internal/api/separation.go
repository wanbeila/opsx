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

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

func getSeparationHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		on, err := separationOn(r, st)
		if err != nil {
			slog.Error("api: read separation setting", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		state := "off"
		if on {
			state = "on"
		}
		writeJSON(w, http.StatusOK, map[string]string{"separation": state})
	}
}

func enableSeparationHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Assignments map[string]string `json:"assignments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if err := st.EnableSeparation(r.Context(), req.Assignments); err != nil {
			if errors.Is(err, store.ErrSeparationIncomplete) {
				writeError(w, http.StatusBadRequest, "separation assignments incomplete")
				return
			}
			slog.Error("api: enable separation", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"separation": "on"})
	}
}

// disableSeparationHandler always refuses. Turning 三权分立 off is a
// local CLI action, not an API call.
func disableSeparationHandler(_ *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "forbidden")
	}
}

func separationOn(r *http.Request, st *store.Store) (bool, error) {
	value, err := st.GetSetting(r.Context(), store.SeparationSetting)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return value == "on", nil
}

// rejectDailyRole writes 400 when 三权分立 is on and role is a daily
// role. It returns false when the response is already written.
func rejectDailyRole(w http.ResponseWriter, r *http.Request, st *store.Store, role string) bool {
	if !authz.DailyRole(role) {
		return false
	}
	on, err := separationOn(r, st)
	if err != nil {
		slog.Error("api: read separation setting", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return true
	}
	if !on {
		return false
	}
	writeError(w, http.StatusBadRequest, "daily role rejected")
	return true
}
