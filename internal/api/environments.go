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

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/store"
)

type environmentBody struct {
	Name        string `json:"name"`
	PromoteFrom string `json:"promote_from"`
	WindowJSON  string `json:"window_json"`
	FreezeJSON  string `json:"freeze_json"`
}

func environmentView(e store.Environment) environmentBody {
	return environmentBody{
		Name:        e.Name,
		PromoteFrom: e.PromoteFrom,
		WindowJSON:  e.WindowJSON,
		FreezeJSON:  e.FreezeJSON,
	}
}

func listEnvironmentsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		envs, err := st.ListEnvironments(r.Context())
		if err != nil {
			slog.Error("api: list environments", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]environmentBody, 0, len(envs))
		for _, e := range envs {
			views = append(views, environmentView(e))
		}
		writeJSON(w, http.StatusOK, map[string]any{"environments": views})
	}
}

func createEnvironmentHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req environmentBody
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		env := store.Environment{
			Name:        strings.TrimSpace(req.Name),
			PromoteFrom: strings.TrimSpace(req.PromoteFrom),
			WindowJSON:  strings.TrimSpace(req.WindowJSON),
			FreezeJSON:  strings.TrimSpace(req.FreezeJSON),
		}
		if env.Name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		if err := validateEnvironmentPolicy(env); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.CreateEnvironment(r.Context(), env); err != nil {
			if errors.Is(err, store.ErrEnvironmentExists) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			slog.Error("api: create environment", "name", env.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, environmentView(env))
	}
}

func updateEnvironmentHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req environmentBody
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		env := store.Environment{
			Name:        chi.URLParam(r, "name"),
			PromoteFrom: strings.TrimSpace(req.PromoteFrom),
			WindowJSON:  strings.TrimSpace(req.WindowJSON),
			FreezeJSON:  strings.TrimSpace(req.FreezeJSON),
		}
		if err := validateEnvironmentPolicy(env); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.UpdateEnvironment(r.Context(), env); err != nil {
			if errors.Is(err, store.ErrEnvironmentNotFound) {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			slog.Error("api: update environment", "name", env.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, environmentView(env))
	}
}

func validateEnvironmentPolicy(env store.Environment) error {
	if env.WindowJSON != "" {
		if err := change.ValidateStored("change_window", env.WindowJSON); err != nil {
			return err
		}
	}
	if env.FreezeJSON != "" {
		if err := change.ValidateStored("change_freeze", env.FreezeJSON); err != nil {
			return err
		}
	}
	return nil
}
