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
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/store"
)

func createRelayGroupHandler(st *store.Store, push func(context.Context, string, []string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name      string   `json:"name"`
			Addresses []string `json:"addresses"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		g := store.RelayGroup{Name: req.Name, Addresses: req.Addresses}
		if err := st.UpsertRelayGroup(r.Context(), g); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"name": g.Name, "addresses": g.Addresses})
		if push != nil {
			addrs := append([]string(nil), g.Addresses...)
			go push(context.WithoutCancel(r.Context()), g.Name, addrs)
		}
	}
}

func listRelayGroupsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListRelayGroups(r.Context())
		if err != nil {
			slog.Error("api: list relay groups", "error", err)
			writeError(w, http.StatusInternalServerError, "list relay groups")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, g := range rows {
			out = append(out, map[string]any{"name": g.Name, "addresses": g.Addresses})
		}
		writeJSON(w, http.StatusOK, map[string]any{"groups": out})
	}
}

func deleteRelayGroupHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := st.DeleteRelayGroup(r.Context(), chi.URLParam(r, "name"))
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "relay group not found")
			return
		}
		if err != nil {
			slog.Error("api: delete relay group", "error", err)
			writeError(w, http.StatusInternalServerError, "delete relay group")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
