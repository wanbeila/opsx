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

	"github.com/suaniao-tech/opsx/internal/adoption"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

type adoptionView struct {
	ExternalName string   `json:"external_name"`
	PackageID    string   `json:"package_id"`
	Runtime      string   `json:"runtime"`
	NodeIDs      []string `json:"node_ids"`
	DeploymentID string   `json:"deployment_id"`
	State        string   `json:"state"`
}

type adoptionCreateRequest struct {
	ExternalName string   `json:"external_name"`
	PackageID    string   `json:"package_id"`
	Runtime      string   `json:"runtime"`
	NodeIDs      []string `json:"node_ids"`
}

func createAdoptionHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		var req adoptionCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if !adoptionInScope(w, r, st, req.ExternalName) {
			return
		}
		plan, err := svc.Create(r.Context(), adoption.CreateRequest{
			ExternalName: req.ExternalName,
			PackageID:    req.PackageID,
			Runtime:      req.Runtime,
			NodeIDs:      req.NodeIDs,
		})
		if err != nil {
			writeAdoptionError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, adoptionViewOf(plan))
	}
}

func listAdoptionsHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		plans, err := st.ListAdoptions(r.Context())
		if err != nil {
			slog.Error("api: list adoptions", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]adoptionView, 0, len(plans))
		for _, plan := range plans {
			if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: "adopt-" + plan.ExternalName}) {
				continue
			}
			views = append(views, adoptionViewOf(plan))
		}
		writeJSON(w, http.StatusOK, map[string]any{"adoptions": views})
	}
}

func getAdoptionHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if !adoptionInScope(w, r, st, name) {
			return
		}
		plan, err := st.GetAdoption(r.Context(), name)
		if err != nil {
			writeAdoptionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, adoptionViewOf(plan))
	}
}

func previewAdoptionHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if !adoptionInScope(w, r, st, name) {
			return
		}
		steps, err := svc.Preview(r.Context(), name)
		if err != nil {
			writeAdoptionError(w, err)
			return
		}
		out := make([]map[string]string, 0, len(steps))
		for _, step := range steps {
			out = append(out, map[string]string{"name": step.Name, "status": step.Status})
		}
		writeJSON(w, http.StatusOK, map[string]any{"steps": out})
	}
}

func advanceAdoptionHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if !adoptionInScope(w, r, st, name) {
			return
		}
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "adoption", name)
		if !ok {
			return
		}
		plan, err := svc.Advance(ctx, name)
		if err != nil {
			writeAdoptionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, adoptionViewOf(plan))
	}
}

func abortAdoptionHandler(svc *adoption.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "adoption service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if !adoptionInScope(w, r, st, name) {
			return
		}
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "adoption", name)
		if !ok {
			return
		}
		plan, err := svc.Abort(ctx, name)
		if err != nil {
			writeAdoptionError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, adoptionViewOf(plan))
	}
}

func adoptionInScope(w http.ResponseWriter, r *http.Request, st *store.Store, name string) bool {
	user, ok := loadActionUser(w, r, st)
	if !ok {
		return false
	}
	if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: "adopt-" + name}) {
		writeError(w, http.StatusNotFound, "adoption not found")
		return false
	}
	return true
}

func adoptionViewOf(plan store.AdoptionPlan) adoptionView {
	ids := plan.NodeIDs
	if ids == nil {
		ids = []string{}
	}
	return adoptionView{
		ExternalName: plan.ExternalName,
		PackageID:    plan.PackageID,
		Runtime:      plan.Runtime,
		NodeIDs:      ids,
		DeploymentID: plan.DeploymentID,
		State:        plan.State,
	}
}

func writeAdoptionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "adoption not found")
	case errors.Is(err, adoption.ErrAbortClosed), errors.Is(err, store.ErrAdoptionExists), errors.Is(err, store.ErrAdoptionConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrExternalRetired), strings.HasPrefix(err.Error(), "adoption:"):
		writeError(w, http.StatusBadRequest, err.Error())
	case strings.Contains(err.Error(), "node(s) failed"):
		writeError(w, http.StatusConflict, err.Error())
	case strings.Contains(err.Error(), "变更") || strings.Contains(err.Error(), "冻结"):
		writeError(w, http.StatusForbidden, err.Error())
	default:
		slog.Error("api: adoption", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
