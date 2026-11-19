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
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// gatewayRouteView is the JSON representation of a registered custom
// gateway route, per the UI contract (web/src/api/client.ts
// GatewayRouteView). An empty host means the default (same-machine)
// gateway.
type gatewayRouteView struct {
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Port      int       `json:"port"`
	Upstream  string    `json:"upstream"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// routeEntryView is one caller-supplied route participating in a
// conflict check (snake_case projection of pkgformat.RouteEntry).
type routeEntryView struct {
	Host   string `json:"host"`
	Path   string `json:"path"`
	Source string `json:"source"`
}

// routeConflictView reports two routes overlapping on the same host
// (D-32): nested=false means identical paths (blocks), nested=true means
// prefix nesting (warns, operator confirmation required).
type routeConflictView struct {
	A      string `json:"a"`
	B      string `json:"b"`
	Nested bool   `json:"nested"`
}

// newRouteConflictViews converts conflict-check results to the API
// representation, normalizing nil to an empty list.
func newRouteConflictViews(conflicts []pkgformat.RouteConflict) []routeConflictView {
	views := make([]routeConflictView, 0, len(conflicts))
	for _, c := range conflicts {
		views = append(views, routeConflictView{A: c.A, B: c.B, Nested: c.Nested})
	}
	return views
}

// listGatewayRoutesHandler serves GET /api/v1/gateway-routes: every
// registered custom route (ordered by name), wrapped as
// {"gateway_routes": [...]}. When no gateway route service is configured
// the endpoint reports 501.
func listGatewayRoutesHandler(svc *gateway.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "gateway route service not configured")
			return
		}
		records, err := svc.List(r.Context())
		if err != nil {
			slog.Error("api: list gateway routes", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]gatewayRouteView, 0, len(records))
		for _, rec := range records {
			views = append(views, gatewayRouteView{
				Name:      rec.Name,
				Host:      rec.Host,
				Path:      rec.Path,
				Port:      rec.Port,
				Upstream:  rec.Upstream,
				CreatedAt: rec.CreatedAt,
				UpdatedAt: rec.UpdatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"gateway_routes": views})
	}
}

// registerGatewayRouteHandler serves POST /api/v1/gateway-routes
// {manifest}: it parses the GatewayRoute YAML manifest and registers the
// route. Success yields 201 with a warnings list: prefix nesting against
// already registered routes only warns (operator confirmation required,
// D-32) and rides along in the response. A reused name or an identical
// host+path yields 409, an invalid manifest 400. When no gateway route
// service is configured the endpoint reports 501.
//
// The AuditLog middleware already records gatewayroute.register for this
// route; the handler must not write an audit entry itself.
func registerGatewayRouteHandler(svc *gateway.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "gateway route service not configured")
			return
		}
		var req struct {
			Manifest string `json:"manifest"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if strings.TrimSpace(req.Manifest) == "" {
			writeError(w, http.StatusBadRequest, "manifest is required")
			return
		}
		gr, err := pkgformat.ParseGatewayRoute([]byte(req.Manifest))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := svc.Register(r.Context(), gr); err != nil {
			switch {
			case errors.Is(err, store.ErrGatewayRouteExists):
				writeError(w, http.StatusConflict, err.Error())
			case strings.Contains(err.Error(), "conflicts with registered route"):
				writeError(w, http.StatusConflict, err.Error())
			default:
				slog.Error("api: register gateway route", "route", gr.Metadata.Name, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
			return
		}
		// Surface the nested overlaps the new route participates in; the
		// registration itself succeeded, so a failing conflict query is
		// logged and answered with an empty warnings list.
		warnings := []string{}
		conflicts, err := svc.Conflicts(r.Context(), nil)
		if err != nil {
			slog.Error("api: query gateway route conflicts after register", "route", gr.Metadata.Name, "error", err)
		} else {
			for _, c := range conflicts {
				if c.Nested && (c.A == gr.Metadata.Name || c.B == gr.Metadata.Name) {
					warnings = append(warnings, fmt.Sprintf("gateway route nesting: %q and %q overlap, operator confirmation required", c.A, c.B))
				}
			}
		}
		writeJSON(w, http.StatusCreated, map[string]any{"warnings": warnings})
	}
}

// deleteGatewayRouteHandler serves DELETE /api/v1/gateway-routes/{name}:
// it removes the registered route. Success yields 204, unknown names
// 404. When no gateway route service is configured the endpoint reports
// 501.
//
// The AuditLog middleware already records gatewayroute.delete for this
// route; the handler must not write an audit entry itself.
func deleteGatewayRouteHandler(svc *gateway.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "gateway route service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if err := svc.Delete(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "gateway route not found")
				return
			}
			slog.Error("api: delete gateway route", "route", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkGatewayRouteConflictsHandler serves POST
// /api/v1/gateway-routes/check-conflicts {entries}: it checks the
// registered custom routes plus the caller-supplied entries (e.g. a
// deployment's rendered package routes) pairwise per host and answers
// {"conflicts": [...]} (identical paths block, prefix nesting warns).
// Absent or empty entries check the registered routes alone. When no
// gateway route service is configured the endpoint reports 501.
func checkGatewayRouteConflictsHandler(svc *gateway.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "gateway route service not configured")
			return
		}
		var req struct {
			Entries []routeEntryView `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		entries := make([]pkgformat.RouteEntry, 0, len(req.Entries))
		for _, e := range req.Entries {
			entries = append(entries, pkgformat.RouteEntry{Host: e.Host, Path: e.Path, Source: e.Source})
		}
		conflicts, err := svc.Conflicts(r.Context(), entries)
		if err != nil {
			slog.Error("api: check gateway route conflicts", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"conflicts": newRouteConflictViews(conflicts)})
	}
}
