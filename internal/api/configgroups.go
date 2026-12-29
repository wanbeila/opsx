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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// configGroupName mirrors config.Service's name rule (letters, digits and
// underscores only) so invalid names are rejected with 400 before the
// service is touched.
var configGroupName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// configGroupRequest is the body of POST /api/v1/config-groups and PUT
// /api/v1/config-groups/{name}. Schema accepts either a YAML string or a
// JSON object (the JSON Schema subset of spec 03 section 5); Values holds
// the user-supplied values. Name is required on create and, when present
// on update, must match the path.
type configGroupRequest struct {
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
	Values map[string]any  `json:"values"`
}

// configGroupView is the JSON representation of a config group, returned
// bare by create/get/update and inside {"config_groups":...} by list.
// Schema (stored as YAML) and Values (stored as JSON) are rendered as
// parsed JSON objects; empty sections fall back to {}.
type configGroupView struct {
	Name      string          `json:"name"`
	Schema    json.RawMessage `json:"schema"`
	Values    json.RawMessage `json:"values"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// newConfigGroupView converts a stored config group to the API
// representation.
func newConfigGroupView(rec store.ConfigGroupRecord) configGroupView {
	return configGroupView{
		Name:      rec.Name,
		Schema:    yamlSectionToJSON(rec.Schema),
		Values:    deploymentSection(rec.Values, "{}"),
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}
}

// yamlSectionToJSON renders a stored YAML section as a JSON object,
// substituting {} when the section is empty, null, not a mapping or cannot
// be converted, so responses always carry parsed objects.
func yamlSectionToJSON(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return json.RawMessage("{}")
	}
	var v any
	if err := yaml.Unmarshal([]byte(trimmed), &v); err != nil || v == nil {
		return json.RawMessage("{}")
	}
	blob, err := json.Marshal(v)
	if err != nil || len(blob) == 0 || blob[0] != '{' {
		return json.RawMessage("{}")
	}
	return blob
}

// parseConfigGroupSchema decodes the request schema field into a yaml.Node
// for config.Service.Save: a JSON string carries YAML text, any other JSON
// value is parsed directly (YAML is a superset of JSON). An absent or null
// schema yields the zero node (no parameters declared).
func parseConfigGroupSchema(raw json.RawMessage) (yaml.Node, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return yaml.Node{}, nil
	}
	if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return yaml.Node{}, err
		}
		var n yaml.Node
		if err := yaml.Unmarshal([]byte(text), &n); err != nil {
			return yaml.Node{}, err
		}
		return n, nil
	}
	if !json.Valid(trimmed) {
		return yaml.Node{}, errors.New("schema must be a YAML string or a JSON object")
	}
	var n yaml.Node
	if err := yaml.Unmarshal(trimmed, &n); err != nil {
		return yaml.Node{}, err
	}
	return n, nil
}

// decodeConfigGroupRequest parses and validates a create/update body:
// name presence and charset, schema shape and values against the schema.
// On update the path name wins; a conflicting body name is rejected. All
// failures are request-level (400).
func decodeConfigGroupRequest(r *http.Request, pathName string, isUpdate bool) (string, yaml.Node, map[string]any, error) {
	var req configGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return "", yaml.Node{}, nil, errors.New("invalid request body")
	}
	name := strings.TrimSpace(req.Name)
	if isUpdate {
		if name != "" && name != pathName {
			return "", yaml.Node{}, nil, errors.New("name in body does not match the path")
		}
		name = pathName
	} else if name == "" {
		return "", yaml.Node{}, nil, errors.New("name is required")
	}
	if !configGroupName.MatchString(name) {
		return "", yaml.Node{}, nil, errors.New("name: only letters, digits and underscores are allowed")
	}
	schema, err := parseConfigGroupSchema(req.Schema)
	if err != nil {
		return "", yaml.Node{}, nil, err
	}
	if err := pkgformat.ValidateValues(schema, req.Values); err != nil {
		return "", yaml.Node{}, nil, err
	}
	return name, schema, req.Values, nil
}

// listConfigGroupsHandler serves GET /api/v1/config-groups: every group
// ordered by name, wrapped as {"config_groups": [...]}. When no config
// service is configured the endpoint reports 501.
func listConfigGroupsHandler(svc *config.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		records, err := svc.List(r.Context())
		if err != nil {
			slog.Error("api: list config groups", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]configGroupView, 0, len(records))
		for _, rec := range records {
			views = append(views, newConfigGroupView(rec))
		}
		writeJSON(w, http.StatusOK, map[string]any{"config_groups": views})
	}
}

// createConfigGroupHandler serves POST /api/v1/config-groups: it validates
// and persists a new group. Success yields 201 with the bare view; a taken
// name yields 409 and invalid input 400. When no config service is
// configured the endpoint reports 501.
//
// The AuditLog middleware already records configgroup.create for this
// route; the handler must not write an audit entry itself.
func createConfigGroupHandler(svc *config.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		name, schema, values, err := decodeConfigGroupRequest(r, "", false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		switch _, err := svc.Get(r.Context(), name); {
		case err == nil:
			writeError(w, http.StatusConflict, "config group name already exists")
			return
		case !errors.Is(err, store.ErrNotFound):
			slog.Error("api: get config group for create", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := svc.Save(r.Context(), name, schema, values); err != nil {
			if errors.Is(err, store.ErrConfigGroupExists) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			slog.Error("api: create config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		rec, err := svc.Get(r.Context(), name)
		if err != nil {
			slog.Error("api: get created config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, newConfigGroupView(rec))
	}
}

// getConfigGroupHandler serves GET /api/v1/config-groups/{name}: the bare
// view. Unknown names yield 404. When no config service is configured the
// endpoint reports 501.
func getConfigGroupHandler(svc *config.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		rec, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "config group not found")
			return
		}
		if err != nil {
			slog.Error("api: get config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newConfigGroupView(rec))
	}
}

// updateConfigGroupHandler serves PUT /api/v1/config-groups/{name}: it
// validates and saves the group in place, preserving created_at. Success
// yields 200 with the bare view; unknown names yield 404 and invalid input
// 400. When no config service is configured the endpoint reports 501.
//
// The AuditLog middleware already records configgroup.update for this
// route; the handler must not write an audit entry itself.
func updateConfigGroupHandler(svc *config.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		_, schema, values, err := decodeConfigGroupRequest(r, name, true)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, err := svc.Get(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "config group not found")
				return
			}
			slog.Error("api: get config group for update", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := svc.Save(r.Context(), name, schema, values); err != nil {
			slog.Error("api: update config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		rec, err := svc.Get(r.Context(), name)
		if err != nil {
			slog.Error("api: get updated config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newConfigGroupView(rec))
	}
}

// deleteConfigGroupHandler serves DELETE /api/v1/config-groups/{name}:
// success yields 204, unknown names 404. Deployments referencing the group
// fail closed at their next deploy (resolveConfig rejects a missing group).
// When no config service is configured the endpoint reports 501.
//
// The AuditLog middleware already records configgroup.delete for this
// route; the handler must not write an audit entry itself.
func deleteConfigGroupHandler(svc *config.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if err := svc.Delete(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "config group not found")
				return
			}
			slog.Error("api: delete config group", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// applyConfigGroupHandler serves POST /api/v1/config-groups/{name}/apply:
// it redeploys every deployment whose package references the group via
// uses, asynchronously (one goroutine per deployment, context detached
// from the request). Success yields 202 {"status":"applying","affected":
// [deployment names]}; unknown groups yield 404. Rollout errors are logged,
// not returned — the UI polls each deployment's node state. When either
// the config or the deployment service is not configured the endpoint
// reports 501.
//
// The AuditLog middleware already records configgroup.apply for this
// route; the handler must not write an audit entry itself.
func applyConfigGroupHandler(svc *config.Service, depSvc *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "config service not configured")
			return
		}
		if depSvc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if _, err := svc.Get(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "config group not found")
				return
			}
			slog.Error("api: get config group for apply", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		affected, err := svc.Affected(r.Context(), name)
		if err != nil {
			slog.Error("api: list affected deployments", "config_group", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery is disabled by control-plane delivery policy")
			return
		}
		ctx, ok := authorizeChange(w, r, st, depSvc.CheckChange, "config_group", name)
		if !ok {
			return
		}
		names := make([]string, 0, len(affected))
		for _, dep := range affected {
			names = append(names, dep.Name)
			id := dep.ID
			go func() {
				if err := depSvc.Deploy(context.WithoutCancel(ctx), id); err != nil {
					slog.Error("api: config group apply rollout failed",
						"config_group", name, "deployment_id", id, "error", err)
				}
			}()
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "applying", "affected": names})
	}
}
