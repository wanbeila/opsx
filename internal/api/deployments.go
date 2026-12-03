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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/env"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
)

// defaultDeploymentRollout is the rollout section reported when a
// deployment stores none, matching deployment.parseRollout's defaults.
const defaultDeploymentRollout = `{"batch":1,"max_failures":0}`

const errSSHNodeUnsupportedForDeployment = "SSH 无 Agent 节点不支持托管部署实例编排，请直接在应用商店部署，或先为该节点安装监控 Agent"

func hasSSHDeploymentTarget(ctx context.Context, st *store.Store, group string, nodeIDs []string) (bool, error) {
	if st == nil {
		return false, nil
	}
	if group != "" {
		nodes, err := st.ListNodes(ctx)
		if err != nil {
			return false, err
		}
		for _, n := range nodes {
			if n.Group == group && n.AccessMode == store.AccessModeSSH {
				return true, nil
			}
		}
	}
	for _, raw := range nodeIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		n, err := st.GetNode(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if n.AccessMode == store.AccessModeSSH {
			return true, nil
		}
	}
	return false, nil
}

// createDeploymentRequest is the body of POST /api/v1/deployments.
// Targets selects the nodes ({"group":...} or {"nodes":[...]}); Values,
// Bind, Rollout and Replicas are optional. Bind maps dependency names to
// target names (a registered external service or another deployment);
// every target must exist at create time. The JSON sections are stored
// verbatim and rendered back as parsed objects in responses.
type createDeploymentRequest struct {
	Name        string          `json:"name"`
	PackageID   string          `json:"package_id"`
	Runtime     string          `json:"runtime"`
	Targets     json.RawMessage `json:"targets"`
	Values      json.RawMessage `json:"values"`
	Bind        json.RawMessage `json:"bind"`
	Rollout     json.RawMessage `json:"rollout"`
	Replicas    int             `json:"replicas"`
	Environment string          `json:"environment"`
}

// upgradeDeploymentRequest is the body of POST
// /api/v1/deployments/{id}/upgrade.
type upgradeDeploymentRequest struct {
	PackageID string `json:"package_id"`
}

// deploymentNodeView is the JSON representation of one node's rollout
// state. Times are RFC3339, matching the other management API views.
type deploymentNodeView struct {
	NodeID          string    `json:"node_id"`
	CurrentVersion  string    `json:"current_version"`
	PreviousVersion string    `json:"previous_version"`
	Status          string    `json:"status"`
	ReleaseDir      string    `json:"release_dir"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// deploymentView is the JSON representation of a deployment instance,
// returned bare (no wrapper) by create/get and inside {"deployments":...}
// by list, per the UI contract (web/src/api/client.ts DeploymentView).
// Targets/Values/Bind/Rollout are the stored JSON sections rendered as
// parsed objects; Nodes carries the per-node rollout state.
type deploymentView struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	PackageID   string               `json:"package_id"`
	Runtime     string               `json:"runtime"`
	Targets     json.RawMessage      `json:"targets"`
	Values      json.RawMessage      `json:"values"`
	Bind        json.RawMessage      `json:"bind"`
	Rollout     json.RawMessage      `json:"rollout"`
	Replicas    int                  `json:"replicas"`
	Environment string               `json:"environment"`
	CreatedAt   time.Time            `json:"created_at"`
	UpdatedAt   time.Time            `json:"updated_at"`
	Nodes       []deploymentNodeView `json:"nodes"`
}

// newDeploymentView converts a stored deployment and its node states to
// the API representation. Empty or corrupt JSON sections fall back to
// empty objects (rollout to its defaults) so responses always carry
// parsed objects.
func newDeploymentView(rec store.DeploymentRecord, nodes []store.DeploymentNode) deploymentView {
	nodeViews := make([]deploymentNodeView, 0, len(nodes))
	for _, n := range nodes {
		nodeViews = append(nodeViews, deploymentNodeView{
			NodeID:          n.NodeID,
			CurrentVersion:  n.CurrentVersion,
			PreviousVersion: n.PreviousVersion,
			Status:          n.Status,
			ReleaseDir:      n.ReleaseDir,
			UpdatedAt:       n.UpdatedAt,
		})
	}
	return deploymentView{
		ID:          rec.ID,
		Name:        rec.Name,
		PackageID:   rec.PackageID,
		Runtime:     rec.Runtime,
		Targets:     deploymentSection(rec.Targets, "{}"),
		Values:      deploymentSection(rec.Values, "{}"),
		Bind:        deploymentSection(rec.Bind, "{}"),
		Rollout:     deploymentSection(rec.Rollout, defaultDeploymentRollout),
		Replicas:    rec.Replicas,
		Environment: rec.Environment,
		CreatedAt:   rec.CreatedAt,
		UpdatedAt:   rec.UpdatedAt,
		Nodes:       nodeViews,
	}
}

// deploymentSection renders a stored JSON section as a JSON object,
// substituting fallback when the stored value is empty or not a JSON
// object.
func deploymentSection(raw, fallback string) json.RawMessage {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return json.RawMessage(fallback)
	}
	return json.RawMessage(trimmed)
}

// deploymentObjectValid reports whether raw is absent (empty or null) or
// a JSON object, the shape the values/rollout sections must have.
func deploymentObjectValid(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	return trimmed[0] == '{' && json.Valid(trimmed)
}

// errBindTargetNotFound marks a bind target that names neither a
// registered external service nor an existing deployment instance; the
// handlers map it to 400.
var errBindTargetNotFound = errors.New("bind target does not exist")

// parseDeploymentBind decodes the bind section (a JSON object mapping
// dependency names to target names) into its stored string form and map.
// An absent or null section yields "" and an empty map. Non-object
// sections, non-string targets and empty targets are request errors.
func parseDeploymentBind(raw json.RawMessage) (string, map[string]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", map[string]string{}, nil
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return "", nil, errors.New("bind must be a JSON object")
	}
	bind := map[string]string{}
	if err := json.Unmarshal(trimmed, &bind); err != nil {
		return "", nil, errors.New("invalid bind: " + err.Error())
	}
	for _, name := range sortedBindKeys(bind) {
		if strings.TrimSpace(bind[name]) == "" {
			return "", nil, fmt.Errorf("bind %q: target must not be empty", name)
		}
	}
	return string(trimmed), bind, nil
}

// validateBindTargets checks that every bind target names a registered
// external service or an existing deployment instance. A missing target
// wraps errBindTargetNotFound (400); lookup failures pass through (500).
// Targets are checked in sorted dependency order for deterministic errors.
func validateBindTargets(ctx context.Context, svc *deployment.Service, ext *external.Service, bind map[string]string) error {
	for _, name := range sortedBindKeys(bind) {
		target := strings.TrimSpace(bind[name])
		found, err := bindTargetExists(ctx, svc, ext, target)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: bind %q target %q (want an external service or deployment name)", errBindTargetNotFound, name, target)
		}
	}
	return nil
}

// bindTargetExists reports whether target names a live external service
// (checked first, matching resolveDepTarget's precedence) or an existing
// deployment instance. A retired external service yields to a deployment
// of the same name.
func bindTargetExists(ctx context.Context, svc *deployment.Service, ext *external.Service, target string) (bool, error) {
	if ext != nil {
		es, err := ext.Get(ctx, target)
		switch {
		case err == nil && !es.Retired:
			return true, nil
		case err != nil && !errors.Is(err, store.ErrNotFound):
			return false, err
		}
	}
	deps, err := svc.List(ctx)
	if err != nil {
		return false, err
	}
	for _, dep := range deps {
		if dep.Name == target {
			return true, nil
		}
	}
	return false, nil
}

// sortedBindKeys returns the bind dependency names in sorted order.
func sortedBindKeys(bind map[string]string) []string {
	keys := make([]string, 0, len(bind))
	for k := range bind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// createDeploymentHandler serves POST /api/v1/deployments: it validates
// the instance definition and persists it through the deployment
// service. Success yields 201 with the bare record object (nodes empty);
// a duplicate name yields 409 and invalid input 400. Bind targets must
// name a registered external service or an existing deployment, otherwise
// the request is rejected with 400. When no deployment service is
// configured the endpoint reports 501.
//
// The AuditLog middleware already records deployment.create for this
// route; the handler must not write an audit entry itself.
func createDeploymentHandler(svc *deployment.Service, ext *external.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		var req createDeploymentRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.PackageID = strings.TrimSpace(req.PackageID)
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		if req.PackageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
			return
		}
		if req.Runtime != "systemd" && req.Runtime != "compose" {
			writeError(w, http.StatusBadRequest, "runtime must be systemd or compose")
			return
		}
		targets := bytes.TrimSpace(req.Targets)
		if len(targets) == 0 {
			writeError(w, http.StatusBadRequest, "targets is required")
			return
		}
		if targets[0] != '{' || !json.Valid(targets) {
			writeError(w, http.StatusBadRequest, "targets must be a JSON object")
			return
		}
		var sel struct {
			Group string   `json:"group"`
			Nodes []string `json:"nodes"`
		}
		if err := json.Unmarshal(targets, &sel); err != nil {
			writeError(w, http.StatusBadRequest, "invalid targets: "+err.Error())
			return
		}
		if strings.TrimSpace(sel.Group) == "" && len(sel.Nodes) == 0 {
			writeError(w, http.StatusBadRequest, "targets must specify a group or nodes")
			return
		}
		hasSSH, err := hasSSHDeploymentTarget(r.Context(), st, strings.TrimSpace(sel.Group), sel.Nodes)
		if err != nil {
			slog.Error("api: check deployment target nodes", "name", req.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if hasSSH {
			writeError(w, http.StatusBadRequest, errSSHNodeUnsupportedForDeployment)
			return
		}
		if !deploymentObjectValid(req.Values) {
			writeError(w, http.StatusBadRequest, "values must be a JSON object")
			return
		}
		bindRaw, bind, err := parseDeploymentBind(req.Bind)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := validateBindTargets(r.Context(), svc, ext, bind); err != nil {
			if errors.Is(err, errBindTargetNotFound) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			slog.Error("api: validate deployment bind", "name", req.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !deploymentObjectValid(req.Rollout) {
			writeError(w, http.StatusBadRequest, "rollout must be a JSON object")
			return
		}
		if req.Replicas < 0 {
			writeError(w, http.StatusBadRequest, "replicas must not be negative")
			return
		}
		u, err := uuid.NewV7()
		if err != nil {
			slog.Error("api: generate deployment id", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		envName := strings.TrimSpace(req.Environment)
		if envName == "" {
			envName = "default"
		}
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Env: envName}) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		now := time.Now()
		rec := store.DeploymentRecord{
			ID:          u.String(),
			Name:        req.Name,
			PackageID:   req.PackageID,
			Runtime:     req.Runtime,
			Targets:     string(targets),
			Values:      string(bytes.TrimSpace(req.Values)),
			Bind:        bindRaw,
			Rollout:     string(bytes.TrimSpace(req.Rollout)),
			Replicas:    req.Replicas,
			Environment: envName,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := svc.Create(r.Context(), rec); err != nil {
			if errors.Is(err, store.ErrDeploymentExists) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			if errors.Is(err, store.ErrEnvironmentNotFound) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			slog.Error("api: create deployment", "name", req.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		// Secret params are write-only: never echo their plaintext back.
		writeJSON(w, http.StatusCreated, newDeploymentView(svc.MaskSecrets(r.Context(), rec), nil))
	}
}

// listDeploymentsHandler serves GET /api/v1/deployments: every deployment
// (newest first) with its per-node rollout state, wrapped as
// {"deployments": [...]}. When no deployment service is configured the
// endpoint reports 501.
func listDeploymentsHandler(svc *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		records, err := svc.List(r.Context())
		if err != nil {
			slog.Error("api: list deployments", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]deploymentView, 0, len(records))
		for _, rec := range env.VisibleDeployments(user.Role, user.Scope, records) {
			nodes, err := svc.Nodes(r.Context(), rec.ID)
			if err != nil {
				slog.Error("api: list deployment nodes", "deployment_id", rec.ID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, newDeploymentView(rec, nodes))
		}
		writeJSON(w, http.StatusOK, map[string]any{"deployments": views})
	}
}

// getDeploymentHandler serves GET /api/v1/deployments/{id}: the bare
// record object including its per-node rollout state (same shape as
// create). Unknown ids yield 404. When no deployment service is
// configured the endpoint reports 501.
func getDeploymentHandler(svc *deployment.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := svc.Get(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "deployment not found")
			return
		}
		if err != nil {
			slog.Error("api: get deployment", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		nodes, err := svc.Nodes(r.Context(), id)
		if err != nil {
			slog.Error("api: list deployment nodes", "deployment_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newDeploymentView(rec, nodes))
	}
}

// deleteDeploymentHandler serves DELETE /api/v1/deployments/{id}: it
// removes the instance and its per-node state. Success yields 204,
// unknown ids 404. When no deployment service is configured the endpoint
// reports 501.
//
// The AuditLog middleware already records deployment.delete for this
// route; the handler must not write an audit entry itself.
func deleteDeploymentHandler(svc *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		if !requireReadyApproval(w, r, st, "deployment.delete", r.URL.Path) {
			return
		}
		id := chi.URLParam(r, "id")
		if err := svc.Delete(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: delete deployment", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// deployDeploymentHandler serves POST /api/v1/deployments/{id}/deploy: it
// starts the initial rollout asynchronously and answers 202
// {"status":"deploying"}; the UI polls the deployment's node state until
// the rollout settles. Rollout errors are logged, not returned. Unknown
// ids yield 404. When no deployment service is configured the endpoint
// reports 501.
//
// The AuditLog middleware already records deployment.deploy for this
// route; the handler must not write an audit entry itself.
func deployDeploymentHandler(svc *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery mode is disabled by policy")
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := svc.Get(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: get deployment for deploy", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		r = requestInEnvironment(r, rec.Environment)
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "deployment", id)
		if !ok {
			return
		}
		if !gatePackageScript(w, r, st, rec.PackageID, "", "deployment:"+id, nil) {
			return
		}
		go func() {
			if err := svc.Deploy(context.WithoutCancel(ctx), id); err != nil {
				slog.Error("api: deployment rollout failed", "deployment_id", id, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "deploying"})
	}
}

// upgradeDeploymentHandler serves POST
// /api/v1/deployments/{id}/upgrade {package_id}: it starts the upgrade
// rollout asynchronously and answers 202 {"status":"upgrading"}. A
// missing package_id yields 400, unknown ids 404. The instance's stored
// bind is revalidated first: a target that no longer names a registered
// external service or an existing deployment yields 400. Rollout errors
// (including automatic rollback outcomes) are logged, not returned. When
// no deployment service is configured the endpoint reports 501.
//
// The AuditLog middleware already records deployment.upgrade for this
// route; the handler must not write an audit entry itself.
func upgradeDeploymentHandler(svc *deployment.Service, ext *external.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery mode is disabled by policy")
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req upgradeDeploymentRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.PackageID = strings.TrimSpace(req.PackageID)
		if req.PackageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := svc.Get(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: get deployment for upgrade", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		_, bind, err := parseDeploymentBind(json.RawMessage(rec.Bind))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid stored bind: "+err.Error())
			return
		}
		if err := validateBindTargets(r.Context(), svc, ext, bind); err != nil {
			if errors.Is(err, errBindTargetNotFound) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			slog.Error("api: validate deployment bind for upgrade", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		r = requestInEnvironment(r, rec.Environment)
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "deployment", id)
		if !ok {
			return
		}
		if !gatePackageScript(w, r, st, req.PackageID, "upgrade", id+"|"+req.PackageID, raw) {
			return
		}
		go func() {
			if err := svc.Upgrade(context.WithoutCancel(ctx), id, req.PackageID); err != nil {
				slog.Error("api: deployment upgrade failed", "deployment_id", id, "package_id", req.PackageID, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "upgrading"})
	}
}

// rollbackDeploymentHandler serves POST
// /api/v1/deployments/{id}/rollback: it switches every target node back
// to its previous release asynchronously and answers 202
// {"status":"rolling_back"}. When no target node remembers a previous
// release the request fails synchronously with 409; unknown ids yield
// 404. Rollout errors are logged, not returned. When no deployment
// service is configured the endpoint reports 501.
//
// The AuditLog middleware already records deployment.rollback for this
// route; the handler must not write an audit entry itself.
func rollbackDeploymentHandler(svc *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery mode is disabled by policy")
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := svc.Get(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: get deployment for rollback", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		nodes, err := svc.Nodes(r.Context(), id)
		if err != nil {
			slog.Error("api: list deployment nodes for rollback", "deployment_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		hasPrevious := false
		for _, n := range nodes {
			if n.PreviousVersion != "" && n.PreviousReleaseDir != "" {
				hasPrevious = true
				break
			}
		}
		if !hasPrevious {
			writeError(w, http.StatusConflict, "no previous version to roll back to")
			return
		}
		r = requestInEnvironment(r, rec.Environment)
		ctx, ok := authorizeChange(w, r, st, svc.CheckChange, "deployment", id)
		if !ok {
			return
		}
		go func() {
			if err := svc.Rollback(context.WithoutCancel(ctx), id); err != nil {
				slog.Error("api: deployment rollback failed", "deployment_id", id, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "rolling_back"})
	}
}

// deploymentPreviewHandler serves GET
// /api/v1/deployments/{id}/preview?package_id=: it projects the package's
// deployment plan (steps, rendered files, changes relative to the nodes'
// current version, preflight) without dispatching anything. A missing
// package_id yields 400, an unknown deployment or package 404 and an
// unsuitable package 400. When no deployment service is configured the
// endpoint reports 501.
func deploymentPreviewHandler(svc *deployment.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		packageID := strings.TrimSpace(r.URL.Query().Get("package_id"))
		if packageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
			return
		}
		plan, err := svc.Preview(r.Context(), id, packageID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "deployment or package not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		steps := make([]deployStepView, 0, len(plan.Steps))
		for _, s := range plan.Steps {
			steps = append(steps, deployStepView{ID: s.ID, Module: s.Module, Args: s.Args})
		}
		files := make([]deployFileView, 0, len(plan.Files))
		for _, f := range plan.Files {
			files = append(files, deployFileView{Path: f.Path, Content: f.Content, Mode: f.Mode})
		}
		preflight := make([]deployPreflightView, 0, len(plan.Preflight))
		for _, item := range plan.Preflight {
			preflight = append(preflight, deployPreflightView{Type: item.Type, Args: item.Args})
		}
		overwritten := plan.OverwrittenDrift
		if overwritten == nil {
			overwritten = []string{}
		}
		applied := plan.AppliedPatches
		if applied == nil {
			applied = []string{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"steps":             steps,
			"files":             files,
			"changes":           plan.Changes,
			"preflight":         preflight,
			"overwritten_drift": overwritten,
			"applied_patches":   applied,
		})
	}
}

var sshComposeInstanceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

type sshComposeQueryRequest struct {
	Instance           string `json:"instance"`
	Tail               int    `json:"tail"`
	AuthType           string `json:"auth_type"`
	Password           string `json:"password"`
	PrivateKeyPEM      string `json:"private_key_pem"`
	Passphrase         string `json:"passphrase"`
	HostKeyFP          string `json:"host_key_fp"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
}

func parseSSHComposeQuery(r *http.Request) (instance string, tail int, oneShot sshOneShotCred, err error) {
	instance = strings.TrimSpace(r.URL.Query().Get("instance"))
	if rawTail := strings.TrimSpace(r.URL.Query().Get("tail")); rawTail != "" {
		v, perr := strconv.Atoi(rawTail)
		if perr != nil || v <= 0 {
			return "", 0, sshOneShotCred{}, errors.New("tail must be a positive integer")
		}
		tail = v
	}
	if r.Method == http.MethodPost && r.Body != nil {
		raw, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			return "", 0, sshOneShotCred{}, errors.New("invalid request body")
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			var req sshComposeQueryRequest
			if jerr := json.Unmarshal(raw, &req); jerr != nil {
				return "", 0, sshOneShotCred{}, errors.New("invalid request body")
			}
			if strings.TrimSpace(req.Instance) != "" {
				instance = strings.TrimSpace(req.Instance)
			}
			if req.Tail > 0 {
				tail = req.Tail
			}
			oneShot = sshOneShotCred{
				AuthType:           req.AuthType,
				Password:           req.Password,
				PrivateKeyPEM:      req.PrivateKeyPEM,
				Passphrase:         req.Passphrase,
				HostKeyFP:          req.HostKeyFP,
				HostKeyFingerprint: req.HostKeyFingerprint,
			}
		}
	}
	if instance == "" {
		return "", 0, sshOneShotCred{}, errors.New("instance is required")
	}
	if !sshComposeInstanceRe.MatchString(instance) {
		return "", 0, sshOneShotCred{}, errors.New("invalid instance name")
	}
	if tail <= 0 {
		tail = 100
	} else if tail > 2000 {
		tail = 2000
	}
	return instance, tail, oneShot, nil
}

func resolveSSHComposeTarget(
	w http.ResponseWriter,
	r *http.Request,
	st *store.Store,
	master seal.Key,
) (instance, instanceDir string, tail int, conn sshdeploy.ConnParams, secrets []string, ok bool) {
	id := chi.URLParam(r, "id")
	n, err := st.GetNode(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "node not found")
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	if err != nil {
		slog.Error("api: get node for ssh compose", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	if !hideOutOfScope(w, r, st, n.Group) {
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	if n.AccessMode != store.AccessModeSSH {
		writeError(w, http.StatusBadRequest, "node is not an SSH-managed node")
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	instance, tail, oneShot, err := parseSSHComposeQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	conn, secrets, status, err := resolveSSHConnParams(n, master, oneShot)
	if err != nil {
		writeError(w, status, err.Error())
		return "", "", 0, sshdeploy.ConnParams{}, nil, false
	}
	instanceDir = path.Join(sshNodeDeployRoot(n), instance)
	return instance, instanceDir, tail, conn, secrets, true
}

// sshComposeStatusHandler serves GET/POST /api/v1/nodes/{id}/ssh-compose/status:
// connects over SSH to inspect live `docker compose ps` status for an instance
// deployed on an agentless SSH node. POST allows supplying one-shot credentials
// for ephemeral nodes without exposing secrets in query strings.
func sshComposeStatusHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		instance, instanceDir, _, conn, secrets, ok := resolveSSHComposeTarget(w, r, st, master)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		client, _, err := sshDeployDialFn(ctx, conn)
		if err != nil {
			writeError(w, http.StatusBadGateway, scrubSecretsFromMessage(err.Error(), secrets...))
			return
		}
		defer client.Close()

		containers, err := client.ComposeStatus(ctx, instanceDir)
		if err != nil {
			writeError(w, http.StatusBadGateway, scrubSecretsFromMessage(err.Error(), secrets...))
			return
		}
		if containers == nil {
			containers = []sshdeploy.ContainerStatus{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"instance":     instance,
			"instance_dir": instanceDir,
			"containers":   containers,
		})
	}
}

// sshComposeLogsHandler serves GET/POST /api/v1/nodes/{id}/ssh-compose/logs:
// connects over SSH to fetch recent `docker compose logs` for an instance
// deployed on an agentless SSH node.
func sshComposeLogsHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		instance, instanceDir, tail, conn, secrets, ok := resolveSSHComposeTarget(w, r, st, master)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		client, _, err := sshDeployDialFn(ctx, conn)
		if err != nil {
			writeError(w, http.StatusBadGateway, scrubSecretsFromMessage(err.Error(), secrets...))
			return
		}
		defer client.Close()

		logs, err := client.ComposeLogs(ctx, instanceDir, tail)
		if err != nil {
			writeError(w, http.StatusBadGateway, scrubSecretsFromMessage(err.Error(), secrets...))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"instance":     instance,
			"instance_dir": instanceDir,
			"logs":         scrubSecretsFromMessage(logs, secrets...),
		})
	}
}
