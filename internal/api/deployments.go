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

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/env"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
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
	PackageID      string                    `json:"package_id"`
	Values         map[string]any            `json:"values,omitempty"`
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
}

// deploymentNodeView is the JSON representation of one node's rollout
// state. Times are RFC3339, matching the other management API views.
type deploymentNodeView struct {
	LifecycleTaskID string    `json:"lifecycle_task_id,omitempty"`
	LifecycleAction string    `json:"lifecycle_action,omitempty"`
	LifecycleStatus string    `json:"lifecycle_status,omitempty"`
	NodeID          string    `json:"node_id"`
	CurrentVersion  string    `json:"current_version"`
	PreviousVersion string    `json:"previous_version"`
	PendingVersion  string    `json:"pending_version,omitempty"`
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
func newDeploymentView(ctx context.Context, st *store.Store, user store.User, rec store.DeploymentRecord, nodes []store.DeploymentNode) deploymentView {
	nodeViews := make([]deploymentNodeView, 0, len(nodes))
	for _, n := range nodes {
		view := deploymentNodeView{
			NodeID:          n.NodeID,
			CurrentVersion:  n.CurrentVersion,
			PreviousVersion: n.PreviousVersion,
			PendingVersion:  n.PendingVersion,
			Status:          n.Status,
			ReleaseDir:      n.ReleaseDir,
			UpdatedAt:       n.UpdatedAt,
		}
		if n.LifecycleTaskID != "" && taskAllowed(ctx, st, user, store.Task{DeploymentID: rec.ID, NodeID: n.NodeID}) {
			view.LifecycleTaskID = n.LifecycleTaskID
			view.LifecycleAction = n.LifecycleAction
			view.LifecycleStatus = n.LifecycleStatus
		}
		nodeViews = append(nodeViews, view)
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
		writeJSON(w, http.StatusCreated, newDeploymentView(r.Context(), st, user, svc.MaskSecrets(r.Context(), rec), nil))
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
			views = append(views, newDeploymentView(r.Context(), st, user, rec, nodes))
		}
		writeJSON(w, http.StatusOK, map[string]any{"deployments": views})
	}
}

// getDeploymentHandler serves GET /api/v1/deployments/{id}: the bare
// record object including its per-node rollout state (same shape as
// create). Unknown ids yield 404. When no deployment service is
// configured the endpoint reports 501.
func getDeploymentHandler(svc *deployment.Service, st *store.Store) http.HandlerFunc {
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
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, newDeploymentView(r.Context(), st, user, rec, nodes))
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
// /api/v1/deployments/{id}/upgrade {package_id}: for Agent nodes it starts
// the upgrade/downgrade rollout asynchronously and answers 202
// {"status":"upgrading"}; for agentless SSH nodes it inherits stored
// non-secret parameters, backs up the previous release to .opsx-prev, and
// switches the instance to the requested package version via SSH.
//
// This route is in handlerOwnedAuditRoutes so one-shot ssh_credentials never
// reach the audit log; upgradeDeploymentHandler writes a redacted
// deployment.upgrade audit entry directly.
func upgradeDeploymentHandler(svc *deployment.Service, ext *external.Service, arts *artifact.Service, st *store.Store, master seal.Key) http.HandlerFunc {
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
		var rec store.DeploymentRecord
		if svc != nil {
			rec, err = svc.Get(r.Context(), id)
		} else {
			rec, err = st.GetDeployment(r.Context(), id)
		}
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: get deployment for upgrade", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		// Inspect target nodes to detect agentless SSH deployments.
		var (
			sshTargets  []store.Node
			hasAgentTgt bool
		)
		if st != nil {
			targetIDSet := map[string]struct{}{}
			if dns, lerr := st.ListDeploymentNodes(r.Context(), id); lerr == nil {
				for _, dn := range dns {
					if dn.NodeID != "" {
						targetIDSet[dn.NodeID] = struct{}{}
					}
				}
			}
			var tgtSpec struct {
				Nodes []string `json:"nodes"`
				Group string   `json:"group"`
			}
			_ = json.Unmarshal([]byte(rec.Targets), &tgtSpec)
			for _, nid := range tgtSpec.Nodes {
				if nid != "" {
					targetIDSet[nid] = struct{}{}
				}
			}
			if tgtSpec.Group != "" {
				if allNodes, nerr := st.ListNodes(r.Context()); nerr == nil {
					for _, n := range allNodes {
						if n.Group == tgtSpec.Group {
							targetIDSet[n.ID] = struct{}{}
						}
					}
				}
			}
			for nid := range targetIDSet {
				n, nerr := st.GetNode(r.Context(), nid)
				if nerr != nil {
					continue
				}
				if n.AccessMode == store.AccessModeSSH {
					sshTargets = append(sshTargets, n)
				} else {
					hasAgentTgt = true
				}
			}
		}

		writeUpgradeAudit := func(result string) {
			writeDeploymentCustomAudit(r, st, "deployment.upgrade", id, result, map[string]any{
				"package_id": req.PackageID,
				"instance":   rec.Name,
			})
		}

		if len(sshTargets) > 0 && !hasAgentTgt {
			r = requestInEnvironment(r, rec.Environment)
			var checkChange func(context.Context) error
			if svc != nil {
				checkChange = svc.CheckChange
			}
			ctx, ok := authorizeChange(w, r, st, checkChange, "deployment", id)
			if !ok {
				writeUpgradeAudit("denied")
				return
			}
			if !gatePackageScript(w, r, st, req.PackageID, "upgrade", id+"|"+req.PackageID, raw) {
				writeUpgradeAudit("denied")
				return
			}
			dp, pstatus, perr := loadDeployPackage(ctx, st, req.PackageID)
			if perr != nil {
				writeUpgradeAudit("failure")
				writeError(w, pstatus, perr.Error())
				return
			}
			sshConns := make(map[string]resolvedSSHConn, len(sshTargets))
			for _, n := range sshTargets {
				conn, secrets, credStatus, credErr := resolveSSHConnParams(n, master, req.SSHCredentials[n.ID])
				if credErr != nil {
					writeUpgradeAudit("failure")
					writeError(w, credStatus, fmt.Sprintf("node %s: %v", n.ID, credErr))
					return
				}
				sshConns[n.ID] = resolvedSSHConn{params: conn, secrets: secrets}
			}
			// Inherit stored non-secret parameters, letting the target package's
			// default image take precedence unless explicitly overridden in req.Values.
			mergedParams := map[string]any{}
			if strings.TrimSpace(rec.Values) != "" {
				var stored map[string]any
				if json.Unmarshal([]byte(rec.Values), &stored) == nil {
					for k, v := range stored {
						if k == "image" {
							continue
						}
						mergedParams[k] = v
					}
				}
			}
			for k, v := range req.Values {
				mergedParams[k] = v
			}
			creds, secrets := loadDeployRegistries(ctx, st, master, false)
			results := make([]deployNodeResult, 0, len(sshTargets))
			for _, n := range sshTargets {
				results = append(results, deployToSSHNode(
					ctx, st, arts, dp, n, sshConns[n.ID],
					mergedParams, rec.Name, rec.Runtime, creds, secrets, false,
				))
			}
			writeUpgradeAudit("success")
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status": "upgrading",
				"tasks":  results,
			})
			return
		}

		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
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
			writeUpgradeAudit("denied")
			return
		}
		if !gatePackageScript(w, r, st, req.PackageID, "upgrade", id+"|"+req.PackageID, raw) {
			writeUpgradeAudit("denied")
			return
		}
		go func() {
			if err := svc.Upgrade(context.WithoutCancel(ctx), id, req.PackageID); err != nil {
				slog.Error("api: deployment upgrade failed", "deployment_id", id, "package_id", req.PackageID, "error", err)
			}
		}()
		writeUpgradeAudit("success")
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "upgrading"})
	}
}

type deploymentRollbackRequest struct {
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
}

// rollbackDeploymentHandler serves POST /api/v1/deployments/{id}/rollback.
// For Agent nodes it delegates to svc.Rollback asynchronously (202); for
// agentless SSH nodes it restores the previous compose snapshot over SSH and
// swaps CurrentVersion <-> PreviousVersion synchronously (200).
//
// This route is in handlerOwnedAuditRoutes so one-shot ssh_credentials never
// reach the audit log; rollbackDeploymentHandler writes a redacted
// deployment.rollback audit entry directly.
func rollbackDeploymentHandler(svc *deployment.Service, st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery mode is disabled by policy")
			return
		}
		var req deploymentRollbackRequest
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			if len(bytes.TrimSpace(raw)) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					writeError(w, http.StatusBadRequest, "invalid request body")
					return
				}
			}
		}
		id := chi.URLParam(r, "id")
		var (
			rec store.DeploymentRecord
			err error
		)
		if svc != nil {
			rec, err = svc.Get(r.Context(), id)
		} else {
			rec, err = st.GetDeployment(r.Context(), id)
		}
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "deployment not found")
				return
			}
			slog.Error("api: get deployment for rollback", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var nodes []store.DeploymentNode
		if svc != nil {
			nodes, err = svc.Nodes(r.Context(), id)
		} else {
			nodes, err = st.ListDeploymentNodes(r.Context(), id)
		}
		if err != nil {
			slog.Error("api: list deployment nodes for rollback", "deployment_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var (
			sshRollbackTargets []struct {
				dn   store.DeploymentNode
				node store.Node
			}
			hasAgentPrevious bool
		)
		for _, dn := range nodes {
			if dn.PreviousVersion == "" {
				continue
			}
			if st != nil {
				if n, nerr := st.GetNode(r.Context(), dn.NodeID); nerr == nil && n.AccessMode == store.AccessModeSSH {
					sshRollbackTargets = append(sshRollbackTargets, struct {
						dn   store.DeploymentNode
						node store.Node
					}{dn: dn, node: n})
					continue
				}
			}
			if dn.PreviousReleaseDir != "" {
				hasAgentPrevious = true
			}
		}
		if len(sshRollbackTargets) == 0 && !hasAgentPrevious {
			writeError(w, http.StatusConflict, "no previous version to roll back to")
			return
		}
		r = requestInEnvironment(r, rec.Environment)
		var checkChange func(context.Context) error
		if svc != nil {
			checkChange = svc.CheckChange
		}
		ctx, ok := authorizeChange(w, r, st, checkChange, "deployment", id)
		if !ok {
			return
		}

		// Handle SSH nodes synchronously if present.
		if len(sshRollbackTargets) > 0 && !hasAgentPrevious {
			type sshRollbackResult struct {
				NodeID  string `json:"node_id"`
				Version string `json:"version,omitempty"`
				Status  string `json:"status,omitempty"`
				Error   string `json:"error,omitempty"`
			}
			results := make([]sshRollbackResult, 0, len(sshRollbackTargets))
			failed := 0
			unknowns := 0
			persistUnknown := func(dn store.DeploymentNode, reason string) {
				keep := dn
				keep.Status = store.DeploymentNodeStatusUnknown
				keep.UpdatedAt = time.Now()
				if uerr := st.UpsertDeploymentNode(ctx, keep); uerr != nil {
					slog.Error("api: mark ssh rollback unknown", "deployment_id", id, "node_id", dn.NodeID, "reason", reason, "error", uerr)
				}
			}
			for _, tgt := range sshRollbackTargets {
				res := sshRollbackResult{NodeID: tgt.node.ID}
				conn, secrets, credStatus, cerr := resolveSSHConnParams(tgt.node, master, req.SSHCredentials[tgt.node.ID])
				if cerr != nil {
					if len(sshRollbackTargets) == 1 && credStatus >= 400 && credStatus < 500 {
						writeError(w, credStatus, cerr.Error())
						return
					}
					res.Error = cerr.Error()
					res.Status = store.DeploymentNodeStatusFailed
					failed++
					results = append(results, res)
					continue
				}
				releaseDir := strings.TrimSpace(tgt.dn.ReleaseDir)
				if releaseDir == "" {
					releaseDir = path.Join(sshNodeDeployRoot(tgt.node), rec.Name)
				}
				snapshotAt := tgt.dn.UpdatedAt
				confirmed := tgt.dn
				deploying := tgt.dn
				deploying.Status = store.DeploymentNodeStatusDeploying
				deploying.UpdatedAt = time.Now()
				_ = st.UpsertDeploymentNode(ctx, deploying)
				if snapped, serr := st.GetDeploymentNode(ctx, id, tgt.node.ID); serr == nil {
					snapshotAt = snapped.UpdatedAt
					confirmed.CurrentVersion = snapped.CurrentVersion
					confirmed.PreviousVersion = snapped.PreviousVersion
					confirmed.ReleaseDir = snapped.ReleaseDir
					confirmed.PreviousReleaseDir = snapped.PreviousReleaseDir
				}
				dialCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				client, _, derr := sshDeployDialFn(dialCtx, conn)
				if derr != nil {
					cancel()
					res.Error = scrubSecretsFromMessage(derr.Error(), secrets...)
					res.Status = store.DeploymentNodeStatusUnknown
					persistUnknown(confirmed, res.Error)
					failed++
					unknowns++
					results = append(results, res)
					continue
				}
				rerr := client.RollbackAndVerify(dialCtx, releaseDir, nil)
				_ = client.Close()
				cancel()
				if cur, gerr := st.GetDeploymentNode(ctx, id, tgt.node.ID); gerr == nil && cur.UpdatedAt.After(snapshotAt) {
					res.Error = "忽略过期的回滚结果，节点已有更新的操作"
					res.Status = cur.Status
					failed++
					results = append(results, res)
					continue
				}
				if rerr != nil {
					res.Error = scrubSecretsFromMessage(rerr.Error(), secrets...)
					status := store.DeploymentNodeStatusFailed
					if sshResultUnverified(dialCtx, rerr) {
						status = store.DeploymentNodeStatusUnknown
					}
					keep := confirmed
					keep.Status = status
					keep.UpdatedAt = time.Now()
					if uerr := st.UpsertDeploymentNode(ctx, keep); uerr != nil {
						status = store.DeploymentNodeStatusUnknown
						persistUnknown(confirmed, uerr.Error())
						unknowns++
					} else if status == store.DeploymentNodeStatusUnknown {
						unknowns++
					}
					res.Status = status
					failed++
					results = append(results, res)
					continue
				}
				now := time.Now()
				updated := confirmed
				updated.CurrentVersion = confirmed.PreviousVersion
				updated.PreviousVersion = ""
				updated.PreviousReleaseDir = ""
				updated.Status = store.DeploymentNodeStatusRolledBack
				updated.UpdatedAt = now
				if uerr := st.UpsertDeploymentNode(ctx, updated); uerr != nil {
					persistUnknown(confirmed, uerr.Error())
					res.Status = store.DeploymentNodeStatusUnknown
					res.Error = "回滚已复验，台账写入失败: " + uerr.Error()
					failed++
					unknowns++
					results = append(results, res)
					continue
				}
				res.Version = updated.CurrentVersion
				res.Status = updated.Status
				results = append(results, res)
			}
			// Keep deployments.package_id consistent with the rolled-back version
			// when all target SSH nodes rolled back to the same version.
			if failed == 0 && len(results) > 0 && results[0].Version != "" {
				rolledVer := results[0].Version
				allSame := true
				for _, r := range results[1:] {
					if r.Version != rolledVer {
						allSame = false
						break
					}
				}
				if allSame {
					if curPkg, perr := st.GetPackage(ctx, rec.PackageID); perr == nil {
						if pkgs, lerr := st.ListPackages(ctx); lerr == nil {
							for _, p := range pkgs {
								if p.Name == curPkg.Name && p.Version == rolledVer {
									_ = st.UpdateDeploymentPackage(ctx, id, p.ID)
									break
								}
							}
						}
					}
				}
			}
			outcome := "success"
			overall := "rolled_back"
			if failed > 0 {
				outcome = "failure"
				if failed < len(results) {
					outcome = "partial"
					overall = "partial"
				} else if unknowns > 0 {
					overall = "unknown"
				} else {
					overall = "failed"
				}
			}
			writeDeploymentCustomAudit(r, st, "deployment.rollback", id, outcome, map[string]any{
				"deployment_id": id,
				"name":          rec.Name,
				"mode":          "ssh",
				"total":         len(results),
				"failed":        failed,
			})
			writeJSON(w, http.StatusOK, map[string]any{"status": overall, "results": results})
			return
		}

		if svc == nil {
			writeError(w, http.StatusNotImplemented, "deployment service not configured")
			return
		}
		writeDeploymentCustomAudit(r, st, "deployment.rollback", id, "success", map[string]any{
			"deployment_id": id,
			"name":          rec.Name,
			"mode":          "agent",
		})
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
	JumpPassword       string `json:"jump_password"`
	JumpPrivateKeyPEM  string `json:"jump_private_key_pem"`
	JumpPassphrase     string `json:"jump_passphrase"`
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
				JumpPassword:       req.JumpPassword,
				JumpPrivateKeyPEM:  req.JumpPrivateKeyPEM,
				JumpPassphrase:     req.JumpPassphrase,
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

func writeDeploymentCustomAudit(r *http.Request, st *store.Store, action, target, outcome string, detail map[string]any) {
	if st == nil {
		return
	}
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil && sess.Username != "" {
		actor = sess.Username
	}
	b, err := json.Marshal(detail)
	if err != nil {
		b = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "deployment",
		TargetID:   target,
		Params:     string(b),
		Result:     outcome,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: audit deployment custom action", "action", action, "target", target, "error", err)
	}
}

type deploymentActionRequest struct {
	Action         string                    `json:"action"` // start | stop | restart | uninstall
	NodeIDs        json.RawMessage           `json:"node_ids,omitempty"`
	RemoveVolumes  bool                      `json:"remove_volumes,omitempty"`
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
}

type deploymentActionNodeResult struct {
	NodeID string `json:"node_id"`
	Status string `json:"status,omitempty"`
	TaskID string `json:"task_id,omitempty"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

func filterDeploymentNodesByID(nodes []store.DeploymentNode, ids []string) []store.DeploymentNode {
	if len(ids) == 0 {
		return nodes
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		if s := strings.TrimSpace(id); s != "" {
			want[s] = true
		}
	}
	out := make([]store.DeploymentNode, 0, len(nodes))
	for _, dn := range nodes {
		if want[dn.NodeID] {
			out = append(out, dn)
		}
	}
	return out
}

func buildAgentLifecycleSteps(rec store.DeploymentRecord, dn store.DeploymentNode, pkg *pkgformat.Package, action string, removeVolumes bool) ([]*agentv1.Step, error) {
	if rec.Runtime == "compose" || rec.Runtime == "" {
		releaseDir := strings.TrimSpace(dn.ReleaseDir)
		if releaseDir == "" && pkg != nil {
			releaseDir = deploy.NewLayout(pkg, rec.Name).Current
		}
		if releaseDir == "" {
			return nil, errors.New("compose release directory unknown")
		}
		composeFile := path.Join(releaseDir, "docker-compose.yml")
		mkStep := func(id, mod string, volumes bool) (*agentv1.Step, error) {
			payload := map[string]any{"project": rec.Name, "file": composeFile}
			if volumes && mod == "compose.down" {
				payload["volumes"] = true
			}
			args, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			return &agentv1.Step{Id: id, Module: mod, Args: args}, nil
		}
		switch action {
		case "start":
			s, err := mkStep("compose-start", "compose.up", false)
			return []*agentv1.Step{s}, err
		case "stop":
			s, err := mkStep("compose-stop", "compose.down", false)
			return []*agentv1.Step{s}, err
		case "restart":
			s1, err := mkStep("compose-down", "compose.down", false)
			if err != nil {
				return nil, err
			}
			s2, err := mkStep("compose-up", "compose.up", false)
			if err != nil {
				return nil, err
			}
			return []*agentv1.Step{s1, s2}, nil
		case "uninstall":
			s, err := mkStep("compose-uninstall", "compose.down", removeVolumes)
			return []*agentv1.Step{s}, err
		default:
			return nil, fmt.Errorf("unsupported action %q", action)
		}
	}
	if rec.Runtime == "systemd" {
		unit := fmt.Sprintf("opsx-%s.service", rec.Name)
		if pkg != nil {
			if rtNode, ok := pkg.Runtimes["systemd"]; ok && rtNode.Kind != 0 {
				var rtSpec struct {
					Unit string `yaml:"unit"`
				}
				if err := rtNode.Decode(&rtSpec); err == nil && strings.TrimSpace(rtSpec.Unit) != "" {
					unit = strings.TrimSpace(rtSpec.Unit)
				}
			}
		}
		mod := "systemd." + action
		if action == "uninstall" {
			return nil, errors.New("systemd 暂不支持卸载，可单独停止服务")
		}
		args, _ := json.Marshal(map[string]any{"unit": unit})
		return []*agentv1.Step{{Id: "systemd-" + action, Module: mod, Args: args}}, nil
	}
	return nil, fmt.Errorf("unsupported runtime %q", rec.Runtime)
}

// deploymentActionHandler serves POST /api/v1/deployments/{id}/actions:
// executes start, stop, restart, or uninstall across target nodes (both SSH
// agentless nodes and persistent Agent nodes).
func deploymentActionHandler(svc *deployment.Service, tasks *task.Service, st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			writeError(w, http.StatusNotImplemented, "store not configured")
			return
		}
		var req deploymentActionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		action := strings.ToLower(strings.TrimSpace(req.Action))
		// For uninstall, omitted node_ids defaults to all nodes. Explicit null is invalid.
		var nodeIDs []string
		if req.NodeIDs != nil {
			if err := json.Unmarshal(req.NodeIDs, &nodeIDs); err != nil || (action == "uninstall" && nodeIDs == nil) {
				writeError(w, http.StatusBadRequest, "invalid node_ids")
				return
			}
		}
		switch action {
		case "start", "stop", "restart", "uninstall":
		default:
			writeError(w, http.StatusBadRequest, "action must be one of start, stop, restart, uninstall")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct deployment lifecycle actions are disabled by control-plane delivery policy")
			return
		}

		id := chi.URLParam(r, "id")
		rec, err := st.GetDeployment(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "deployment not found")
			return
		}
		if err != nil {
			slog.Error("api: get deployment for action", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		r = requestInEnvironment(r, rec.Environment)
		var checkChange func(context.Context) error
		if svc != nil {
			checkChange = svc.CheckChange
		}
		if _, ok := authorizeChange(w, r, st, checkChange, "deployment", id); !ok {
			return
		}
		var requester store.User
		if action == "uninstall" {
			var ok bool
			requester, ok = loadActionUser(w, r, st)
			if !ok {
				return
			}
			if !authz.Allows(requester.Role, "deployment.delete") {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			if rec.Runtime == "systemd" {
				writeError(w, http.StatusBadRequest, "systemd 暂不支持卸载，可单独停止服务")
				return
			}
			if rec.Runtime != "" && rec.Runtime != "compose" {
				writeError(w, http.StatusBadRequest, "unsupported runtime")
				return
			}
		}
		allNodes, err := st.ListDeploymentNodes(r.Context(), id)
		if err != nil {
			slog.Error("api: list deployment nodes for action", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		targets := filterDeploymentNodesByID(allNodes, nodeIDs)
		if len(targets) == 0 {
			writeError(w, http.StatusBadRequest, "no matching target nodes in deployment")
			return
		}

		var pkg *pkgformat.Package
		if prec, perr := st.GetPackage(r.Context(), rec.PackageID); perr == nil {
			pkg, _ = pkgformat.ParsePackage(prec.Manifest)
		}

		// Validate the entire uninstall before requesting or consuming approval.
		// Use the checked node snapshots when dispatching to avoid switching groups.
		checked := make(map[string]store.Node)
		if action == "uninstall" {
			want := make(map[string]bool)
			for _, id := range nodeIDs {
				want[strings.TrimSpace(id)] = true
			}
			if nodeIDs != nil && len(want) != len(targets) {
				writeError(w, http.StatusBadRequest, "invalid uninstall targets")
				return
			}
			ids := make([]string, 0, len(targets))
			for _, dn := range targets {
				node, err := st.GetNode(r.Context(), dn.NodeID)
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusBadRequest, "missing uninstall target")
					return
				}
				if err != nil {
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
				if !mayUninstallNode(requester, rec, node) {
					writeError(w, http.StatusNotFound, "deployment not found")
					return
				}
				if node.AccessMode == store.AccessModeSSH {
					if _, _, code, err := resolveSSHConnParams(node, master, req.SSHCredentials[node.ID]); err != nil {
						writeError(w, code, err.Error())
						return
					}
				} else if _, err := buildAgentLifecycleSteps(rec, dn, pkg, action, req.RemoveVolumes); err != nil {
					writeError(w, http.StatusBadRequest, err.Error())
					return
				}
				checked[node.ID] = node
				ids = append(ids, node.ID)
			}
			sort.Strings(ids)
			payload, _ := json.Marshal(uninstallApproval{Action: action, DeploymentID: id, NodeIDs: ids, RemoveVolumes: req.RemoveVolumes})
			if !requireReadyApproval(w, r, st, "deployment.delete", string(payload)) {
				return
			}
		}

		results := make([]deploymentActionNodeResult, 0, len(targets))
		failed := 0
		deploymentDeleted := false
		taskIDs := make(map[string]string)

		for _, dn := range targets {
			res := deploymentActionNodeResult{NodeID: dn.NodeID}
			node, ok := checked[dn.NodeID]
			var nerr error
			if !ok {
				node, nerr = st.GetNode(r.Context(), dn.NodeID)
			}
			if nerr != nil {
				res.Status = "unknown"
				res.Error = "无法获取节点，执行结果未知"
				failed++
				results = append(results, res)
				continue
			}

			if node.AccessMode == store.AccessModeSSH {
				conn, secrets, credStatus, cerr := resolveSSHConnParams(node, master, req.SSHCredentials[node.ID])
				if cerr != nil {
					if len(targets) == 1 && credStatus >= 400 && credStatus < 500 {
						writeError(w, credStatus, cerr.Error())
						return
					}
					res.Error = cerr.Error()
					failed++
					results = append(results, res)
					continue
				}
				releaseDir := strings.TrimSpace(dn.ReleaseDir)
				if releaseDir == "" {
					releaseDir = path.Join(sshNodeDeployRoot(node), rec.Name)
				}
				actCtx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
				client, _, derr := sshDeployDialFn(actCtx, conn)
				if derr != nil {
					cancel()
					res.Error = scrubSecretsFromMessage(derr.Error(), secrets...)
					failed++
					results = append(results, res)
					continue
				}
				snapshot, err := st.BeginSSHLifecycle(actCtx, dn)
				if err != nil {
					_ = client.Close()
					cancel()
					res.Error = "实例状态已变化或无法核对，未执行 SSH 操作"
					failed++
					results = append(results, res)
					continue
				}
				out, aerr := client.ComposeAction(actCtx, releaseDir, action, req.RemoveVolumes)
				_ = client.Close()
				cancel()
				if aerr != nil {
					res.Error = scrubSecretsFromMessage(aerr.Error(), secrets...)
					failed++
					results = append(results, res)
					continue
				}
				res.Output = scrubSecretsFromMessage(strings.TrimSpace(out), secrets...)
				status, deleted, err := st.CompleteSSHLifecycle(r.Context(), snapshot, action)
				if err != nil {
					slog.Error("api: record SSH lifecycle result", "id", id, "node", node.ID, "error", err)
					res.Status = "unknown"
					res.Error = "SSH 操作已执行，台账更新失败，请核对实例状态"
					failed++
				} else {
					res.Status = status
					deploymentDeleted = deploymentDeleted || deleted
				}
				results = append(results, res)
				continue
			}

			// Agent node path.
			if tasks == nil {
				res.Error = "task service not configured"
				failed++
				results = append(results, res)
				continue
			}
			steps, serr := buildAgentLifecycleSteps(rec, dn, pkg, action, req.RemoveVolumes)
			if serr != nil {
				res.Error = serr.Error()
				failed++
				results = append(results, res)
				continue
			}
			t, terr := tasks.CreateLifecycle(r.Context(), dn, rec.Name, action, steps)
			if terr != nil {
				res.Error = terr.Error()
				if errors.Is(terr, store.ErrNotFound) {
					res.Error = "实例状态已变化，请刷新后重新确认操作"
				}
				failed++
				results = append(results, res)
				continue
			}
			res.TaskID = t.ID
			res.Status = t.Status
			taskIDs[node.ID] = t.ID
			results = append(results, res)
		}

		outcome := "success"
		switch {
		case failed == len(results):
			outcome = "failure"
		case failed > 0:
			outcome = "partial"
		case len(taskIDs) > 0:
			outcome = "submitted"
		}
		writeDeploymentCustomAudit(r, st, "deployment.action", id, outcome, map[string]any{
			"deployment_id":      id,
			"name":               rec.Name,
			"action":             action,
			"remove_volumes":     req.RemoveVolumes,
			"task_ids":           taskIDs,
			"total":              len(results),
			"failed":             failed,
			"deployment_deleted": deploymentDeleted,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"action":             action,
			"results":            results,
			"deployment_deleted": deploymentDeleted,
		})
	}
}

type syncDeploymentStatusRequest struct {
	NodeIDs        []string                  `json:"node_ids,omitempty"`
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
}

type syncDeploymentNodeResult struct {
	NodeID     string                      `json:"node_id"`
	Status     string                      `json:"status,omitempty"`
	Containers []sshdeploy.ContainerStatus `json:"containers,omitempty"`
	Error      string                      `json:"error,omitempty"`
}

// syncDeploymentStatusHandler serves POST /api/v1/deployments/{id}/sync-status:
// verifies the live instance marker, images, required services, and readiness
// before promoting a pending candidate or reconciling running/stopped.
func syncDeploymentStatusHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			writeError(w, http.StatusNotImplemented, "store not configured")
			return
		}
		var req syncDeploymentStatusRequest
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			if len(bytes.TrimSpace(raw)) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					writeError(w, http.StatusBadRequest, "invalid request body")
					return
				}
			}
		}
		id := chi.URLParam(r, "id")
		rec, err := st.GetDeployment(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "deployment not found")
			return
		}
		if err != nil {
			slog.Error("api: get deployment for sync-status", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		allNodes, err := st.ListDeploymentNodes(r.Context(), id)
		if err != nil {
			slog.Error("api: list deployment nodes for sync-status", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		targets := filterDeploymentNodesByID(allNodes, req.NodeIDs)
		results := make([]syncDeploymentNodeResult, 0, len(targets))
		failed := 0

		persistUnknown := func(dn store.DeploymentNode, reason string) {
			keep := dn
			keep.Status = store.DeploymentNodeStatusUnknown
			keep.UpdatedAt = time.Now()
			if uerr := st.UpsertDeploymentNode(r.Context(), keep); uerr != nil {
				slog.Error("api: mark sync-status unknown", "deployment_id", id, "node_id", dn.NodeID, "reason", reason, "error", uerr)
			}
		}

		for _, dn := range targets {
			node, nerr := st.GetNode(r.Context(), dn.NodeID)
			if nerr != nil || node.AccessMode != store.AccessModeSSH {
				continue
			}
			res := syncDeploymentNodeResult{NodeID: node.ID}
			conn, secrets, credStatus, cerr := resolveSSHConnParams(node, master, req.SSHCredentials[node.ID])
			if cerr != nil {
				if len(targets) == 1 && credStatus >= 400 && credStatus < 500 {
					writeError(w, credStatus, cerr.Error())
					return
				}
				res.Error = cerr.Error()
				failed++
				results = append(results, res)
				continue
			}
			releaseDir := strings.TrimSpace(dn.ReleaseDir)
			if releaseDir == "" {
				releaseDir = path.Join(sshNodeDeployRoot(node), rec.Name)
			}
			snapshotAt := dn.UpdatedAt
			confirmed := dn
			probeCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			client, _, derr := sshDeployDialFn(probeCtx, conn)
			if derr != nil {
				cancel()
				res.Error = scrubSecretsFromMessage(derr.Error(), secrets...)
				res.Status = store.DeploymentNodeStatusUnknown
				persistUnknown(confirmed, res.Error)
				failed++
				results = append(results, res)
				continue
			}
			active, aerr := client.ReadActiveRelease(probeCtx, releaseDir)
			containers, serr := client.ComposeStatus(probeCtx, releaseDir)
			pending, perr := st.GetPendingDelivery(r.Context(), id, node.ID)
			hasPending := perr == nil
			var pendingPtr *store.PendingDelivery
			if hasPending {
				pendingPtr = &pending
			}
			liveOK, liveErr := false, error(nil)
			if aerr == nil && serr == nil {
				liveOK, liveErr = verifyLiveRelease(probeCtx, st, client, rec, active, containers, pendingPtr)
			}
			_ = client.Close()
			cancel()

			if cur, gerr := st.GetDeploymentNode(r.Context(), id, node.ID); gerr == nil && cur.UpdatedAt.After(snapshotAt) {
				res.Error = "忽略过期的同步结果，节点已有更新的操作"
				res.Status = cur.Status
				failed++
				results = append(results, res)
				continue
			}

			if containers == nil {
				containers = []sshdeploy.ContainerStatus{}
			}
			res.Containers = containers

			if aerr != nil || strings.TrimSpace(active.Version) == "" {
				res.Status = store.DeploymentNodeStatusUnknown
				res.Error = "缺少可识别的生效记录，保持待核实"
				persistUnknown(confirmed, res.Error)
				failed++
				results = append(results, res)
				continue
			}
			if hasPending && !activeReleaseComplete(active) {
				res.Status = store.DeploymentNodeStatusUnknown
				res.Error = "生效记录身份不完整，保持待核实"
				persistUnknown(confirmed, res.Error)
				failed++
				results = append(results, res)
				continue
			}
			if serr != nil {
				res.Error = scrubSecretsFromMessage(serr.Error(), secrets...)
				res.Status = store.DeploymentNodeStatusUnknown
				persistUnknown(confirmed, res.Error)
				failed++
				results = append(results, res)
				continue
			}

			next := confirmed
			next.UpdatedAt = time.Now()
			promote := hasPending && liveOK && activeMatchesPending(rec.Name, active, pending)
			if promote {
				if confirmed.CurrentVersion != "" && confirmed.CurrentVersion != pending.Version {
					next.PreviousVersion = confirmed.CurrentVersion
					next.PreviousReleaseDir = confirmed.ReleaseDir
				}
				next.CurrentVersion = pending.Version
				next.Status = store.DeploymentNodeStatusRunning
				if pending.CandidateDir != "" {
					next.ReleaseDir = releaseDir
				}
			} else if liveOK && (confirmed.CurrentVersion == "" || active.Version == confirmed.CurrentVersion) {
				next.Status = store.DeploymentNodeStatusRunning
				if confirmed.CurrentVersion == "" {
					next.CurrentVersion = active.Version
				}
			} else if hasPending {
				next.Status = confirmed.Status
				if liveErr != nil {
					res.Error = liveErr.Error()
				}
			} else if !liveOK && confirmed.CurrentVersion != "" {
				next.Status = confirmed.Status
				if next.Status == "" {
					next.Status = store.DeploymentNodeStatusUnknown
				}
				if liveErr != nil {
					res.Error = liveErr.Error()
				} else {
					res.Error = "现场核对未完成，保持上次确认状态"
				}
			} else {
				next.Status = store.DeploymentNodeStatusUnknown
				res.Error = "生效记录与当前版本不一致，保持待核实"
			}

			if uerr := st.UpsertDeploymentNode(r.Context(), next); uerr != nil {
				persistUnknown(confirmed, uerr.Error())
				res.Status = store.DeploymentNodeStatusUnknown
				res.Error = "同步已核对，台账写入失败: " + uerr.Error()
				failed++
				results = append(results, res)
				continue
			}
			if promote {
				_ = st.DeletePendingDelivery(r.Context(), id, node.ID)
				if pending.PackageID != "" && pending.PackageID != rec.PackageID {
					_ = st.UpdateDeploymentPackage(r.Context(), id, pending.PackageID)
				}
				if pending.ParamsRef != "" && pending.ParamsRef != "{}" {
					_ = st.UpdateDeploymentValues(r.Context(), id, pending.ParamsRef)
				}
			} else if next.Status == store.DeploymentNodeStatusUnknown {
				failed++
			}
			res.Status = next.Status
			results = append(results, res)
		}

		outcome := "success"
		if failed > 0 && failed == len(results) {
			outcome = "failure"
		}
		writeDeploymentCustomAudit(r, st, "deployment.sync_status", id, outcome, map[string]any{
			"deployment_id": id,
			"name":          rec.Name,
			"total":         len(results),
			"failed":        failed,
		})
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	}
}

func activeReleaseComplete(active sshdeploy.ActiveRelease) bool {
	if strings.TrimSpace(active.Instance) == "" || strings.TrimSpace(active.PackageID) == "" {
		return false
	}
	if strings.TrimSpace(active.Version) == "" || strings.TrimSpace(active.ManifestSHA256) == "" {
		return false
	}
	if len(active.Images) == 0 {
		return false
	}
	for _, id := range active.Images {
		if strings.TrimSpace(id) == "" {
			return false
		}
	}
	return true
}

func activeMatchesPending(instance string, active sshdeploy.ActiveRelease, pending store.PendingDelivery) bool {
	if !activeReleaseComplete(active) {
		return false
	}
	if strings.TrimSpace(pending.PackageID) == "" || strings.TrimSpace(pending.Version) == "" || strings.TrimSpace(pending.ManifestSHA256) == "" {
		return false
	}
	if active.Instance != instance {
		return false
	}
	if active.PackageID != pending.PackageID {
		return false
	}
	if active.Version != pending.Version {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(active.ManifestSHA256), strings.TrimSpace(pending.ManifestSHA256)) {
		return false
	}
	return true
}

func verifyLiveRelease(ctx context.Context, st *store.Store, client sshDeployClient, rec store.DeploymentRecord, active sshdeploy.ActiveRelease, containers []sshdeploy.ContainerStatus, pending *store.PendingDelivery) (bool, error) {
	if strings.TrimSpace(active.Instance) == "" || active.Instance != rec.Name {
		return false, fmt.Errorf("active instance %s does not match %s", active.Instance, rec.Name)
	}
	if len(active.Images) == 0 {
		return false, errors.New("active release has no image identity")
	}
	byService := make(map[string]sshdeploy.ContainerStatus, len(containers))
	for _, c := range containers {
		svc := strings.TrimSpace(c.Service)
		if svc == "" {
			svc = strings.TrimSpace(c.Name)
		}
		byService[svc] = c
	}
	for svc, wantID := range active.Images {
		c, ok := byService[svc]
		if !ok {
			return false, fmt.Errorf("required service %s is not present", svc)
		}
		if !strings.EqualFold(strings.TrimSpace(c.State), "running") {
			return false, fmt.Errorf("required service %s is %s", svc, c.State)
		}
		if strings.Contains(strings.ToLower(c.Status), "unhealthy") {
			return false, fmt.Errorf("required service %s is unhealthy", svc)
		}
		gotID, err := client.ContainerImageID(ctx, c.Name)
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(wantID) == "" || strings.TrimSpace(gotID) != strings.TrimSpace(wantID) {
			return false, fmt.Errorf("service %s image %s, want %s", svc, gotID, wantID)
		}
	}
	if err := probeDeploymentReadiness(ctx, st, client, rec, pending); err != nil {
		return false, err
	}
	return true, nil
}

func probeDeploymentReadiness(ctx context.Context, st *store.Store, client sshDeployClient, rec store.DeploymentRecord, pending *store.PendingDelivery) error {
	valuesJSON := rec.Values
	packageID := rec.PackageID
	if pending != nil {
		if ref := strings.TrimSpace(pending.ParamsRef); ref != "" && ref != "{}" {
			valuesJSON = ref
		}
		if id := strings.TrimSpace(pending.PackageID); id != "" {
			packageID = id
		}
	}

	port := ""
	httpURL := ""
	var values map[string]any
	if json.Unmarshal([]byte(valuesJSON), &values) == nil {
		if p, ok := values["port"]; ok {
			port = strings.TrimSpace(fmt.Sprint(p))
		}
		if p, ok := values["http_port"]; ok && port == "" {
			port = strings.TrimSpace(fmt.Sprint(p))
		}
	}
	if st != nil && packageID != "" {
		if dp, _, err := loadDeployPackage(ctx, st, packageID); err == nil && dp != nil && dp.pkg != nil {
			if node, ok := dp.pkg.Health["readiness"]; ok {
				var readiness struct {
					TCP *struct {
						Addr string `yaml:"addr"`
					} `yaml:"tcp"`
					HTTP *struct {
						URL string `yaml:"url"`
					} `yaml:"http"`
				}
				if node.Decode(&readiness) == nil {
					if readiness.HTTP != nil {
						httpURL = strings.TrimSpace(readiness.HTTP.URL)
					}
					if port == "" && readiness.TCP != nil {
						if _, p, err := splitHostPort(readiness.TCP.Addr); err == nil {
							port = p
						}
					}
				}
			}
		}
	}

	if httpURL != "" && !strings.Contains(httpURL, "{{") && !strings.ContainsAny(httpURL, "\r\n\x00`$\"'\\") {
		cmd := fmt.Sprintf("curl -fsS --max-time 3 '%s'", httpURL)
		if _, err := client.RunPriv(ctx, cmd); err != nil {
			return fmt.Errorf("readiness probe failed: %w", err)
		}
		return nil
	}

	if port == "" {
		return nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("readiness probe port %q is invalid", port)
	}
	port = strconv.Itoa(n)
	cmd := fmt.Sprintf(
		`if command -v timeout >/dev/null 2>&1; then timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ 127.0.0.1 %s; else bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ 127.0.0.1 %s; fi`,
		port, port,
	)
	if _, err := client.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("readiness probe failed: %w", err)
	}
	return nil
}

func splitHostPort(addr string) (string, string, error) {
	addr = strings.TrimSpace(addr)
	host, port, ok := strings.Cut(addr, ":")
	if !ok || host == "" || port == "" {
		return "", "", fmt.Errorf("invalid addr %q", addr)
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[:i], addr[i+1:], nil
	}
	return host, port, nil
}
