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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// baselineInstance is the fixed task instance of every baseline task:
// the (node, instance) lock serializes baseline runs without blocking
// other instances' tasks on the same node.
const baselineInstance = "baseline"

// baselineApplyRequest is the body of POST /api/v1/baseline/apply.
// Params overrides the built-in package's parameter defaults; unknown
// keys are rejected.
type baselineApplyRequest struct {
	NodeID string         `json:"node_id"`
	Params map[string]any `json:"params"`
}

// baselineParams is the typed, merged parameter set used to build the
// baseline step sequence. It mirrors the params schema of the built-in
// server-baseline package.
type baselineParams struct {
	NTPServers  []string       `json:"ntp_servers"`
	Hostname    string         `json:"hostname"`
	OpsUser     string         `json:"ops_user"`
	SwapOff     bool           `json:"swap_off"`
	Serve       bool           `json:"serve"`
	AllowSubnet string         `json:"allow_subnet"`
	Ports       []baselinePort `json:"ports"`
	DryRun      bool           `json:"dry_run"`
	Sysctl      map[string]any `json:"sysctl"`
	Nofile      int64          `json:"nofile"`
}

// baselinePort is one declared firewall port (proto must be tcp or udp).
type baselinePort struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

// baselinePackageView is the package metadata part of the params
// response.
type baselinePackageView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Revision int    `json:"revision"`
	Trust    string `json:"trust"`
}

// baselineLastTaskView is the latest baseline task summary of the params
// response.
type baselineLastTaskView struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// baselineApplyHandler serves POST /api/v1/baseline/apply: it reads the
// built-in baseline package, merges the request params over the schema
// defaults, builds the baseline step sequence and creates a task with
// instance "baseline" through CreateWithPreflight (the package preflight
// rendered with {Params: merged}). Success yields 201 with the task ID
// and status; a failed preflight still yields 201 (the task was created)
// with status "failed" and the preflight error, so the client can inspect
// the task events. An active baseline task on the node yields 409 and an
// unknown node 404. When no task service is configured the endpoint
// reports 501.
//
// The AuditLog middleware already records baseline.apply for this route;
// the handler must not write an audit entry itself.
func baselineApplyHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req baselineApplyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		n, err := st.GetNode(r.Context(), req.NodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			slog.Error("api: get node for baseline", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		rec, p, err := loadBaselinePackage(r.Context(), st)
		if err != nil {
			slog.Error("api: load baseline package", "error", err)
			writeError(w, http.StatusInternalServerError, "baseline package not available")
			return
		}
		merged, err := mergeBaselineParams(p, req.Params)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var bp baselineParams
		if err := roundTripJSON(merged, &bp); err != nil {
			writeError(w, http.StatusBadRequest, "invalid baseline params: "+err.Error())
			return
		}
		if err := validateBaselineParams(bp); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		steps, err := buildBaselineSteps(bp)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		items, err := pkgformat.ParsePreflight(p.Preflight)
		if err != nil {
			slog.Error("api: parse baseline preflight", "package", rec.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		ctxData := map[string]any{"Params": merged}
		t, err := svc.CreateWithPreflight(r.Context(), req.NodeID, baselineInstance, steps, items, ctxData)
		if errors.Is(err, store.ErrTaskLocked) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			if t.ID == "" {
				slog.Error("api: create baseline task", "node_id", req.NodeID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			// Preflight failed: the task is recorded as failed with a
			// task_failed event; return its ID so the client can read
			// the reason from the task events.
			writeJSON(w, http.StatusCreated, map[string]any{
				"task_id": t.ID,
				"status":  t.Status,
				"error":   err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"task_id": t.ID, "status": t.Status})
	}
}

// baselineParamsHandler serves GET /api/v1/baseline/params?node_id=:
// the built-in baseline package metadata, its params schema and
// defaults, plus the latest instance="baseline" task of the node (null
// when none exists). A missing node_id yields 400 and an unknown node
// 404. When no task service is configured the endpoint reports 501.
func baselineParamsHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		node, err := st.GetNode(r.Context(), nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			slog.Error("api: get node for baseline params", "node_id", nodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, node.Group) {
			return
		}
		rec, p, err := loadBaselinePackage(r.Context(), st)
		if err != nil {
			slog.Error("api: load baseline package", "error", err)
			writeError(w, http.StatusInternalServerError, "baseline package not available")
			return
		}
		schema, err := baselineParamSchema(p)
		if err != nil {
			slog.Error("api: decode baseline params schema", "package", rec.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		tasks, err := svc.List(r.Context(), nodeID, "")
		if err != nil {
			slog.Error("api: list baseline tasks", "node_id", nodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var last *baselineLastTaskView
		for _, t := range tasks { // newest first
			if t.Instance == baselineInstance {
				last = &baselineLastTaskView{
					ID:        t.ID,
					Status:    t.Status,
					CreatedAt: t.CreatedAt,
					UpdatedAt: t.UpdatedAt,
				}
				break
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"package": baselinePackageView{
				ID:       rec.ID,
				Name:     rec.Name,
				Version:  rec.Version,
				Revision: rec.Revision,
				Trust:    rec.Trust,
			},
			"params":    schema,
			"defaults":  baselineParamDefaults(p),
			"last_task": last,
		})
	}
}

// loadBaselinePackage reads the built-in baseline package record and
// parses its manifest.
func loadBaselinePackage(ctx context.Context, st *store.Store) (store.PackageRecord, *pkgformat.Package, error) {
	rec, err := st.GetPackage(ctx, builtin.BaselinePackageID)
	if err != nil {
		return store.PackageRecord{}, nil, fmt.Errorf("api: get baseline package: %w", err)
	}
	p, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return store.PackageRecord{}, nil, fmt.Errorf("api: parse baseline manifest: %w", err)
	}
	return rec, p, nil
}

// baselineParamSchema decodes the package params JSON Schema node into a
// JSON-ready value.
func baselineParamSchema(p *pkgformat.Package) (map[string]any, error) {
	var schema map[string]any
	if err := p.Params.Decode(&schema); err != nil {
		return nil, err
	}
	return schema, nil
}

// baselineParamDefaults extracts the schema defaults
// (properties.*.default). render.NewValidateContext builds exactly those
// defaults for template validation; only its Params map is used here.
func baselineParamDefaults(p *pkgformat.Package) map[string]any {
	return render.NewValidateContext(p, "amd64").Params
}

// mergeBaselineParams overlays the user params on the schema defaults.
// Keys absent from the schema are rejected so typos cannot silently skip
// a baseline setting.
func mergeBaselineParams(p *pkgformat.Package, user map[string]any) (map[string]any, error) {
	schema, err := baselineParamSchema(p)
	if err != nil {
		return nil, fmt.Errorf("decode params schema: %w", err)
	}
	props, _ := schema["properties"].(map[string]any)
	var unknown []string
	for k := range user {
		if _, ok := props[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown baseline params: %s", strings.Join(unknown, ", "))
	}
	merged := baselineParamDefaults(p)
	for k, v := range user {
		merged[k] = v
	}
	return merged, nil
}

// roundTripJSON re-encodes v and decodes it into out, converting the
// merged YAML/JSON value tree into the typed params struct.
func roundTripJSON(v any, out any) error {
	blob, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(blob, out)
}

// validateBaselineParams rejects parameter combinations that could never
// produce a valid step sequence.
func validateBaselineParams(bp baselineParams) error {
	if strings.TrimSpace(bp.OpsUser) == "" {
		return errors.New("params.ops_user must not be empty")
	}
	if bp.Nofile <= 0 {
		return errors.New("params.nofile must be positive")
	}
	for i, port := range bp.Ports {
		if port.Port < 1 || port.Port > 65535 {
			return fmt.Errorf("params.ports[%d].port must be between 1 and 65535", i)
		}
		if port.Proto != "tcp" && port.Proto != "udp" {
			return fmt.Errorf("params.ports[%d].proto must be tcp or udp", i)
		}
	}
	return nil
}

// buildBaselineSteps constructs the baseline step sequence from the
// merged params (plan Task 8):
//
//  1. hostname.set   (hostname non-empty)
//  2. time.sync      (ntp_servers non-empty or serve=true)
//  3. user.create    (ops_user)
//  4. sysctl.set × N (sysctl map, sorted keys)
//  5. ulimit.set     (* soft nofile + * hard nofile)
//  6. swap.off       (swap_off=true)
//  7. firewall.open  (ports non-empty)
//  8. selinux.check
//  9. disk.identify
//
// dry_run=true keeps only the read-only steps 8 and 9. Every step's
// idempotency key is derived from its module and args, so re-applying
// the same params replays the recorded step results on the agent.
func buildBaselineSteps(bp baselineParams) ([]*agentv1.Step, error) {
	var steps []*agentv1.Step
	add := func(id, module string, args any) error {
		blob, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("marshal %s args: %w", module, err)
		}
		steps = append(steps, &agentv1.Step{
			Id:             id,
			IdempotencyKey: baselineIdempotencyKey(module, blob),
			Module:         module,
			Args:           blob,
		})
		return nil
	}

	if bp.DryRun {
		if err := add("selinux.check", "selinux.check", map[string]any{}); err != nil {
			return nil, err
		}
		if err := add("disk.identify", "disk.identify", map[string]any{}); err != nil {
			return nil, err
		}
		return steps, nil
	}

	if bp.Hostname != "" {
		if err := add("hostname.set", "hostname.set", map[string]any{"hostname": bp.Hostname}); err != nil {
			return nil, err
		}
	}
	if len(bp.NTPServers) > 0 || bp.Serve {
		servers := bp.NTPServers
		if servers == nil {
			servers = []string{}
		}
		if err := add("time.sync", "time.sync", map[string]any{
			"servers":      servers,
			"serve":        bp.Serve,
			"allow_subnet": bp.AllowSubnet,
		}); err != nil {
			return nil, err
		}
	}
	if err := add("user.create", "user.create", map[string]any{"name": bp.OpsUser, "system": true}); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(bp.Sysctl))
	for k := range bp.Sysctl {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, err := baselineScalarString(bp.Sysctl[k])
		if err != nil {
			return nil, fmt.Errorf("params.sysctl[%s]: %w", k, err)
		}
		if err := add("sysctl.set:"+k, "sysctl.set", map[string]any{"key": k, "value": v}); err != nil {
			return nil, err
		}
	}
	nofile := strconv.FormatInt(bp.Nofile, 10)
	if err := add("ulimit.set:soft", "ulimit.set", map[string]any{
		"domain": "*", "type": "soft", "item": "nofile", "value": nofile,
	}); err != nil {
		return nil, err
	}
	if err := add("ulimit.set:hard", "ulimit.set", map[string]any{
		"domain": "*", "type": "hard", "item": "nofile", "value": nofile,
	}); err != nil {
		return nil, err
	}
	if bp.SwapOff {
		if err := add("swap.off", "swap.off", map[string]any{}); err != nil {
			return nil, err
		}
	}
	if len(bp.Ports) > 0 {
		if err := add("firewall.open", "firewall.open", map[string]any{"ports": bp.Ports}); err != nil {
			return nil, err
		}
	}
	if err := add("selinux.check", "selinux.check", map[string]any{}); err != nil {
		return nil, err
	}
	if err := add("disk.identify", "disk.identify", map[string]any{}); err != nil {
		return nil, err
	}
	return steps, nil
}

// baselineIdempotencyKey derives a step's idempotency key from the
// module name and its canonical JSON args:
// hex(sha256(module + "\x00" + args))[:16]. json.Marshal sorts map keys,
// so identical params always produce identical keys.
func baselineIdempotencyKey(module string, args []byte) string {
	h := sha256.New()
	h.Write([]byte(module))
	h.Write([]byte{0})
	h.Write(args)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// baselineScalarString renders a sysctl value as the string the
// sysctl.set module expects. Strings pass through; JSON numbers and
// booleans are stringified; objects, arrays and null are rejected.
func baselineScalarString(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case bool:
		return strconv.FormatBool(t), nil
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10), nil
		}
		return strconv.FormatFloat(t, 'f', -1, 64), nil
	default:
		return "", fmt.Errorf("value must be a string, number or boolean, got %T", v)
	}
}
