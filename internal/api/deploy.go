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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/catalog"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// defaultDeployPlatform is the fallback node platform used when a node
// has not reported facts (or reported no architecture). The fallback is
// recorded as a note on the node's deploy result.
const defaultDeployPlatform = "linux/amd64"

// deployRequest is the body of POST /api/v1/packages/deploy. Exactly one
// of NodeIDs and Group selects the targets; Params overrides the package
// parameter defaults; Instance names the task instance (required for
// scope:instance packages, defaults to the package name otherwise).
type deployRequest struct {
	PackageID           string         `json:"package_id"`
	NodeIDs             []string       `json:"node_ids"`
	Group               string         `json:"group"`
	Params              map[string]any `json:"params"`
	Instance            string         `json:"instance"`
	Runtime             string         `json:"runtime"`
	IgnoreSoftPreflight bool           `json:"ignore_soft_preflight"`
}

// isSoftPreflightType reports whether a preflight check is an advisory
// threshold (disk_free / clock / kernel) that an operator may explicitly
// waive at deploy time. Hard blockers (docker_ready, policy_manage,
// port_free, conflicts, cgroup) are never skippable.
func isSoftPreflightType(typ string) bool {
	switch typ {
	case "disk_free", "clock", "kernel":
		return true
	default:
		return false
	}
}

// deployNodeResult is one node's outcome of a batch deploy. TaskID and
// Status are set when a task was created (a failed preflight still creates
// a failed task); Error carries the failure reason; Note records the
// platform fallback when the node's architecture was unknown.
type deployNodeResult struct {
	NodeID string `json:"node_id"`
	TaskID string `json:"task_id,omitempty"`
	Status string `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
	Note   string `json:"note,omitempty"`
}

// deployPreviewRequest is the body of POST /api/v1/packages/deploy/preview.
type deployPreviewRequest struct {
	PackageID string         `json:"package_id"`
	NodeID    string         `json:"node_id"`
	Params    map[string]any `json:"params"`
	Instance  string         `json:"instance"`
	Runtime   string         `json:"runtime"`
	CheckEnv  bool           `json:"check_env"`
}

// deployStepView is one rendered step of a preview response; Args is the
// module arguments as a JSON object.
type deployStepView struct {
	ID     string          `json:"id"`
	Module string          `json:"module"`
	Args   json.RawMessage `json:"args"`
}

// deployFileView is one rendered file of a preview response.
type deployFileView struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode"`
}

// deployPreflightView is one preflight check of a preview response, with
// its arguments rendered for the target node.
type deployPreflightView struct {
	Type string          `json:"type"`
	Args json.RawMessage `json:"args"`
}

// deployTarget is one expanded deployment target. node is nil when the
// requested node id does not exist; the batch then records a per-node
// error and continues with the remaining targets.
type deployTarget struct {
	id   string
	node *store.Node
}

// deployPackage holds the parsed deploy inputs of one package: the stored
// record, its manifest and lock, the template contents and the normalized
// preflight items.
type deployPackage struct {
	rec       store.PackageRecord
	pkg       *pkgformat.Package
	lock      *pkgformat.Lock
	templates map[string]string
	preflight []pkgformat.PreflightItem
}

// deployHandler serves POST /api/v1/packages/deploy: it reads the package
// (manifest, lock and templates), expands the targets (explicit node_ids
// or every node of a group) and creates one task per node through
// CreateWithPreflight, building the systemd step sequence for the node's
// architecture. A single node's failure — unknown node, unsupported
// platform, missing artifact, instance lock conflict or failed preflight
// (including an offline node) — is recorded in that node's result and does
// not stop the remaining nodes. The response is 200 with
// {"tasks": [{node_id, task_id, status, error, note}]}; request-level
// problems (invalid body, unknown package, no targets, scope:instance
// without an instance name) yield 4xx. When no task service is configured
// the endpoint reports 501.
//
// The AuditLog middleware already records package.deploy for this route;
// the handler must not write an audit entry itself.
func deployHandler(svc *task.Service, st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req deployRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.PackageID = strings.TrimSpace(req.PackageID)
		if req.PackageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
			return
		}
		targets, status, err := expandDeployTargets(r.Context(), st, req)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		if !deployTargetsInScope(w, r, st, targets) {
			return
		}
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		dp, status, err := loadDeployPackage(r.Context(), st, req.PackageID)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		instance, err := deployInstance(dp.pkg, req.Instance)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(dp.pkg.Hooks) > 0 {
			payload, err := approval.BindPayload("package", req.PackageID, raw)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}
			if !requireReadyApproval(w, r, st, "package.script", payload) {
				return
			}
		}
		creds, secrets := loadDeployRegistries(r.Context(), st, key, false)
		results := make([]deployNodeResult, 0, len(targets))
		for _, tgt := range targets {
			if tgt.node == nil {
				results = append(results, deployNodeResult{NodeID: tgt.id, Error: "node not found"})
				continue
			}
			results = append(results, deployToNode(r.Context(), svc, st, dp, *tgt.node, req.Params, instance, req.Runtime, creds, secrets, req.IgnoreSoftPreflight))
		}
		writeJSON(w, http.StatusOK, map[string]any{"tasks": results})
	}
}

// deployPreviewHandler serves POST /api/v1/packages/deploy/preview: it
// renders the package's step sequence, file contents and preflight checks
// for one node without creating a task or writing any state. When check_env
// is true, it additionally runs the live preflight probes on the target node
// and returns preflight_results and preflight_ok.
func deployPreviewHandler(svc *task.Service, st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req deployPreviewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.PackageID = strings.TrimSpace(req.PackageID)
		if req.PackageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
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
			slog.Error("api: get node for deploy preview", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		dp, status, err := loadDeployPackage(r.Context(), st, req.PackageID)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		instance, err := deployInstance(dp.pkg, req.Instance)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		platform, fallback := nodePlatform(r.Context(), st, req.NodeID)
		if !slices.Contains(dp.pkg.Platforms, platform) {
			writeError(w, http.StatusBadRequest,
				fmt.Sprintf("package %s does not support platform %s", dp.pkg.ID(), platform))
			return
		}
		arch := platformArch(platform)
		rt, err := resolveDeployRuntime(dp.pkg, arch, req.Runtime)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		merged := mergeDeployParams(dp.pkg, arch, req.Params)
		creds, _ := loadDeployRegistries(r.Context(), st, key, true)
		steps, files, err := buildDeploySteps(dp.pkg, dp.lock, dp.templates, rt, deploy.BuildOptions{
			Arch:            arch,
			Instance:        instance,
			Params:          merged,
			AllowOnlinePull: true,
			Registries:      creds,
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ctxData := deployRenderContext(dp.pkg, arch, merged, instance)
		preflightItems := effectivePreflightItems(dp.preflight, rt, steps, false)
		preflight := make([]deployPreflightView, 0, len(preflightItems))
		for _, item := range preflightItems {
			args, err := renderDeployPreflightArgs(item.Args, ctxData)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			preflight = append(preflight, deployPreflightView{Type: item.Type, Args: args})
		}
		stepViews := make([]deployStepView, 0, len(steps))
		for _, s := range steps {
			stepViews = append(stepViews, deployStepView{
				ID:     s.GetId(),
				Module: s.GetModule(),
				Args:   s.GetArgs(),
			})
		}
		fileViews := make([]deployFileView, 0, len(files))
		for _, f := range files {
			fileViews = append(fileViews, deployFileView{Path: f.Path, Content: f.Content, Mode: f.Mode})
		}
		body := map[string]any{
			"runtime":   rt,
			"steps":     stepViews,
			"files":     fileViews,
			"preflight": preflight,
		}
		if fallback {
			body["note"] = "node platform unknown; defaulted to " + platform
		}
		if req.CheckEnv {
			if svc == nil {
				body["preflight_ok"] = false
				body["preflight_error"] = "task service not configured"
			} else {
				checkItems := effectivePreflightItems(dp.preflight, rt, steps, true)
				outcomes, perr := svc.EvaluatePreflight(r.Context(), req.NodeID, checkItems, ctxData)
				if perr != nil {
					body["preflight_ok"] = false
					body["preflight_error"] = perr.Error()
				} else {
					allOK := true
					for _, o := range outcomes {
						if !o.OK {
							allOK = false
							break
						}
					}
					body["preflight_ok"] = allOK
					body["preflight_results"] = outcomes
				}
			}
		}
		writeJSON(w, http.StatusOK, body)
	}
}

// expandDeployTargets resolves the request's node_ids or group into
// concrete targets. Exactly one selector must be present; a group with no
// nodes is a request error (400) so a typo cannot silently deploy nothing.
// Unknown node ids become targets with a nil node (per-node error in the
// batch result) rather than aborting the whole request.
func expandDeployTargets(ctx context.Context, st *store.Store, req deployRequest) ([]deployTarget, int, error) {
	group := strings.TrimSpace(req.Group)
	hasIDs := len(req.NodeIDs) > 0
	hasGroup := group != ""
	switch {
	case hasIDs && hasGroup:
		return nil, http.StatusBadRequest, errors.New("provide either node_ids or group, not both")
	case !hasIDs && !hasGroup:
		return nil, http.StatusBadRequest, errors.New("node_ids or group is required")
	case hasGroup:
		nodes, err := st.ListNodes(ctx)
		if err != nil {
			slog.Error("api: list nodes for deploy", "group", group, "error", err)
			return nil, http.StatusInternalServerError, errors.New("internal error")
		}
		targets := make([]deployTarget, 0)
		for i := range nodes {
			if nodes[i].Group == group {
				targets = append(targets, deployTarget{id: nodes[i].ID, node: &nodes[i]})
			}
		}
		if len(targets) == 0 {
			return nil, http.StatusBadRequest, fmt.Errorf("group %q has no nodes", group)
		}
		return targets, 0, nil
	default:
		targets := make([]deployTarget, 0, len(req.NodeIDs))
		for _, id := range req.NodeIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				return nil, http.StatusBadRequest, errors.New("node_ids must not contain empty ids")
			}
			n, err := st.GetNode(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				targets = append(targets, deployTarget{id: id})
				continue
			}
			if err != nil {
				slog.Error("api: get node for deploy", "node_id", id, "error", err)
				return nil, http.StatusInternalServerError, errors.New("internal error")
			}
			targets = append(targets, deployTarget{id: id, node: &n})
		}
		return targets, 0, nil
	}
}

// deployTargetsInScope rejects the whole request when any resolved node
// sits outside the caller's group scope.
func deployTargetsInScope(w http.ResponseWriter, r *http.Request, st *store.Store, targets []deployTarget) bool {
	for _, tgt := range targets {
		if tgt.node == nil {
			continue
		}
		if !hideOutOfScope(w, r, st, tgt.node.Group) {
			return false
		}
	}
	return true
}

// gatePackageScript requires an approval when packageID declares hooks.
// body nil means payload is the literal name. Otherwise the payload is
// approval.BindPayload(kind, name, body). A package without hooks proceeds.
func gatePackageScript(w http.ResponseWriter, r *http.Request, st *store.Store, packageID, kind, name string, body []byte) bool {
	scripted, err := packageHasHooks(r.Context(), st, packageID)
	if err != nil {
		slog.Error("api: read package hooks", "package_id", packageID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !scripted {
		return true
	}
	payload := name
	if body != nil {
		payload, err = approval.BindPayload(kind, name, body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return false
		}
	}
	return requireReadyApproval(w, r, st, "package.script", payload)
}

// packageHasHooks reports whether the stored package declares hooks.
func packageHasHooks(ctx context.Context, st *store.Store, id string) (bool, error) {
	rec, err := st.GetPackage(ctx, id)
	if err != nil {
		return false, err
	}
	p, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return false, err
	}
	return len(p.Hooks) > 0, nil
}

// loadDeployPackage reads and parses the package record for deployment.
// The returned int is the HTTP status to use when err is non-nil:
// 404 unknown package, 400 package content unsuitable for deployment
// (no systemd runtime, invalid preflight), 500 corrupt stored data.
func loadDeployPackage(ctx context.Context, st *store.Store, id string) (*deployPackage, int, error) {
	rec, err := st.GetPackage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, http.StatusNotFound, errors.New("package not found")
	}
	if err != nil {
		slog.Error("api: get package for deploy", "id", id, "error", err)
		return nil, http.StatusInternalServerError, errors.New("internal error")
	}
	p, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		slog.Error("api: parse package manifest for deploy", "id", id, "error", err)
		return nil, http.StatusInternalServerError, errors.New("internal error")
	}
	lock, err := pkgformat.ParseLock(rec.Lock)
	if err != nil {
		slog.Error("api: parse package lock for deploy", "id", id, "error", err)
		return nil, http.StatusInternalServerError, errors.New("internal error")
	}
	_, hasSystemd := p.Runtimes["systemd"]
	_, hasCompose := p.Runtimes["compose"]
	if !hasSystemd && !hasCompose {
		return nil, http.StatusBadRequest, fmt.Errorf("package %s has no systemd or compose runtime", id)
	}
	templates, err := packageTemplates(rec)
	if err != nil {
		slog.Error("api: load package templates for deploy", "id", id, "error", err)
		return nil, http.StatusInternalServerError, errors.New("internal error")
	}
	items, err := pkgformat.ParsePreflight(p.Preflight)
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid package preflight: %v", err)
	}
	return &deployPackage{rec: rec, pkg: p, lock: lock, templates: templates, preflight: items}, 0, nil
}

// packageTemplates resolves the template contents of a package record:
// stored templates take precedence when present (including locally edited
// built-in packages), falling back to the embedded templates for built-in
// packages.
func packageTemplates(rec store.PackageRecord) (map[string]string, error) {
	templates := make(map[string]string)
	if len(rec.Templates) > 0 {
		if err := json.Unmarshal(rec.Templates, &templates); err != nil {
			return nil, fmt.Errorf("api: parse stored templates of %s: %w", rec.ID, err)
		}
		if len(templates) > 0 {
			return templates, nil
		}
	}
	if rec.Trust == builtin.TrustBuiltin {
		return builtin.TemplatesFor(rec.ID), nil
	}
	return templates, nil
}

// deployInstance resolves the task instance name: the caller-provided
// name, or the package name by default. scope:instance packages require
// an explicit name (full instance management is M3).
func deployInstance(p *pkgformat.Package, instance string) (string, error) {
	instance = strings.TrimSpace(instance)
	if instance == "" {
		if p.Scope == "instance" {
			return "", fmt.Errorf("instance is required for scope:instance package %s", p.ID())
		}
		return p.Metadata.Name, nil
	}
	return instance, nil
}

// nodePlatform resolves the node's platform (os/arch) from its latest
// facts blob. Missing or incomplete facts fall back to linux/amd64;
// fallback reports whether the default was used so the caller can record
// a note. A reported non-Linux OS is returned verbatim and rejected by
// the package platform check.
func nodePlatform(ctx context.Context, st *store.Store, nodeID string) (platform string, fallback bool) {
	blob, err := st.GetFacts(ctx, nodeID)
	if err != nil {
		return defaultDeployPlatform, true
	}
	var f agentv1.Facts
	if err := proto.Unmarshal(blob, &f); err != nil {
		slog.Warn("api: decode node facts for deploy", "node_id", nodeID, "error", err)
		return defaultDeployPlatform, true
	}
	osName, arch := f.GetOs(), f.GetArch()
	if arch == "" {
		return defaultDeployPlatform, true
	}
	if osName == "" {
		osName = "linux"
	}
	return osName + "/" + arch, false
}

// platformArch extracts the architecture part of an os/arch platform.
func platformArch(platform string) string {
	if _, arch, ok := strings.Cut(platform, "/"); ok {
		return arch
	}
	return platform
}

// mergeDeployParams overlays the user params on the package's schema
// defaults for the target architecture.
func mergeDeployParams(p *pkgformat.Package, arch string, user map[string]any) map[string]any {
	merged := render.NewValidateContext(p, arch).Params
	for k, v := range user {
		merged[k] = v
	}
	return merged
}

// deployRenderContext builds the template context shared by step building
// and preflight rendering: schema defaults plus user params, and the
// instance layout of the resolved instance name.
func deployRenderContext(p *pkgformat.Package, arch string, merged map[string]any, instance string) render.ValidateContext {
	layout := deploy.NewLayout(p, instance)
	ctx := render.NewValidateContext(p, arch)
	ctx.Params = merged
	ctx.Instance = render.InstanceInfo{Name: layout.Instance, Release: layout.Release, Shared: layout.Shared, Current: layout.Current}
	return ctx
}

// renderDeployPreflightArgs renders one preflight item's args JSON once
// and re-validates the result as JSON (same rule as the task preflight
// runner), so a rendered value that breaks the JSON structure is rejected.
func renderDeployPreflightArgs(args json.RawMessage, ctxData any) (json.RawMessage, error) {
	rendered, err := render.Render(string(args), ctxData)
	if err != nil {
		return nil, fmt.Errorf("render preflight args: %w", err)
	}
	var v any
	if err := json.Unmarshal([]byte(rendered), &v); err != nil {
		return nil, fmt.Errorf("rendered preflight args are not valid JSON: %w", err)
	}
	return json.RawMessage(rendered), nil
}

func resolveDeployRuntime(pkg *pkgformat.Package, arch, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested != "" {
		if requested != "systemd" && requested != "compose" {
			return "", fmt.Errorf("unsupported runtime %q (want systemd or compose)", requested)
		}
		if _, ok := pkg.Runtimes[requested]; !ok {
			return "", fmt.Errorf("package %s has no %s runtime", pkg.ID(), requested)
		}
		return requested, nil
	}
	runtimes := make([]string, 0, 2)
	if _, ok := pkg.Runtimes["compose"]; ok {
		runtimes = append(runtimes, "compose")
	}
	if _, ok := pkg.Runtimes["systemd"]; ok {
		runtimes = append(runtimes, "systemd")
	}
	rec, ok := catalog.Recommend(pkg.Metadata.Name, arch, runtimes)
	if !ok {
		return "", fmt.Errorf("package %s has no systemd or compose runtime", pkg.ID())
	}
	return rec, nil
}

func buildDeploySteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, runtime string, opts deploy.BuildOptions) ([]*agentv1.Step, []deploy.RenderedFile, error) {
	switch runtime {
	case "compose":
		return deploy.BuildComposeSteps(pkg, lock, templates, opts)
	case "systemd":
		return deploy.BuildSystemdSteps(pkg, lock, templates, opts)
	default:
		return nil, nil, fmt.Errorf("unsupported runtime %q", runtime)
	}
}

func effectivePreflightItems(declared []pkgformat.PreflightItem, runtime string, steps []*agentv1.Step, includePolicyCheck bool) []pkgformat.PreflightItem {
	out := make([]pkgformat.PreflightItem, 0, len(declared)+2)
	if includePolicyCheck {
		seenMod := make(map[string]struct{}, len(steps))
		mods := make([]string, 0, len(steps))
		for _, s := range steps {
			m := s.GetModule()
			if m == "" {
				continue
			}
			if _, ok := seenMod[m]; !ok {
				seenMod[m] = struct{}{}
				mods = append(mods, m)
			}
		}
		args, _ := json.Marshal(map[string]any{"modules": mods})
		out = append(out, pkgformat.PreflightItem{Type: "policy_manage", Args: args})
	}
	hasDockerReady := false
	for _, it := range declared {
		if it.Type == "docker_ready" {
			hasDockerReady = true
		}
		out = append(out, it)
	}
	if runtime == "compose" && !hasDockerReady {
		out = append(out, pkgformat.PreflightItem{Type: "docker_ready", Args: json.RawMessage(`{}`)})
	}
	return out
}

// deployToNode builds and creates the deployment task of one node. Every
// failure is captured in the returned result so the batch continues:
// unsupported platform, step build error, missing artifact, instance lock
// conflict and failed preflight (an offline node fails its preflight).
func deployToNode(
	ctx context.Context,
	svc *task.Service,
	st *store.Store,
	dp *deployPackage,
	node store.Node,
	params map[string]any,
	instance string,
	requestedRuntime string,
	creds []deploy.RegistryCredential,
	secrets []string,
	ignoreSoftPreflight bool,
) deployNodeResult {
	res := deployNodeResult{NodeID: node.ID}
	platform, fallback := nodePlatform(ctx, st, node.ID)
	if fallback {
		res.Note = "node platform unknown; defaulted to " + platform
		slog.Warn("api: deploy platform fallback", "node_id", node.ID, "platform", platform)
	}
	if !slices.Contains(dp.pkg.Platforms, platform) {
		res.Error = fmt.Sprintf("package %s does not support platform %s", dp.pkg.ID(), platform)
		return res
	}
	arch := platformArch(platform)
	rt, err := resolveDeployRuntime(dp.pkg, arch, requestedRuntime)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	merged := mergeDeployParams(dp.pkg, arch, params)
	steps, _, err := buildDeploySteps(dp.pkg, dp.lock, dp.templates, rt, deploy.BuildOptions{
		Arch:            arch,
		Instance:        instance,
		Params:          merged,
		AllowOnlinePull: true,
		Registries:      creds,
	})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if err := checkDeployArtifacts(ctx, st, steps); err != nil {
		res.Error = err.Error()
		return res
	}
	ctxData := deployRenderContext(dp.pkg, arch, merged, instance)
	items := effectivePreflightItems(dp.preflight, rt, steps, false)
	if ignoreSoftPreflight {
		filtered := make([]pkgformat.PreflightItem, 0, len(items))
		for _, it := range items {
			if isSoftPreflightType(it.Type) {
				continue
			}
			filtered = append(filtered, it)
		}
		items = filtered
	}
	t, err := svc.CreateWithPreflightSecrets(ctx, node.ID, instance, steps, items, ctxData, secrets)
	if err != nil {
		res.Error = err.Error()
	}
	if t.ID != "" {
		res.TaskID = t.ID
		res.Status = t.Status
	}
	return res
}

// checkDeployArtifacts verifies every artifact.fetch step's artifact is
// present in the store, so a missing artifact fails the node before a
// task is created instead of during agent execution.
func checkDeployArtifacts(ctx context.Context, st *store.Store, steps []*agentv1.Step) error {
	for _, s := range steps {
		if s.GetModule() != "artifact.fetch" {
			continue
		}
		var args struct {
			SHA256 string `json:"sha256"`
		}
		if err := json.Unmarshal(s.GetArgs(), &args); err != nil {
			return fmt.Errorf("decode artifact.fetch args: %w", err)
		}
		has, err := st.HasArtifact(ctx, args.SHA256)
		if err != nil {
			return err
		}
		if !has {
			return fmt.Errorf("artifact %s missing from store", args.SHA256)
		}
	}
	return nil
}
