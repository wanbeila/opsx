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
	"net"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/catalog"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// defaultDeployPlatform is the fallback node platform used when a node
// has not reported facts (or reported no architecture). The fallback is
// recorded as a note on the node's deploy result.
const defaultDeployPlatform = "linux/amd64"

// sshOneShotCred carries ephemeral one-shot SSH credentials supplied for a
// single request. It is never persisted, audited, or returned in responses.
type sshOneShotCred struct {
	AuthType           string `json:"auth_type,omitempty"`
	Password           string `json:"password,omitempty"`
	PrivateKeyPEM      string `json:"private_key_pem,omitempty"`
	Passphrase         string `json:"passphrase,omitempty"`
	HostKeyFP          string `json:"host_key_fp,omitempty"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	JumpPassword       string `json:"jump_password,omitempty"`
	JumpPrivateKeyPEM  string `json:"jump_private_key_pem,omitempty"`
	JumpPassphrase     string `json:"jump_passphrase,omitempty"`
}

func (c sshOneShotCred) toCreds() sshOneShotCreds {
	return sshOneShotCreds{
		AuthType:           c.AuthType,
		Password:           c.Password,
		PrivateKeyPEM:      c.PrivateKeyPEM,
		Passphrase:         c.Passphrase,
		HostKeyFP:          c.HostKeyFP,
		HostKeyFingerprint: c.HostKeyFingerprint,
		JumpPassword:       c.JumpPassword,
		JumpPrivateKeyPEM:  c.JumpPrivateKeyPEM,
		JumpPassphrase:     c.JumpPassphrase,
	}
}

// sshDeployClient abstracts *sshdeploy.Client so deploy, preview, status and
// logs handlers can be exercised with fake SSH backends in unit tests.
type sshDeployClient interface {
	Close() error
	RunPriv(ctx context.Context, cmd string) (string, error)
	Probe(ctx context.Context, items []pkgformat.PreflightItem) ([]sshdeploy.PreflightResult, error)
	DeployCompose(ctx context.Context, in sshdeploy.DeployInput) error
	ComposeStatus(ctx context.Context, instanceDir string) ([]sshdeploy.ContainerStatus, error)
	ReadActiveRelease(ctx context.Context, instanceDir string) (sshdeploy.ActiveRelease, error)
	ContainerImageID(ctx context.Context, containerName string) (string, error)
	ComposeLogs(ctx context.Context, instanceDir string, tail int) (string, error)
	ComposeAction(ctx context.Context, instanceDir, action string, removeVolumes bool) (string, error)
	RollbackCompose(ctx context.Context, instanceDir string) (string, error)
	RollbackAndVerify(ctx context.Context, instanceDir string, health *sshdeploy.HealthCheck) error
	InstallDockerOnline(ctx context.Context, mirror, dataRoot string, emit func(string)) error
	InstallDockerOnlineWithOptions(ctx context.Context, opts sshdeploy.DockerInstallOptions, emit func(string)) error
	InstallDockerOffline(ctx context.Context, art sshdeploy.ArtifactUpload, opts sshdeploy.DockerInstallOptions, emit func(string)) error
}

// sshDeployDialFn opens an agentless SSH deployment session; overridden in
// unit tests to avoid real network sockets.
var sshDeployDialFn = func(ctx context.Context, p sshdeploy.ConnParams) (sshDeployClient, string, error) {
	return sshdeploy.Dial(ctx, p)
}

// deployRequest is the body of POST /api/v1/packages/deploy. Exactly one
// of NodeIDs and Group selects the targets; Params overrides the package
// parameter defaults; Instance names the task instance (required for
// scope:instance packages, defaults to the package name otherwise).
type deployRequest struct {
	PackageID           string                    `json:"package_id"`
	NodeIDs             []string                  `json:"node_ids"`
	Group               string                    `json:"group"`
	Params              map[string]any            `json:"params"`
	Instance            string                    `json:"instance"`
	Runtime             string                    `json:"runtime"`
	IgnoreSoftPreflight bool                      `json:"ignore_soft_preflight"`
	SSHCredentials      map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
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
	PackageID      string                    `json:"package_id"`
	NodeID         string                    `json:"node_id"`
	Params         map[string]any            `json:"params"`
	Instance       string                    `json:"instance"`
	Runtime        string                    `json:"runtime"`
	CheckEnv       bool                      `json:"check_env"`
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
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

	redisSecrets *sitesecret.Service
}

// deployHandler serves POST /api/v1/packages/deploy: it reads the package
// (manifest, lock and templates), expands the targets (explicit node_ids
// or every node of a group) and creates one task per node — using the agent
// session for agent nodes or sshdeploy for agentless SSH nodes. A single
// node's failure — unknown node, unsupported platform, missing artifact,
// instance lock conflict or failed preflight (including an offline node) —
// is recorded in that node's result and does not stop the remaining nodes.
// The response is 200 with {"tasks": [{node_id, task_id, status, error, note}]};
// request-level problems (invalid body, policy block, missing ephemeral SSH
// credentials, unknown package, no targets, scope:instance without an
// instance name) yield 4xx. When no task service is configured the endpoint
// reports 501.
//
// This route is in handlerOwnedAuditRoutes so ssh_credentials and secret
// params never reach the audit log; deployHandler writes a redacted
// package.deploy audit entry directly.
func deployHandler(svc *task.Service, st *store.Store, arts *artifact.Service, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req deployRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeDeployAudit(r, st, req, "", "denied")
			writeError(w, http.StatusForbidden, "direct delivery mode is disabled by policy")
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
		// Pre-validate SSH credentials for every SSH-managed target before
		// creating any task so ephemeral nodes without one-shot credentials
		// fail fast with a clear 400 error.
		sshConns := make(map[string]resolvedSSHConn)
		for _, tgt := range targets {
			if tgt.node == nil || tgt.node.AccessMode != store.AccessModeSSH {
				continue
			}
			conn, sshSecrets, credStatus, credErr := resolveSSHConnParams(*tgt.node, key, req.SSHCredentials[tgt.node.ID])
			if credErr != nil {
				writeDeployAudit(r, st, req, instance, "failure")
				writeError(w, credStatus, fmt.Sprintf("node %s: %v", tgt.node.ID, credErr))
				return
			}
			sshConns[tgt.node.ID] = resolvedSSHConn{params: conn, secrets: sshSecrets}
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
			if tgt.node.AccessMode == store.AccessModeSSH {
				if len(targets) == 1 && tgt.node.SSH.CredentialMode == store.SSHCredentialStored && builtin.IsRedisPackage(dp.rec) {
					dp.redisSecrets = sitesecret.NewService(st, key)
				}
				results = append(results, deployToSSHNode(
					r.Context(), st, arts, dp, *tgt.node, sshConns[tgt.node.ID],
					req.Params, instance, req.Runtime, creds, secrets, req.IgnoreSoftPreflight,
				))
				continue
			}
			results = append(results, deployToNode(r.Context(), svc, st, dp, *tgt.node, req.Params, instance, req.Runtime, creds, secrets, req.IgnoreSoftPreflight))
		}
		writeDeployAudit(r, st, req, instance, "success")
		writeJSON(w, http.StatusOK, map[string]any{"tasks": results})
	}
}

// deployPreviewHandler serves POST /api/v1/packages/deploy/preview: it
// renders the package's step sequence, file contents and preflight checks
// for one node without creating a task or writing any state. When check_env
// is true, it additionally runs the live preflight probes on the target node
// (over gRPC for agent nodes or over sshdeploy for SSH nodes) and returns
// preflight_results and preflight_ok.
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
		if password, _ := merged["password"].(string); dp.rec.ID == builtin.RedisPackageID && password != "" {
			merged["password"] = "******"
		}
		creds, _ := loadDeployRegistries(r.Context(), st, key, true)

		var (
			steps   []*agentv1.Step
			files   []deploy.RenderedFile
			ctxData render.ValidateContext
		)
		if n.AccessMode == store.AccessModeSSH && rt == "compose" {
			steps, files, ctxData, err = buildSSHComposePlan(dp, n, arch, instance, merged, creds)
		} else {
			steps, files, err = buildDeploySteps(dp.pkg, dp.lock, dp.templates, rt, deploy.BuildOptions{
				Arch:            arch,
				Instance:        instance,
				Params:          merged,
				AllowOnlinePull: true,
				Registries:      creds,
			})
			ctxData = deployRenderContext(dp.pkg, arch, merged, instance)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		inPlaceRedeploy := isInPlaceInstanceRedeploy(r.Context(), st, req.NodeID, instance)
		ownedPorts := ownedPortsForInstance(r.Context(), st, instance)
		preflightItems := filterInPlacePreflight(effectivePreflightItems(dp.preflight, rt, steps, false), inPlaceRedeploy, ownedPorts, ctxData)
		preflight := make([]deployPreflightView, 0, len(preflightItems))
		renderedPreflight := make([]pkgformat.PreflightItem, 0, len(preflightItems))
		for _, item := range preflightItems {
			args, err := renderDeployPreflightArgs(item.Type, item.Args, ctxData)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			preflight = append(preflight, deployPreflightView{Type: item.Type, Args: args})
			renderedPreflight = append(renderedPreflight, pkgformat.PreflightItem{Type: item.Type, Args: args})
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
			if n.AccessMode == store.AccessModeSSH {
				connParams, sshSecrets, credStatus, credErr := resolveSSHConnParams(n, key, req.SSHCredentials[n.ID])
				if credErr != nil {
					writeError(w, credStatus, credErr.Error())
					return
				}
				probeCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
				defer cancel()
				client, _, dialErr := sshDeployDialFn(probeCtx, connParams)
				if dialErr != nil {
					body["preflight_ok"] = false
					body["preflight_error"] = scrubSecretsFromMessage(dialErr.Error(), sshSecrets...)
				} else {
					defer client.Close()
					if inPlaceRedeploy {
						ownedPorts = ownedPortsForInstance(r.Context(), st, instance)
						if statuses, serr := client.ComposeStatus(probeCtx, path.Join(sshNodeDeployRoot(n), instance)); serr == nil {
							addOwnedPortsFromStatus(ownedPorts, statuses)
						}
						filtered := filterInPlacePreflight(renderedPreflight, true, ownedPorts, nil)
						renderedPreflight = filtered
						preflight = preflight[:0]
						for _, item := range filtered {
							preflight = append(preflight, deployPreflightView{Type: item.Type, Args: item.Args})
						}
						body["preflight"] = preflight
					}
					sshRes, perr := client.Probe(probeCtx, renderedPreflight)
					if perr != nil {
						body["preflight_ok"] = false
						body["preflight_error"] = scrubSecretsFromMessage(perr.Error(), sshSecrets...)
					} else {
						outcomes, allOK := convertSSHPreflightOutcomes(sshRes, sshSecrets)
						body["preflight_ok"] = allOK
						body["preflight_results"] = outcomes
					}
				}
			} else if svc == nil {
				body["preflight_ok"] = false
				body["preflight_error"] = "task service not configured"
			} else {
				checkItems := filterInPlacePreflight(effectivePreflightItems(dp.preflight, rt, steps, true), inPlaceRedeploy, ownedPortsForInstance(r.Context(), st, instance), ctxData)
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
	osName := strings.ToLower(strings.TrimSpace(f.GetOs()))
	arch := strings.ToLower(strings.TrimSpace(f.GetArch()))
	switch arch {
	case "x86_64":
		arch = "amd64"
	case "aarch64":
		arch = "arm64"
	case "loongarch64":
		arch = "loong64"
	}
	if arch == "" {
		return defaultDeployPlatform, true
	}
	if osName == "" || strings.Contains(osName, "linux") {
		osName = "linux"
	}
	return osName + "/" + arch, false
}

// isInPlaceInstanceRedeploy reports whether instance is already a confirmed
// install on nodeID, so in-place upgrades/re-deploys do not fail port_free
// against their own currently running container. First-install deploying is
// not in-place: the deploying row records the attempted version before live
// preflight, and a foreign occupied port must still stop the overwrite.
func isInPlaceInstanceRedeploy(ctx context.Context, st *store.Store, nodeID, instance string) bool {
	if st == nil || strings.TrimSpace(nodeID) == "" || strings.TrimSpace(instance) == "" {
		return false
	}
	dep, err := st.GetDeploymentByName(ctx, instance)
	if err != nil {
		return false
	}
	dn, err := st.GetDeploymentNode(ctx, dep.ID, nodeID)
	if err != nil {
		return false
	}
	switch dn.Status {
	case store.DeploymentNodeStatusRunning,
		store.DeploymentNodeStatusStopped,
		store.DeploymentNodeStatusRolledBack,
		store.DeploymentNodeStatusPushed:
		return true
	case store.DeploymentNodeStatusFailed, store.DeploymentNodeStatusUnknown:
		return nodeHasPriorConfirmedVersion(ctx, st, instance, dn)
	default:
		return false
	}
}

func nodeHasPriorConfirmedVersion(ctx context.Context, st *store.Store, instance string, dn store.DeploymentNode) bool {
	if strings.TrimSpace(dn.PreviousVersion) != "" {
		return true
	}
	if strings.TrimSpace(dn.CurrentVersion) == "" {
		return false
	}
	tasks, err := st.ListTasks(ctx, dn.NodeID, store.TaskStatusSucceeded)
	if err != nil {
		return false
	}
	for _, tsk := range tasks {
		if tsk.Instance == instance {
			return true
		}
	}
	return false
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
func renderDeployPreflightArgs(typ string, args json.RawMessage, ctxData any) (json.RawMessage, error) {
	rendered, err := render.Render(string(args), ctxData)
	if err != nil {
		return nil, fmt.Errorf("render preflight args: %w", err)
	}
	var v any
	if err := json.Unmarshal([]byte(rendered), &v); err != nil {
		return nil, fmt.Errorf("rendered preflight args are not valid JSON: %w", err)
	}
	norm, err := pkgformat.NormalizeRenderedPreflightArgs(typ, []byte(rendered))
	if err != nil {
		return nil, fmt.Errorf("normalize preflight args: %w", err)
	}
	return json.RawMessage(norm), nil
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

// filterInPlacePreflight keeps port_free checks on in-place upgrades except
// for ports confirmed to belong to this instance, so a reused listener does
// not block its own upgrade while a port owned by another instance still fails.
func filterInPlacePreflight(items []pkgformat.PreflightItem, inPlaceRedeploy bool, ownedPorts map[int]struct{}, ctxData any) []pkgformat.PreflightItem {
	if !inPlaceRedeploy {
		return items
	}
	out := make([]pkgformat.PreflightItem, 0, len(items))
	for _, it := range items {
		if it.Type == "port_free" {
			args := it.Args
			if ctxData != nil {
				if rendered, err := renderDeployPreflightArgs(it.Type, it.Args, ctxData); err == nil {
					args = rendered
				}
			}
			if port, ok := preflightPort(args); ok {
				if _, owned := ownedPorts[port]; owned {
					continue
				}
			}
		}
		out = append(out, it)
	}
	return out
}

func ownedPortsForInstance(ctx context.Context, st *store.Store, instance string) map[int]struct{} {
	owned := make(map[int]struct{})
	if st == nil || strings.TrimSpace(instance) == "" {
		return owned
	}
	dep, err := st.GetDeploymentByName(ctx, instance)
	if err != nil {
		return owned
	}
	var values map[string]any
	if err := json.Unmarshal([]byte(dep.Values), &values); err != nil {
		return owned
	}
	for key, raw := range values {
		if !isPortParamKey(key) {
			continue
		}
		if port, ok := anyToPort(raw); ok {
			owned[port] = struct{}{}
		}
	}
	return owned
}

func addOwnedPortsFromStatus(owned map[int]struct{}, statuses []sshdeploy.ContainerStatus) {
	if owned == nil {
		return
	}
	for _, st := range statuses {
		for _, port := range publishedHostPorts(st.Ports) {
			owned[port] = struct{}{}
		}
	}
}

var publishedPortRe = regexp.MustCompile(`:(\d+)->`)

func publishedHostPorts(ports string) []int {
	matches := publishedPortRe.FindAllStringSubmatch(ports, -1)
	out := make([]int, 0, len(matches))
	seen := make(map[int]struct{}, len(matches))
	for _, m := range matches {
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

func isPortParamKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	return k == "port" || strings.HasSuffix(k, "_port")
}

func preflightPort(args json.RawMessage) (int, bool) {
	var parsed struct {
		Port any `json:"port"`
	}
	if err := json.Unmarshal(args, &parsed); err != nil {
		return 0, false
	}
	return anyToPort(parsed.Port)
}

func anyToPort(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n < 1 || n > 65535 || n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		if n < 1 || n > 65535 {
			return 0, false
		}
		return n, true
	case json.Number:
		p, err := n.Int64()
		if err != nil || p < 1 || p > 65535 {
			return 0, false
		}
		return int(p), true
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || p < 1 || p > 65535 {
			return 0, false
		}
		return p, true
	default:
		return 0, false
	}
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
	inPlaceRedeploy := isInPlaceInstanceRedeploy(ctx, st, node.ID, instance)
	ctxData := deployRenderContext(dp.pkg, arch, merged, instance)
	items := filterInPlacePreflight(effectivePreflightItems(dp.preflight, rt, steps, false), inPlaceRedeploy, ownedPortsForInstance(ctx, st, instance), ctxData)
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
		if t.Status != store.TaskStatusFailed {
			recordInstalledApp(ctx, st, instance, dp, node.ID, rt, deploy.NewLayout(dp.pkg, instance).Release, store.DeploymentNodeStatusDeploying, merged)
		}
	}
	return res
}

func isSensitiveParamKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, tok := range []string{"password", "passwd", "secret", "token", "private_key", "passphrase", "api_key"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func sanitizeParamsForStorage(pkg *pkgformat.Package, params map[string]any) map[string]any {
	if len(params) == 0 {
		return nil
	}
	secretSchema := map[string]bool{}
	if pkg != nil && pkg.Params.Kind != 0 {
		var schema map[string]any
		if err := pkg.Params.Decode(&schema); err == nil {
			if props, ok := schema["properties"].(map[string]any); ok {
				for k, raw := range props {
					if m, ok := raw.(map[string]any); ok {
						if sec, ok := m["secret"].(bool); ok && sec {
							secretSchema[k] = true
						}
					}
				}
			}
		}
	}
	out := make(map[string]any, len(params))
	for k, v := range params {
		if secretSchema[k] || isSensitiveParamKey(k) {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseSafeStoredParams(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || len(m) == 0 {
		return nil
	}
	return sanitizeParamsForStorage(nil, m)
}

// recordInstalledApp upserts the control-plane deployment + deployment_nodes
// ledger whenever an application is deployed or pushed from the App Store so
// /instances, /nodes/{id}/installed-apps, and /catalog always reflect what is
// installed, at which version, and with which non-secret parameters.
func recordInstalledApp(ctx context.Context, st *store.Store, instance string, dp *deployPackage, nodeID, runtime, releaseDir, status string, params map[string]any) {
	if st == nil || dp == nil || dp.pkg == nil || instance == "" || nodeID == "" {
		return
	}
	now := time.Now()
	valuesJSON := "{}"
	if safeParams := sanitizeParamsForStorage(dp.pkg, params); len(safeParams) > 0 {
		if vb, merr := json.Marshal(safeParams); merr == nil {
			valuesJSON = string(vb)
		}
	}
	dep, err := st.GetDeploymentByName(ctx, instance)
	if errors.Is(err, store.ErrNotFound) {
		targetsJSON, _ := json.Marshal(map[string]any{"nodes": []string{nodeID}})
		u, uerr := uuid.NewV7()
		if uerr != nil {
			return
		}
		dep = store.DeploymentRecord{
			ID:        u.String(),
			Name:      instance,
			PackageID: dp.rec.ID,
			Runtime:   runtime,
			Targets:   string(targetsJSON),
			Values:    valuesJSON,
			Bind:      "{}",
			Rollout:   "{}",
			Replicas:  1,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if cerr := st.CreateDeployment(ctx, dep); cerr != nil {
			if errors.Is(cerr, store.ErrDeploymentExists) {
				if existing, gerr := st.GetDeploymentByName(ctx, instance); gerr == nil {
					dep = existing
				} else {
					return
				}
			} else {
				slog.Warn("api: record installed app deployment", "instance", instance, "error", cerr)
				return
			}
		}
	} else if err != nil {
		slog.Warn("api: lookup deployment for installed app", "instance", instance, "error", err)
		return
	} else {
		// Merge nodeID into targets.nodes if absent and refresh package_id / values.
		var tObj struct {
			Group string   `json:"group,omitempty"`
			Nodes []string `json:"nodes,omitempty"`
		}
		_ = json.Unmarshal([]byte(dep.Targets), &tObj)
		seen := false
		for _, id := range tObj.Nodes {
			if id == nodeID {
				seen = true
				break
			}
		}
		if !seen {
			tObj.Nodes = append(tObj.Nodes, nodeID)
			if tb, merr := json.Marshal(tObj); merr == nil {
				_ = st.UpdateDeploymentTargets(ctx, dep.ID, string(tb))
			}
		}
		if dep.PackageID != dp.rec.ID {
			_ = st.UpdateDeploymentPackage(ctx, dep.ID, dp.rec.ID)
		}
		if valuesJSON != "{}" {
			_ = st.UpdateDeploymentValues(ctx, dep.ID, valuesJSON)
		}
	}

	prevVer := ""
	prevDir := ""
	if existingNode, gerr := st.GetDeploymentNode(ctx, dep.ID, nodeID); gerr == nil {
		if existingNode.CurrentVersion != "" && existingNode.CurrentVersion != dp.pkg.Metadata.Version {
			prevVer = existingNode.CurrentVersion
			prevDir = existingNode.ReleaseDir
		} else {
			prevVer = existingNode.PreviousVersion
			prevDir = existingNode.PreviousReleaseDir
		}
	}
	if err := st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:       dep.ID,
		NodeID:             nodeID,
		CurrentVersion:     dp.pkg.Metadata.Version,
		PreviousVersion:    prevVer,
		Status:             status,
		ReleaseDir:         releaseDir,
		PreviousReleaseDir: prevDir,
		UpdatedAt:          now,
	}); err != nil {
		slog.Warn("api: upsert installed app node state", "deployment_id", dep.ID, "node_id", nodeID, "error", err)
	}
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

type resolvedSSHConn struct {
	params  sshdeploy.ConnParams
	secrets []string
}

func sshNodeDeployRoot(n store.Node) string {
	if dr := strings.TrimSpace(n.SSH.DeployRoot); dr != "" {
		return dr
	}
	return "/opt/apps"
}

// StoredSSHConnParams resolves only managed credentials and requires
// previously pinned fingerprints for both hops. It never starts a connection.
func StoredSSHConnParams(n store.Node, master seal.Key) (sshdeploy.ConnParams, error) {
	if n.AccessMode != store.AccessModeSSH {
		return sshdeploy.ConnParams{}, errors.New("仅支持 SSH 节点")
	}
	if n.SSH.CredentialMode != store.SSHCredentialStored || len(n.SSH.SecretSealed) == 0 {
		return sshdeploy.ConnParams{}, errors.New("需要已托管的 SSH 凭据")
	}
	conn, _, _, err := resolveSSHConnParams(n, master, sshOneShotCred{})
	if err != nil {
		return sshdeploy.ConnParams{}, err
	}
	if conn.HostKeyFP == "" {
		return sshdeploy.ConnParams{}, errors.New("请先确认 SSH 主机指纹")
	}
	if conn.Jump != nil && conn.Jump.HostKeyFP == "" {
		return sshdeploy.ConnParams{}, errors.New("请先确认 SSH 跳板机指纹")
	}
	if _, err := buildProbeSSHAuth(conn.AuthType, conn.Password, conn.PrivateKeyPEM, conn.Passphrase); err != nil {
		return sshdeploy.ConnParams{}, errors.New("托管的 SSH 凭据无效")
	}
	// sshdeploy.Dial reuses the target credentials for a jump host with
	// the same auth type when no separate credentials are stored.
	if j := conn.Jump; j != nil && (j.AuthType != conn.AuthType || j.Password != "" || strings.TrimSpace(j.PrivateKeyPEM) != "") {
		if _, err := buildProbeSSHAuth(j.AuthType, j.Password, j.PrivateKeyPEM, j.Passphrase); err != nil {
			return sshdeploy.ConnParams{}, errors.New("托管的 SSH 跳板机凭据无效")
		}
	}
	return conn, nil
}

func resolveSSHConnParams(n store.Node, master seal.Key, oneShot sshOneShotCred) (sshdeploy.ConnParams, []string, int, error) {
	host := strings.TrimSpace(n.SSH.Host)
	user := strings.TrimSpace(n.SSH.User)
	if host == "" || user == "" {
		return sshdeploy.ConnParams{}, nil, http.StatusBadRequest, errors.New("ssh node is missing host or user configuration")
	}
	authType, payload, hostKeyFP, status, err := resolveNodeSSHCreds(n, master, oneShot.toCreds())
	if err != nil {
		return sshdeploy.ConnParams{}, nil, status, err
	}
	port := n.SSH.Port
	if port == 0 {
		port = 22
	}
	var secrets []string
	for _, s := range []string{
		payload.Password, payload.PrivateKeyPEM, payload.Passphrase,
		payload.JumpPassword, payload.JumpPrivateKeyPEM, payload.JumpPassphrase,
	} {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	var jump *sshdeploy.JumpParams
	if jHost := strings.TrimSpace(n.SSH.JumpHost); jHost != "" {
		jPort := n.SSH.JumpPort
		if jPort == 0 {
			jPort = 22
		}
		jUser := strings.TrimSpace(n.SSH.JumpUser)
		if jUser == "" {
			jUser = user
		}
		jAuth := strings.TrimSpace(n.SSH.JumpAuthType)
		if jAuth == "" {
			jAuth = authType
		}
		jump = &sshdeploy.JumpParams{
			Host:          jHost,
			Port:          jPort,
			User:          jUser,
			AuthType:      jAuth,
			Password:      payload.JumpPassword,
			PrivateKeyPEM: payload.JumpPrivateKeyPEM,
			Passphrase:    payload.JumpPassphrase,
			HostKeyFP:     strings.TrimSpace(n.SSH.JumpHostKeyFP),
		}
	}
	return sshdeploy.ConnParams{
		Host:          host,
		Port:          port,
		User:          user,
		AuthType:      authType,
		Password:      payload.Password,
		PrivateKeyPEM: payload.PrivateKeyPEM,
		Passphrase:    payload.Passphrase,
		HostKeyFP:     hostKeyFP,
		Jump:          jump,
	}, secrets, http.StatusOK, nil
}

func convertSSHPreflightOutcomes(res []sshdeploy.PreflightResult, secrets []string) ([]task.PreflightOutcome, bool) {
	outcomes := make([]task.PreflightOutcome, 0, len(res))
	allOK := true
	for _, r := range res {
		if !r.OK {
			allOK = false
		}
		var rawArgs json.RawMessage
		if len(r.Args) > 0 {
			if b, err := json.Marshal(r.Args); err == nil {
				rawArgs = b
			}
		}
		if len(rawArgs) == 0 {
			rawArgs = json.RawMessage("{}")
		}
		outcomes = append(outcomes, task.PreflightOutcome{
			ID:      r.ID,
			Type:    r.Type,
			Args:    rawArgs,
			OK:      r.OK,
			Message: scrubSecretsFromMessage(r.Message, secrets...),
		})
	}
	return outcomes, allOK
}

// buildSSHComposePlan renders a compose package using the SSH node's
// deploy_root/<instance> directory layout so rendered docker-compose.yml
// volumes and uploaded config files align with sshdeploy.DeployCompose.
func buildSSHComposePlan(
	dp *deployPackage,
	node store.Node,
	arch, instance string,
	merged map[string]any,
	creds []deploy.RegistryCredential,
) ([]*agentv1.Step, []deploy.RenderedFile, render.ValidateContext, error) {
	if dp.rec.ID == builtin.NginxPackageID {
		if err := validateNginxSSHParams(dp.rec, merged); err != nil {
			return nil, nil, render.ValidateContext{}, err
		}
	}
	deployRoot := sshNodeDeployRoot(node)
	instanceDir := path.Join(deployRoot, instance)
	sharedDir := path.Join(instanceDir, "shared")

	sshCtx := render.NewValidateContext(dp.pkg, arch)
	sshCtx.Params = merged
	sshCtx.Instance = render.InstanceInfo{
		Name:    instance,
		Release: instanceDir,
		Shared:  sharedDir,
		Current: instanceDir,
	}

	steps, files, err := deploy.BuildComposeSteps(dp.pkg, dp.lock, dp.templates, deploy.BuildOptions{
		Arch:            arch,
		Instance:        instance,
		Params:          merged,
		Context:         &sshCtx,
		AllowOnlinePull: true,
		Registries:      creds,
	})
	if err != nil {
		return nil, nil, sshCtx, err
	}

	layout := deploy.NewLayout(dp.pkg, instance)
	rebasePath := func(p string) string {
		if rest, ok := strings.CutPrefix(p, layout.Release+"/"); ok {
			return path.Join(instanceDir, rest)
		}
		if rest, ok := strings.CutPrefix(p, layout.Shared+"/"); ok {
			return path.Join(sharedDir, rest)
		}
		return p
	}

	rebasedFiles := make([]deploy.RenderedFile, 0, len(files))
	for _, f := range files {
		f.Path = rebasePath(f.Path)
		rebasedFiles = append(rebasedFiles, f)
	}
	for _, s := range steps {
		if s.GetModule() != "file.write" {
			continue
		}
		var args map[string]any
		if err := json.Unmarshal(s.GetArgs(), &args); err == nil {
			if p, ok := args["path"].(string); ok {
				args["path"] = rebasePath(p)
				if raw, merr := json.Marshal(args); merr == nil {
					s.Args = raw
				}
			}
		}
	}
	return steps, rebasedFiles, sshCtx, nil
}

func redactStepsForStorage(steps []*agentv1.Step, secrets []string) []*agentv1.Step {
	out := make([]*agentv1.Step, 0, len(steps))
	for _, s := range steps {
		cp := &agentv1.Step{
			Id:             s.GetId(),
			IdempotencyKey: s.GetIdempotencyKey(),
			Module:         s.GetModule(),
			Args:           s.GetArgs(),
			TimeoutSeconds: s.GetTimeoutSeconds(),
		}
		if len(cp.Args) > 0 {
			var decoded any
			if err := json.Unmarshal(cp.Args, &decoded); err == nil {
				scrubbed, changed := redactJSONValue(decoded, secrets)
				if changed {
					if raw, err := json.Marshal(scrubbed); err == nil {
						cp.Args = raw
					}
				}
			} else if len(secrets) > 0 {
				raw := string(cp.Args)
				scrubbed := scrubSecretsFromMessage(raw, secrets...)
				if scrubbed != raw {
					cp.Args = []byte(scrubbed)
				}
			}
		}
		out = append(out, cp)
	}
	return out
}

func redactJSONValue(v any, secrets []string) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range t {
			if isSecretKey(k) {
				if str, ok := val.(string); ok && str != "" && str != "***" {
					t[k] = "***"
					changed = true
					continue
				}
			}
			next, c := redactJSONValue(val, secrets)
			if c {
				t[k] = next
				changed = true
			}
		}
		return t, changed
	case []any:
		changed := false
		for i, val := range t {
			next, c := redactJSONValue(val, secrets)
			if c {
				t[i] = next
				changed = true
			}
		}
		return t, changed
	case string:
		if t == "" || len(secrets) == 0 {
			return t, false
		}
		scrubbed := scrubSecretsFromMessage(t, secrets...)
		if scrubbed != t {
			return scrubbed, true
		}
		return t, false
	default:
		return v, false
	}
}

func extractSSHDeployRegistries(steps []*agentv1.Step, allCreds []deploy.RegistryCredential) []deploy.RegistryCredential {
	if len(allCreds) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []deploy.RegistryCredential
	for _, s := range steps {
		if s.GetModule() != "docker.pull" {
			continue
		}
		var args struct {
			RegistryServer string `json:"registry_server"`
			Username       string `json:"username"`
			Password       string `json:"password"`
		}
		if err := json.Unmarshal(s.GetArgs(), &args); err != nil {
			continue
		}
		srv := strings.TrimSpace(args.RegistryServer)
		if srv == "" {
			continue
		}
		key := srv + "\x00" + args.Username
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, deploy.RegistryCredential{
			Server:   srv,
			Username: args.Username,
			Password: args.Password,
		})
	}
	return out
}

func extractSSHHealthCheck(steps []*agentv1.Step) *sshdeploy.HealthCheck {
	for _, s := range steps {
		if s.GetModule() != "health.wait" {
			continue
		}
		var args struct {
			Type     string   `json:"type"`
			URL      string   `json:"url"`
			Addr     string   `json:"addr"`
			Command  []string `json:"command"`
			Period   string   `json:"period"`
			Failures int      `json:"failures"`
		}
		if err := json.Unmarshal(s.GetArgs(), &args); err != nil || strings.TrimSpace(args.Type) == "" {
			continue
		}
		hc := &sshdeploy.HealthCheck{
			Type:     args.Type,
			URL:      args.URL,
			Addr:     args.Addr,
			Command:  args.Command,
			Failures: args.Failures,
		}
		if d, err := time.ParseDuration(strings.TrimSpace(args.Period)); err == nil && d > 0 {
			hc.Period = d
		}
		return hc
	}
	return nil
}

func collectSecretParams(merged map[string]any) []string {
	var out []string
	var walk func(v any, underSecretKey bool)
	walk = func(v any, underSecretKey bool) {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				walk(val, underSecretKey || isSecretKey(k))
			}
		case []any:
			for _, val := range t {
				walk(val, underSecretKey)
			}
		case string:
			if underSecretKey && t != "" {
				out = append(out, t)
			}
		}
	}
	walk(merged, false)
	return out
}

func writeDeployAudit(r *http.Request, st *store.Store, req deployRequest, instance, result string) {
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	fields := map[string]any{
		"package_id":            req.PackageID,
		"instance":              instance,
		"runtime":               req.Runtime,
		"node_ids":              req.NodeIDs,
		"group":                 req.Group,
		"ignore_soft_preflight": req.IgnoreSoftPreflight,
		"delivery_mode":         "direct",
	}
	params, err := json.Marshal(fields)
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "package.deploy",
		TargetType: "package",
		TargetID:   req.PackageID,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write package deploy audit", "package_id", req.PackageID, "error", err)
	}
}

type sshDeployJob struct {
	taskID            string
	node              store.Node
	instance          string
	conn              sshdeploy.ConnParams
	preflight         []pkgformat.PreflightItem
	isDockerInstall   bool
	isDockerOffline   bool
	dockerMirror      string
	dockerDataRoot    string
	dockerInstallOpts sshdeploy.DockerInstallOptions
	dockerOfflineArt  sshdeploy.ArtifactUpload
	composeInput      sshdeploy.DeployInput
	secrets           []string
	dp                *deployPackage
	runtime           string
	releaseDir        string
	mergedParams      map[string]any

	redisDeploymentID string
	nginx             *nginxDeployment

	inPlace     bool
	prevNode    store.DeploymentNode
	snapshotAt  time.Time
	upgradeFrom string
}

// deployToSSHNode validates and creates a tracked store.Task for an agentless
// SSH node, then executes preflight + deployment asynchronously while
// streaming redacted task_events so Tasks.tsx renders live progress identically
// to agent-based tasks.
func deployToSSHNode(
	ctx context.Context,
	st *store.Store,
	arts *artifact.Service,
	dp *deployPackage,
	node store.Node,
	sshConn resolvedSSHConn,
	params map[string]any,
	instance string,
	requestedRuntime string,
	creds []deploy.RegistryCredential,
	regSecrets []string,
	ignoreSoftPreflight bool,
) deployNodeResult {
	res := deployNodeResult{NodeID: node.ID}
	platform, fallback := nodePlatform(ctx, st, node.ID)
	if fallback {
		res.Note = "node platform unknown; defaulted to " + platform
		slog.Warn("api: ssh deploy platform fallback", "node_id", node.ID, "platform", platform)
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
	if dp.redisSecrets != nil {
		if password, ok := merged["password"].(string); !ok || password == "***" || password == "******" {
			res.Error = "Redis 密码参数无效"
			return res
		}
	}

	var (
		steps   []*agentv1.Step
		ctxData render.ValidateContext
		job     sshDeployJob
	)
	job.node = node
	job.instance = instance
	job.conn = sshConn.params
	if builtin.IsNginxPackage(dp.rec) {
		job.nginx, err = planNginxDeployment(ctx, st, node, instance, merged)
		if err != nil {
			res.Error = err.Error()
			return res
		}
	}

	switch {
	case dp.pkg.Metadata.Name == "docker-engine" && rt == "systemd":
		installMode, _ := merged["install_mode"].(string)
		mirror, _ := merged["mirror"].(string)
		if strings.TrimSpace(mirror) == "" {
			mirror = "huaweicloud"
		}
		dataRoot, _ := merged["data_root"].(string)
		if strings.TrimSpace(dataRoot) == "" {
			dataRoot = "/data/docker"
		}
		var regMirrors []string
		switch rawMirrors := merged["registry_mirrors"].(type) {
		case []string:
			regMirrors = rawMirrors
		case []any:
			for _, item := range rawMirrors {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					regMirrors = append(regMirrors, strings.TrimSpace(s))
				}
			}
		}
		logMaxSize, _ := merged["log_max_size"].(string)
		logMaxFile := ""
		if v, ok := merged["log_max_file"]; ok && v != nil {
			logMaxFile = fmt.Sprintf("%v", v)
		}
		dOpts := sshdeploy.DockerInstallOptions{
			Mirror:          mirror,
			DataRoot:        dataRoot,
			RegistryMirrors: regMirrors,
			LogMaxSize:      logMaxSize,
			LogMaxFile:      logMaxFile,
		}
		ctxData = deployRenderContext(dp.pkg, arch, merged, instance)
		job.isDockerInstall = true
		job.dockerMirror = mirror
		job.dockerDataRoot = dataRoot
		job.dockerInstallOpts = dOpts

		if strings.EqualFold(strings.TrimSpace(installMode), "offline") {
			artName := fmt.Sprintf("docker-%s-%s.tgz", dp.pkg.Metadata.Version, arch)
			if dp.lock == nil {
				res.Error = fmt.Sprintf("离线安装 Docker 缺少制品清单 (%s)，请先通过离线商店导入该架构的 Docker 静态包", artName)
				return res
			}
			entry, ok := dp.lock.Artifacts[artName]
			if !ok || strings.TrimSpace(entry.SHA256) == "" {
				res.Error = fmt.Sprintf("离线安装 Docker 缺少制品 %s，请先导入对应架构的离线 Docker 包", artName)
				return res
			}
			if arts == nil {
				res.Error = "artifact service not configured; cannot upload offline docker tarball over SSH"
				return res
			}
			has, herr := st.HasArtifact(ctx, entry.SHA256)
			if herr != nil || !has {
				res.Error = fmt.Sprintf("离线 Docker 制品 %s (%s) 不在本地制品库中", artName, entry.SHA256)
				return res
			}
			sha := entry.SHA256
			job.isDockerOffline = true
			job.dockerOfflineArt = sshdeploy.ArtifactUpload{
				Name:   artName,
				SHA256: sha,
				Open: func() (io.ReadCloser, error) {
					f, _, openErr := arts.Open(sha)
					return f, openErr
				},
			}
		}

		rawArgs, _ := json.Marshal(map[string]any{
			"install_mode": installMode,
			"mirror":       mirror,
			"data_root":    dataRoot,
		})
		steps = []*agentv1.Step{{
			Id:     "docker.install",
			Module: "docker.install",
			Args:   rawArgs,
		}}

	case rt == "compose":
		var files []deploy.RenderedFile
		steps, files, ctxData, err = buildSSHComposePlan(dp, node, arch, instance, merged, creds)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		if err := checkDeployArtifacts(ctx, st, steps); err != nil {
			res.Error = err.Error()
			return res
		}
		var offlineArts []sshdeploy.ArtifactUpload
		for _, s := range steps {
			if s.GetModule() != "artifact.fetch" {
				continue
			}
			var fetchArgs struct {
				SHA256 string `json:"sha256"`
				Dest   string `json:"dest"`
			}
			if err := json.Unmarshal(s.GetArgs(), &fetchArgs); err != nil {
				res.Error = fmt.Sprintf("decode artifact.fetch args: %v", err)
				return res
			}
			if arts == nil {
				res.Error = "artifact service not configured; cannot upload offline artifacts over SSH"
				return res
			}
			sha := fetchArgs.SHA256
			name := path.Base(fetchArgs.Dest)
			offlineArts = append(offlineArts, sshdeploy.ArtifactUpload{
				Name:   name,
				SHA256: sha,
				Open: func() (io.ReadCloser, error) {
					f, _, openErr := arts.Open(sha)
					return f, openErr
				},
			})
		}
		job.composeInput = sshdeploy.DeployInput{
			Instance:         instance,
			DeployRoot:       sshNodeDeployRoot(node),
			Files:            files,
			OfflineArtifacts: offlineArts,
			Registries:       extractSSHDeployRegistries(steps, creds),
			Health:           extractSSHHealthCheck(steps),
		}

	default:
		res.Error = "SSH 无 Agent 模式仅支持 Docker Compose 应用及 Docker 引擎在线安装（systemd 原生应用请先为节点安装 Agent）"
		return res
	}

	inPlaceRedeploy := isInPlaceInstanceRedeploy(ctx, st, node.ID, instance)
	items := filterInPlacePreflight(effectivePreflightItems(dp.preflight, rt, steps, false), inPlaceRedeploy, ownedPortsForInstance(ctx, st, instance), ctxData)
	renderedPreflight := make([]pkgformat.PreflightItem, 0, len(items))
	for _, it := range items {
		if ignoreSoftPreflight && isSoftPreflightType(it.Type) {
			continue
		}
		args, rerr := renderDeployPreflightArgs(it.Type, it.Args, ctxData)
		if rerr != nil {
			res.Error = rerr.Error()
			return res
		}
		renderedPreflight = append(renderedPreflight, pkgformat.PreflightItem{Type: it.Type, Args: args})
	}
	job.preflight = renderedPreflight

	allSecrets := make([]string, 0, len(sshConn.secrets)+len(regSecrets)+4)
	allSecrets = append(allSecrets, sshConn.secrets...)
	allSecrets = append(allSecrets, regSecrets...)
	allSecrets = append(allSecrets, collectSecretParams(merged)...)
	job.secrets = allSecrets

	u, err := uuid.NewV7()
	if err != nil {
		res.Error = "generate task id failed"
		return res
	}
	storedSteps := redactStepsForStorage(steps, allSecrets)
	if dp.rec.ID == builtin.RedisPackageID {
		// Compose/YAML escaping changes password bytes. Never persist the
		// rendered file in the SSH task, even if substring masking missed it.
		for _, step := range storedSteps {
			if step.Module == "file.write" {
				step.Args = []byte(`{"content":"******"}`)
			}
		}
	}
	specBytes, err := json.Marshal(storedSteps)
	if err != nil {
		res.Error = "encode task spec failed"
		return res
	}
	now := time.Now()
	t := store.Task{
		ID:        u.String(),
		NodeID:    node.ID,
		Instance:  instance,
		Status:    store.TaskStatusPending,
		Spec:      specBytes,
		CreatedAt: now,
		UpdatedAt: now,
	}
	// Register before publication so lease reacquisition cannot mistake
	// this process's worker for a task left behind by a previous leader.
	bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	sshTaskCancels.Store(t.ID, cancel)
	if err := st.CreateTask(ctx, t); err != nil {
		sshTaskCancels.Delete(t.ID)
		cancel()
		res.Error = err.Error()
		return res
	}

	sshDir := path.Join(sshNodeDeployRoot(node), instance)
	if job.isDockerInstall && job.dockerDataRoot != "" {
		sshDir = job.dockerDataRoot
	}
	// Fresh installs record a deploying row immediately. In-place upgrades
	// keep the last confirmed version until the new release is verified, but
	// mark the node deploying so a stale result cannot overwrite a newer op.
	if !isInPlaceInstanceRedeploy(ctx, st, node.ID, instance) {
		recordInstalledApp(ctx, st, instance, dp, node.ID, rt, sshDir, store.DeploymentNodeStatusDeploying, merged)
	} else if dep, derr := st.GetDeploymentByName(ctx, instance); derr == nil {
		if dn, nerr := st.GetDeploymentNode(ctx, dep.ID, node.ID); nerr == nil {
			job.inPlace = dn.CurrentVersion != ""
			job.prevNode = dn
			job.upgradeFrom = dn.CurrentVersion
			dn.Status = store.DeploymentNodeStatusDeploying
			dn.UpdatedAt = time.Now()
			_ = st.UpsertDeploymentNode(ctx, dn)
			if snapped, serr := st.GetDeploymentNode(ctx, dep.ID, node.ID); serr == nil {
				job.prevNode = snapped
				job.snapshotAt = snapped.UpdatedAt
			}
		}
	}
	if dep, derr := st.GetDeploymentByName(ctx, instance); derr == nil {
		if dn, nerr := st.GetDeploymentNode(ctx, dep.ID, node.ID); nerr == nil && job.snapshotAt.IsZero() {
			job.prevNode = dn
			job.snapshotAt = dn.UpdatedAt
		}
	}

	job.taskID = t.ID
	job.dp = dp
	job.runtime = rt
	job.releaseDir = sshDir
	job.mergedParams = merged
	go func() {
		defer cancel()
		defer sshTaskCancels.Delete(t.ID)
		runSSHDeployTask(bgCtx, st, job)
	}()

	res.TaskID = t.ID
	res.Status = t.Status
	return res
}

type sshTaskEventEmitter struct {
	st      *store.Store
	taskID  string
	secrets []string
	mu      sync.Mutex
	seq     int64
}

func (e *sshTaskEventEmitter) emit(ctx context.Context, evType, stepID, msg string, exitCode int32) {
	e.mu.Lock()
	e.seq++
	seq := e.seq
	e.mu.Unlock()

	rec := store.TaskEventRecord{
		TaskID:    e.taskID,
		StepID:    stepID,
		Seq:       seq,
		Type:      evType,
		Timestamp: time.Now(),
		Message:   scrubSecretsFromMessage(msg, e.secrets...),
		ExitCode:  exitCode,
	}
	if _, err := e.st.AppendTaskEvents(ctx, []store.TaskEventRecord{rec}); err != nil {
		slog.Error("api: append ssh deploy task event", "task_id", e.taskID, "seq", seq, "error", err)
	}
}

var sshTaskCancels sync.Map // map[string]context.CancelFunc

// SSHDeployRunning reports whether this process still owns an SSH deployment.
func SSHDeployRunning(taskID string) bool {
	_, ok := sshTaskCancels.Load(taskID)
	return ok
}

// cancelSSHTask cancels an in-flight SSH deploy task if one is running.
func cancelSSHTask(taskID string) bool {
	if v, ok := sshTaskCancels.Load(taskID); ok {
		if fn, ok := v.(context.CancelFunc); ok {
			fn()
			return true
		}
	}
	return false
}

func runSSHDeployTask(bgCtx context.Context, st *store.Store, job sshDeployJob) {
	emitter := &sshTaskEventEmitter{st: st, taskID: job.taskID, secrets: job.secrets}
	failTask := func(stepID, stepErr, summary string) {
		if sshContextUnverified(bgCtx) {
			settleSSHUnverified(bgCtx, st, job, emitter, "SSH 部署中断，结果待核实")
			return
		}
		if stepID != "" {
			emitter.emit(bgCtx, "step_failed", stepID, stepErr, 1)
		}
		emitter.emit(bgCtx, task.EventTaskFailed, "", summary, 1)
		if err := st.UpdateTaskStatus(bgCtx, job.taskID, store.TaskStatusFailed, time.Now()); err != nil {
			slog.Error("api: mark ssh deploy task failed", "task_id", job.taskID, "error", err)
		}
		_ = st.UpdateDeploymentNodeStatusIfDeploying(bgCtx, job.instance, job.node.ID, store.DeploymentNodeStatusFailed, time.Now())
	}
	failOrUnverified := func(stepID string, err error, summary string) {
		if sshResultUnverified(bgCtx, err) {
			reason := "SSH 部署中断，结果待核实"
			if job.inPlace {
				reason = "SSH 升级中断，结果待核实"
			}
			settleSSHUnverified(bgCtx, st, job, emitter, reason)
			return
		}
		stepErr := ""
		if err != nil {
			stepErr = err.Error()
		}
		failTask(stepID, stepErr, summary)
	}

	emitter.emit(bgCtx, task.EventTaskStarted, "", fmt.Sprintf("开始通过 SSH 在节点 %s 上部署 %s", job.node.Hostname, job.instance), 0)
	if err := st.UpdateTaskStatus(bgCtx, job.taskID, store.TaskStatusRunning, time.Now()); err != nil {
		slog.Error("api: mark ssh deploy task running", "task_id", job.taskID, "error", err)
	}

	if job.dp != nil && job.dp.redisSecrets != nil && job.runtime == "compose" {
		id, err := redisDeploymentID(bgCtx, st, job.instance, job.node.ID)
		if err != nil {
			failTask("redis.password", "无法确认 Redis 部署身份", "Redis 部署失败")
			return
		}
		job.redisDeploymentID = id
	}

	emitter.emit(bgCtx, "step_started", "ssh.connect", fmt.Sprintf("连接 SSH 主机 %s:%d (%s)", job.conn.Host, job.conn.Port, job.conn.User), 0)
	client, observedFP, err := sshDeployDialFn(bgCtx, job.conn)
	if err != nil {
		failOrUnverified("ssh.connect", err, "SSH 连接失败: "+err.Error())
		return
	}
	defer client.Close()
	if observedFP != "" && strings.TrimSpace(job.node.SSH.HostKeyFP) == "" {
		cfg := job.node.SSH
		cfg.HostKeyFP = observedFP
		_ = st.UpdateNodeSSH(bgCtx, job.node.ID, cfg)
	}
	emitter.emit(bgCtx, "step_succeeded", "ssh.connect", "SSH 连接成功", 0)

	if job.inPlace {
		owned := ownedPortsForInstance(bgCtx, st, job.instance)
		if statuses, err := client.ComposeStatus(bgCtx, job.releaseDir); err == nil {
			addOwnedPortsFromStatus(owned, statuses)
		}
		job.preflight = filterInPlacePreflight(job.preflight, true, owned, nil)
	}

	if len(job.preflight) > 0 {
		emitter.emit(bgCtx, "step_started", "preflight", fmt.Sprintf("执行 %d 项远端预检", len(job.preflight)), 0)
		pfRes, pfErr := client.Probe(bgCtx, job.preflight)
		if pfErr != nil {
			failOrUnverified("preflight", pfErr, "远端预检执行失败: "+pfErr.Error())
			return
		}
		var failures []string
		for _, r := range pfRes {
			statusTag := "OK"
			if !r.OK {
				statusTag = "FAIL"
				failures = append(failures, fmt.Sprintf("%s: %s", r.ID, r.Message))
			}
			emitter.emit(bgCtx, "log", "preflight", fmt.Sprintf("[%s] %s: %s", statusTag, r.Type, r.Message), 0)
		}
		if len(failures) > 0 {
			reason := strings.Join(failures, "; ")
			failTask("preflight", reason, "远端预检未通过: "+reason)
			return
		}
		emitter.emit(bgCtx, "step_succeeded", "preflight", "远端预检全部通过", 0)
	}

	if job.isDockerInstall {
		if job.isDockerOffline {
			emitter.emit(bgCtx, "step_started", "docker.install", fmt.Sprintf("离线安装 Docker 引擎 (artifact=%s, data_root=%s)", job.dockerOfflineArt.Name, job.dockerDataRoot), 0)
			if err := client.InstallDockerOffline(bgCtx, job.dockerOfflineArt, job.dockerInstallOpts, func(line string) {
				emitter.emit(bgCtx, "log", "docker.install", line, 0)
			}); err != nil {
				failOrUnverified("docker.install", err, "Docker 离线安装失败: "+err.Error())
				return
			}
			emitter.emit(bgCtx, "step_succeeded", "docker.install", "Docker 引擎离线安装完成", 0)
		} else {
			emitter.emit(bgCtx, "step_started", "docker.install", fmt.Sprintf("在线安装 Docker 引擎 (mirror=%s, data_root=%s)", job.dockerMirror, job.dockerDataRoot), 0)
			if err := client.InstallDockerOnlineWithOptions(bgCtx, job.dockerInstallOpts, func(line string) {
				emitter.emit(bgCtx, "log", "docker.install", line, 0)
			}); err != nil {
				failOrUnverified("docker.install", err, "Docker 在线安装失败: "+err.Error())
				return
			}
			emitter.emit(bgCtx, "step_succeeded", "docker.install", "Docker 引擎与 Compose v2 安装完成", 0)
		}
	} else {
		var (
			stepMu      sync.Mutex
			currentStep string
			liveSwitch  bool
		)
		in := job.composeInput
		if job.nginx != nil {
			in.BeforeUp = func(ctx context.Context) error {
				return job.nginx.check(ctx, st, client)
			}
			if err := in.BeforeUp(bgCtx); err != nil {
				failOrUnverified("nginx.storage", err, "Nginx 存储检查失败")
				return
			}
		}
		in.Emit = func(stepID, msg string) {
			stepMu.Lock()
			prev := currentStep
			changed := stepID != currentStep
			if changed {
				currentStep = stepID
			}
			if sshUpgradeLiveSwitchHappened(stepID) {
				liveSwitch = true
			}
			if stepID == "prepare" && strings.Contains(msg, "已恢复上一健康版本") {
				liveSwitch = false
			}
			stepMu.Unlock()
			if changed {
				if prev != "" {
					emitter.emit(bgCtx, "step_succeeded", prev, "步骤完成", 0)
				}
				emitter.emit(bgCtx, "step_started", stepID, msg, 0)
			} else {
				emitter.emit(bgCtx, "log", stepID, msg, 0)
			}
		}
		if err := client.DeployCompose(bgCtx, in); err != nil {
			stepMu.Lock()
			failedStep := currentStep
			switched := liveSwitch
			stepMu.Unlock()
			if failedStep == "" {
				failedStep = "compose.up"
			}
			if job.inPlace {
				recoverSSHUpgradeFailure(bgCtx, st, client, job, emitter, failedStep, switched, err)
				return
			}
			if sshResultUnverified(bgCtx, err) {
				settleSSHUnverified(bgCtx, st, job, emitter, "SSH 部署中断，结果待核实")
				return
			}
			failTask(failedStep, err.Error(), "SSH Compose 部署失败: "+err.Error())
			return
		}
		stepMu.Lock()
		lastStep := currentStep
		stepMu.Unlock()
		if lastStep != "" {
			emitter.emit(bgCtx, "step_succeeded", lastStep, "步骤完成", 0)
		}
	}

	if sshContextUnverified(bgCtx) {
		settleSSHUnverified(bgCtx, st, job, emitter, "SSH 部署中断，结果待核实")
		return
	}
	if job.redisDeploymentID != "" {
		if err := job.saveRedisPassword(bgCtx, st); err != nil {
			failTask("redis.password", "无法保存 Redis 托管密码", "Redis 已部署，请核对部署身份与托管密码")
			return
		}
	}
	emitter.emit(bgCtx, task.EventTaskSucceeded, "", fmt.Sprintf("实例 %s 已通过 SSH 成功部署", job.instance), 0)
	if err := st.UpdateTaskStatus(bgCtx, job.taskID, store.TaskStatusSucceeded, time.Now()); err != nil {
		slog.Error("api: mark ssh deploy task succeeded", "task_id", job.taskID, "error", err)
	}
	if sshDeployResultStale(bgCtx, st, job) {
		emitter.emit(bgCtx, "log", "", "忽略过期的 SSH 部署结果，节点已有更新的操作", 0)
		return
	}
	if job.dp != nil {
		recordInstalledApp(bgCtx, st, job.instance, job.dp, job.node.ID, job.runtime, job.releaseDir, store.DeploymentNodeStatusRunning, job.mergedParams)
		if dep, err := st.GetDeploymentByName(bgCtx, job.instance); err == nil {
			if dn, nerr := st.GetDeploymentNode(bgCtx, dep.ID, job.node.ID); nerr != nil || dn.Status != store.DeploymentNodeStatusRunning || dn.CurrentVersion != job.dp.pkg.Metadata.Version {
				markSSHNodeUnknown(bgCtx, st, job, "部署已完成，台账写入失败，请核对实例状态")
			}
		}
	} else {
		_ = st.UpdateDeploymentNodeStatusIfDeploying(bgCtx, job.instance, job.node.ID, store.DeploymentNodeStatusRunning, time.Now())
	}
}

func packageDeclaresRollbackBoundary(manifest []byte) bool {
	text := string(manifest)
	return strings.Contains(text, "rollback_boundary: true") || strings.Contains(text, "rollback_boundary:true")
}

func sshUpgradeLiveSwitchHappened(stepID string) bool {
	return stepID == "compose.activate" || stepID == "compose.up" || strings.HasPrefix(stepID, "health")
}

func sshUpgradeStopsWithoutRollback(dp *deployPackage) bool {
	if dp == nil || dp.pkg == nil {
		return false
	}
	switch strings.TrimSpace(dp.pkg.Upgrade.Rollback) {
	case "restore_required", "none":
		return true
	}
	return packageDeclaresRollbackBoundary(dp.rec.Manifest)
}

func sshDeployResultStale(ctx context.Context, st *store.Store, job sshDeployJob) bool {
	if st == nil || job.snapshotAt.IsZero() {
		return false
	}
	dep, err := st.GetDeploymentByName(ctx, job.instance)
	if err != nil {
		return false
	}
	dn, err := st.GetDeploymentNode(ctx, dep.ID, job.node.ID)
	if err != nil {
		return true
	}
	return dn.UpdatedAt.After(job.snapshotAt)
}

func markSSHNodeUnknown(ctx context.Context, st *store.Store, job sshDeployJob, reason string) {
	dep, err := st.GetDeploymentByName(ctx, job.instance)
	if err != nil {
		return
	}
	dn, err := st.GetDeploymentNode(ctx, dep.ID, job.node.ID)
	if err != nil {
		return
	}
	dn.Status = store.DeploymentNodeStatusUnknown
	dn.UpdatedAt = time.Now()
	if uerr := st.UpsertDeploymentNode(ctx, dn); uerr != nil {
		slog.Error("api: mark ssh node unknown", "instance", job.instance, "node", job.node.ID, "reason", reason, "error", uerr)
	}
}

func sshContextUnverified(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func sshTransportUnverified(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"ssh: disconnect",
		"ssh: unexpected packet",
		"ssh: handshake failed",
		"connection lost",
		"connection reset",
		"broken pipe",
		"use of closed network connection",
		"client is not connected",
		"i/o timeout",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func sshResultUnverified(ctx context.Context, err error) bool {
	return sshContextUnverified(ctx) || sshTransportUnverified(err)
}

func settleSSHStaleTask(ctx context.Context, st *store.Store, job sshDeployJob, emitter *sshTaskEventEmitter, status, reason string) {
	writeCtx := context.WithoutCancel(ctx)
	if emitter != nil {
		emitter.emit(writeCtx, "log", "", reason, 0)
	}
	if st == nil {
		return
	}
	taskRec, err := st.GetTask(writeCtx, job.taskID)
	if err != nil {
		return
	}
	if taskRec.Status != store.TaskStatusPending && taskRec.Status != store.TaskStatusRunning {
		return
	}
	if uerr := st.UpdateTaskStatus(writeCtx, job.taskID, status, time.Now()); uerr != nil {
		slog.Error("api: settle stale ssh task", "task_id", job.taskID, "status", status, "error", uerr)
	}
}

func settleSSHUnverified(ctx context.Context, st *store.Store, job sshDeployJob, emitter *sshTaskEventEmitter, reason string) {
	writeCtx := context.WithoutCancel(ctx)
	if sshDeployResultStale(writeCtx, st, job) {
		settleSSHStaleTask(writeCtx, st, job, emitter, store.TaskStatusUnknown, "忽略过期的 SSH 部署结果，节点已有更新的操作")
		return
	}
	if emitter != nil {
		emitter.emit(writeCtx, "log", "", reason, 0)
	}
	dep, err := st.GetDeploymentByName(writeCtx, job.instance)
	if err != nil {
		return
	}
	dn, err := st.GetDeploymentNode(writeCtx, dep.ID, job.node.ID)
	if err != nil {
		return
	}
	if job.prevNode.CurrentVersion != "" {
		dn.CurrentVersion = job.prevNode.CurrentVersion
		dn.PreviousVersion = job.prevNode.PreviousVersion
		dn.ReleaseDir = job.prevNode.ReleaseDir
		dn.PreviousReleaseDir = job.prevNode.PreviousReleaseDir
	}
	dn.Status = store.DeploymentNodeStatusUnknown
	dn.UpdatedAt = time.Now()
	if uerr := st.UpsertDeploymentNode(writeCtx, dn); uerr != nil {
		slog.Error("api: mark ssh node unknown after interrupt", "instance", job.instance, "node", job.node.ID, "reason", reason, "error", uerr)
	}
	if taskRec, terr := st.GetTask(writeCtx, job.taskID); terr == nil {
		if taskRec.Status == store.TaskStatusPending || taskRec.Status == store.TaskStatusRunning {
			if uerr := st.UpdateTaskStatus(writeCtx, job.taskID, store.TaskStatusUnknown, time.Now()); uerr != nil {
				slog.Error("api: mark ssh task unknown after interrupt", "task_id", job.taskID, "error", uerr)
			}
		}
	}
}

func persistSSHUpgradeFailure(ctx context.Context, st *store.Store, job sshDeployJob, liveSwitch bool) {
	dep, err := st.GetDeploymentByName(ctx, job.instance)
	if err != nil {
		return
	}
	dn, err := st.GetDeploymentNode(ctx, dep.ID, job.node.ID)
	if err != nil {
		return
	}
	dn.Status = store.DeploymentNodeStatusFailed
	if liveSwitch && job.dp != nil && job.dp.pkg != nil {
		dn.CurrentVersion = job.dp.pkg.Metadata.Version
		if job.releaseDir != "" {
			dn.ReleaseDir = job.releaseDir
		}
	} else {
		dn.CurrentVersion = job.prevNode.CurrentVersion
		dn.ReleaseDir = job.prevNode.ReleaseDir
	}
	dn.PreviousVersion = job.upgradeFrom
	dn.PreviousReleaseDir = job.prevNode.ReleaseDir
	dn.UpdatedAt = time.Now()
	_ = st.UpsertDeploymentNode(ctx, dn)
}

func recoverSSHUpgradeFailure(ctx context.Context, st *store.Store, client sshDeployClient, job sshDeployJob, emitter *sshTaskEventEmitter, stepID string, liveSwitch bool, cause error) {
	if sshResultUnverified(ctx, cause) {
		settleSSHUnverified(ctx, st, job, emitter, "SSH 升级中断，结果待核实")
		return
	}
	if sshDeployResultStale(ctx, st, job) {
		settleSSHStaleTask(ctx, st, job, emitter, store.TaskStatusFailed, "忽略过期的 SSH 升级失败结果")
		return
	}
	emitter.emit(ctx, "step_failed", stepID, cause.Error(), 1)
	settleFailed := func(status, summary string) {
		writeCtx := context.WithoutCancel(ctx)
		emitter.emit(writeCtx, task.EventTaskFailed, "", summary, 1)
		if err := st.UpdateTaskStatus(writeCtx, job.taskID, store.TaskStatusFailed, time.Now()); err != nil {
			slog.Error("api: mark ssh upgrade task failed", "task_id", job.taskID, "error", err)
		}
		dep, err := st.GetDeploymentByName(writeCtx, job.instance)
		if err != nil {
			return
		}
		dn, err := st.GetDeploymentNode(writeCtx, dep.ID, job.node.ID)
		if err != nil {
			return
		}
		dn.Status = status
		if status == store.DeploymentNodeStatusUnknown {
			dn.CurrentVersion = job.prevNode.CurrentVersion
			dn.PreviousVersion = job.prevNode.PreviousVersion
			dn.ReleaseDir = job.prevNode.ReleaseDir
			dn.PreviousReleaseDir = job.prevNode.PreviousReleaseDir
		}
		dn.UpdatedAt = time.Now()
		if uerr := st.UpsertDeploymentNode(writeCtx, dn); uerr != nil {
			dn.Status = store.DeploymentNodeStatusUnknown
			dn.CurrentVersion = job.prevNode.CurrentVersion
			dn.PreviousVersion = job.prevNode.PreviousVersion
			_ = st.UpsertDeploymentNode(writeCtx, dn)
		}
	}

	if sshUpgradeStopsWithoutRollback(job.dp) {
		persistSSHUpgradeFailure(ctx, st, job, liveSwitch)
		settleFailed(store.DeploymentNodeStatusFailed, "SSH Compose 升级失败，按策略停止等待人工处理: "+cause.Error())
		return
	}

	emitter.emit(ctx, "step_started", "rollback", "升级失败，按 switch 策略回滚并复验旧版", 0)
	rbErr := client.RollbackAndVerify(ctx, job.releaseDir, nil)
	if rbErr != nil {
		if sshResultUnverified(ctx, rbErr) {
			settleSSHUnverified(ctx, st, job, emitter, "SSH 自动回滚中断，结果待核实")
			return
		}
		persistSSHUpgradeFailure(ctx, st, job, liveSwitch)
		settleFailed(store.DeploymentNodeStatusFailed, fmt.Sprintf("upgrade failed (%v); auto rollback failed: %v", cause, rbErr))
		return
	}
	dep, err := st.GetDeploymentByName(ctx, job.instance)
	if err != nil {
		settleFailed(store.DeploymentNodeStatusUnknown, fmt.Sprintf("upgrade failed (%v); rollback verified but ledger missing", cause))
		return
	}
	dn, err := st.GetDeploymentNode(ctx, dep.ID, job.node.ID)
	if err != nil {
		settleFailed(store.DeploymentNodeStatusUnknown, fmt.Sprintf("upgrade failed (%v); rollback verified but node missing", cause))
		return
	}
	dn.Status = store.DeploymentNodeStatusRolledBack
	dn.CurrentVersion = job.upgradeFrom
	dn.PreviousVersion = ""
	dn.PreviousReleaseDir = ""
	dn.ReleaseDir = job.prevNode.ReleaseDir
	dn.UpdatedAt = time.Now()
	if uerr := st.UpsertDeploymentNode(ctx, dn); uerr != nil {
		settleFailed(store.DeploymentNodeStatusUnknown, fmt.Sprintf("upgrade failed (%v); rolled back but ledger write failed: %v", cause, uerr))
		return
	}
	emitter.emit(ctx, "step_succeeded", "rollback", "已回滚并复验旧版 "+job.upgradeFrom, 0)
	emitter.emit(ctx, task.EventTaskFailed, "", "SSH Compose 升级失败，已回滚到 "+job.upgradeFrom+": "+cause.Error(), 1)
	if err := st.UpdateTaskStatus(ctx, job.taskID, store.TaskStatusFailed, time.Now()); err != nil {
		slog.Error("api: mark ssh upgrade task failed", "task_id", job.taskID, "error", err)
	}
}
