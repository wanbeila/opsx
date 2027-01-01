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
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deliver"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
)

// exportDeliveryBundleRequest is the JSON body of
// POST /api/v1/catalog/apps/{id}/delivery-bundle.
type exportDeliveryBundleRequest struct {
	Instance      string         `json:"instance,omitempty"`
	Arch          string         `json:"arch,omitempty"`
	Params        map[string]any `json:"params,omitempty"`
	IncludeImages *bool          `json:"include_images,omitempty"`
}

// pushBundleRequest is the JSON body of POST /api/v1/packages/push-bundle.
type pushBundleRequest struct {
	PackageID      string                    `json:"package_id"`
	NodeIDs        []string                  `json:"node_ids,omitempty"`
	Group          string                    `json:"group,omitempty"`
	Instance       string                    `json:"instance,omitempty"`
	Arch           string                    `json:"arch,omitempty"`
	Params         map[string]any            `json:"params,omitempty"`
	IncludeImages  *bool                     `json:"include_images,omitempty"`
	TargetDir      string                    `json:"target_dir,omitempty"`
	SSHCredentials map[string]sshOneShotCred `json:"ssh_credentials,omitempty"`
}

// pushBundleNodeResult is one node's outcome in POST /api/v1/packages/push-bundle.
type pushBundleNodeResult struct {
	NodeID        string   `json:"node_id"`
	Hostname      string   `json:"hostname"`
	RemoteDir     string   `json:"remote_dir"`
	UploadedFiles []string `json:"uploaded_files"`
	SkippedFiles  []string `json:"skipped_files"`
	RunCommand    string   `json:"run_command,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// pushBundleDialFn opens an SSH connection for push-only bundle distribution;
// overridden in unit tests when needed.
var pushBundleDialFn = func(ctx context.Context, p sshdeploy.ConnParams) (*sshdeploy.Client, string, error) {
	return sshdeploy.Dial(ctx, p)
}

// exportDeliveryBundleHandler serves POST /api/v1/catalog/apps/{id}/delivery-bundle.
// It builds a self-contained single-application delivery bundle (.tar.gz) into
// a temporary file before writing HTTP 200 so build or OCI-pull failures return
// a clean JSON error instead of a corrupted stream.
//
// This route is in handlerOwnedAuditRoutes so secret app parameters and
// registry passwords never enter the audit log.
func exportDeliveryBundleHandler(
	st *store.Store,
	arts *artifact.Service,
	key seal.Key,
	puller *storebundle.OCIPuller,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pkgID := strings.TrimSpace(chi.URLParam(r, "id"))

		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req exportDeliveryBundleRequest
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}
		}

		includeImages := true
		if req.IncludeImages != nil {
			includeImages = *req.IncludeImages
		}

		allSecrets := collectSecretParams(req.Params)

		if !isDeliveryModeAllowed(r.Context(), st, "export_bundle") {
			writeDeliverAudit(r, st, "deliver.export_bundle", pkgID, "denied", map[string]any{
				"package_id":     pkgID,
				"instance":       strings.TrimSpace(req.Instance),
				"arch":           strings.TrimSpace(req.Arch),
				"include_images": includeImages,
				"delivery_mode":  "export_bundle",
			}, allSecrets...)
			writeError(w, http.StatusForbidden, "export_bundle delivery mode is disabled by policy")
			return
		}

		dp, status, err := loadDeployPackage(r.Context(), st, pkgID)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		if _, hasCompose := dp.pkg.Runtimes["compose"]; !hasCompose {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("package %s has no compose runtime", pkgID))
			return
		}

		arch, err := normalizeDeliverArch(req.Arch)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(dp.pkg.Platforms) > 0 && !slices.Contains(dp.pkg.Platforms, "linux/"+arch) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("package %s does not support platform linux/%s", dp.pkg.ID(), arch))
			return
		}

		instance, err := resolveDeliveryInstance(dp.pkg, req.Instance)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		regs, regSecrets := loadDeployRegistries(r.Context(), st, key, false)
		merged := mergeDeployParams(dp.pkg, arch, req.Params)
		allSecrets = append(allSecrets, regSecrets...)
		allSecrets = append(allSecrets, collectSecretParams(merged)...)

		var imgPuller deliver.ImagePuller
		if puller != nil {
			imgPuller = puller
		}
		var opener func(sha256 string) (io.ReadCloser, error)
		if arts != nil {
			opener = func(sha string) (io.ReadCloser, error) {
				f, _, openErr := arts.Open(sha)
				return f, openErr
			}
		}

		tmp, err := os.CreateTemp("", "opsx-delivery-bundle-*")
		if err != nil {
			slog.Error("api: create delivery bundle temp file", "package_id", pkgID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to create bundle temp file")
			return
		}
		tmpName := tmp.Name()
		defer os.Remove(tmpName)

		summary, err := deliver.BuildDeliveryBundle(r.Context(), deliver.BundleOptions{
			Package:        dp.pkg,
			Lock:           dp.lock,
			Templates:      dp.templates,
			Instance:       instance,
			Arch:           arch,
			Params:         merged,
			IncludeImages:  includeImages,
			Registries:     regs,
			Puller:         imgPuller,
			ArtifactOpener: opener,
		}, tmp)
		if err != nil {
			_ = tmp.Close()
			safeErr := scrubSecretsFromMessage(err.Error(), allSecrets...)
			writeDeliverAudit(r, st, "deliver.export_bundle", pkgID, "failure", map[string]any{
				"package_id":     pkgID,
				"instance":       instance,
				"arch":           arch,
				"include_images": includeImages,
				"delivery_mode":  "export_bundle",
				"error":          safeErr,
			}, allSecrets...)
			writeError(w, http.StatusBadRequest, safeErr)
			return
		}

		fi, err := tmp.Stat()
		if err != nil {
			_ = tmp.Close()
			writeError(w, http.StatusInternalServerError, "failed to stat delivery bundle")
			return
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			_ = tmp.Close()
			writeError(w, http.StatusInternalServerError, "failed to rewind delivery bundle")
			return
		}
		defer tmp.Close()

		filename := fmt.Sprintf(
			"%s-%s-%s-delivery.tar.gz",
			sanitizeDownloadToken(instance),
			sanitizeDownloadToken(dp.pkg.Metadata.Version),
			sanitizeDownloadToken(arch),
		)

		writeDeliverAudit(r, st, "deliver.export_bundle", pkgID, "success", map[string]any{
			"package_id":     pkgID,
			"instance":       instance,
			"arch":           arch,
			"include_images": includeImages,
			"delivery_mode":  "export_bundle",
			"files_count":    len(summary.Files),
			"images_count":   len(summary.Images),
			"size_bytes":     fi.Size(),
		}, allSecrets...)

		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		w.Header().Set("X-Opsx-Bundle-Files", strconv.Itoa(len(summary.Files)))
		w.Header().Set("X-Opsx-Bundle-Images", strconv.Itoa(len(summary.Images)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, tmp)
	}
}

// pushBundleHandler serves POST /api/v1/packages/push-bundle.
// It builds the delivery bundle staging directory once per target architecture
// and pushes files over SSH via deliver.PushBundleToHost without executing
// install.sh or docker remotely.
//
// This route is in handlerOwnedAuditRoutes so ssh_credentials, registry
// passwords, and secret app parameters never enter the audit log.
func pushBundleHandler(
	st *store.Store,
	arts *artifact.Service,
	key seal.Key,
	puller *storebundle.OCIPuller,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req pushBundleRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		includeImages := true
		if req.IncludeImages != nil {
			includeImages = *req.IncludeImages
		}

		req.PackageID = strings.TrimSpace(req.PackageID)
		allSecrets := collectOneShotSSHSecrets(req.SSHCredentials)
		allSecrets = append(allSecrets, collectSecretParams(req.Params)...)

		if !isDeliveryModeAllowed(r.Context(), st, "push_bundle") {
			writeDeliverAudit(r, st, "deliver.push_bundle", req.PackageID, "denied", map[string]any{
				"package_id":     req.PackageID,
				"instance":       strings.TrimSpace(req.Instance),
				"node_ids":       req.NodeIDs,
				"group":          strings.TrimSpace(req.Group),
				"arch":           strings.TrimSpace(req.Arch),
				"include_images": includeImages,
				"target_dir":     strings.TrimSpace(req.TargetDir),
				"delivery_mode":  "push_bundle",
			}, allSecrets...)
			writeError(w, http.StatusForbidden, "push_bundle delivery mode is disabled by policy")
			return
		}

		if req.PackageID == "" {
			writeError(w, http.StatusBadRequest, "package_id is required")
			return
		}

		targets, status, err := expandPushTargets(r.Context(), st, req)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		if !deployTargetsInScope(w, r, st, targets) {
			return
		}

		dp, status, err := loadDeployPackage(r.Context(), st, req.PackageID)
		if err != nil {
			writeError(w, status, err.Error())
			return
		}
		if _, hasCompose := dp.pkg.Runtimes["compose"]; !hasCompose {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("package %s has no compose runtime", req.PackageID))
			return
		}

		instance, err := resolveDeliveryInstance(dp.pkg, req.Instance)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		var overrideTargetDir string
		if strings.TrimSpace(req.TargetDir) != "" {
			overrideTargetDir, err = validatePushRemoteDir(req.TargetDir)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}

		var overrideArch string
		if strings.TrimSpace(req.Arch) != "" {
			overrideArch, err = normalizeDeliverArch(req.Arch)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			if len(dp.pkg.Platforms) > 0 && !slices.Contains(dp.pkg.Platforms, "linux/"+overrideArch) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("package %s does not support platform linux/%s", dp.pkg.ID(), overrideArch))
				return
			}
		}

		type pushTargetPlan struct {
			node      store.Node
			conn      resolvedSSHConn
			remoteDir string
			arch      string
			archErr   string
		}

		plans := make([]pushTargetPlan, 0, len(targets))
		targetNodeIDs := make([]string, 0, len(targets))
		uniqueArches := make([]string, 0, 2)
		seenArch := make(map[string]bool)

		for _, tgt := range targets {
			n := *tgt.node
			targetNodeIDs = append(targetNodeIDs, n.ID)

			connParams, sshSecrets, credStatus, credErr := resolveSSHConnParams(n, key, req.SSHCredentials[n.ID])
			allSecrets = append(allSecrets, sshSecrets...)
			if credErr != nil {
				safeErr := scrubSecretsFromMessage(fmt.Sprintf("node %s: %v", n.ID, credErr), allSecrets...)
				writeDeliverAudit(r, st, "deliver.push_bundle", req.PackageID, "failure", map[string]any{
					"package_id":     req.PackageID,
					"instance":       instance,
					"node_ids":       targetNodeIDs,
					"group":          strings.TrimSpace(req.Group),
					"include_images": includeImages,
					"delivery_mode":  "push_bundle",
					"error":          safeErr,
				}, allSecrets...)
				writeError(w, credStatus, safeErr)
				return
			}

			remoteDir := overrideTargetDir
			if remoteDir == "" {
				remoteDir, err = validatePushRemoteDir(path.Join(sshNodeDeployRoot(n), instance))
				if err != nil {
					writeError(w, http.StatusBadRequest, fmt.Sprintf("node %s: %v", n.ID, err))
					return
				}
			}

			plan := pushTargetPlan{
				node:      n,
				conn:      resolvedSSHConn{params: connParams, secrets: sshSecrets},
				remoteDir: remoteDir,
			}
			if overrideArch != "" {
				plan.arch = overrideArch
			} else {
				platform, _ := nodePlatform(r.Context(), st, n.ID)
				rawArch := platformArch(platform)
				normArch, aerr := normalizeDeliverArch(rawArch)
				if aerr != nil {
					plan.archErr = aerr.Error()
				} else if len(dp.pkg.Platforms) > 0 && !slices.Contains(dp.pkg.Platforms, "linux/"+normArch) {
					plan.archErr = fmt.Sprintf("package %s does not support platform linux/%s", dp.pkg.ID(), normArch)
				} else {
					plan.arch = normArch
				}
			}
			if plan.archErr == "" && !seenArch[plan.arch] {
				seenArch[plan.arch] = true
				uniqueArches = append(uniqueArches, plan.arch)
			}
			plans = append(plans, plan)
		}

		regs, regSecrets := loadDeployRegistries(r.Context(), st, key, false)
		allSecrets = append(allSecrets, regSecrets...)

		var opener func(sha256 string) (io.ReadCloser, error)
		if arts != nil {
			opener = func(sha string) (io.ReadCloser, error) {
				f, _, openErr := arts.Open(sha)
				return f, openErr
			}
		}

		cacheRoot, err := os.MkdirTemp("", "opsx-push-bundle-cache-*")
		if err != nil {
			slog.Error("api: create push-bundle cache dir", "package_id", req.PackageID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to create staging directory")
			return
		}
		defer os.RemoveAll(cacheRoot)

		var basePuller deliver.ImagePuller
		if puller != nil {
			basePuller = puller
		} else {
			basePuller = &storebundle.OCIPuller{}
		}
		cachedPuller := &cachingImagePuller{
			base:     basePuller,
			cacheDir: filepath.Join(cacheRoot, "images"),
			entries:  make(map[string]cachedImageEntry),
		}

		// Build the bundle staging directory ONCE per architecture before dialing
		// any remote host so rendering or OCI pull errors fail fast and images are
		// pulled at most once per architecture across all target nodes.
		type stagedArchBundle struct {
			opts    deliver.BundleOptions
			dir     string
			summary deliver.BundleSummary
		}
		archBundles := make(map[string]stagedArchBundle, len(uniqueArches))
		for _, arch := range uniqueArches {
			merged := mergeDeployParams(dp.pkg, arch, req.Params)
			allSecrets = append(allSecrets, collectSecretParams(merged)...)
			opts := deliver.BundleOptions{
				Package:        dp.pkg,
				Lock:           dp.lock,
				Templates:      dp.templates,
				Instance:       instance,
				Arch:           arch,
				Params:         merged,
				IncludeImages:  includeImages,
				Registries:     regs,
				Puller:         cachedPuller,
				ArtifactOpener: opener,
			}
			stageDir := filepath.Join(cacheRoot, "stage-"+arch)
			summary, err := deliver.BuildDeliveryDir(r.Context(), opts, stageDir)
			if err != nil {
				safeErr := scrubSecretsFromMessage(err.Error(), allSecrets...)
				writeDeliverAudit(r, st, "deliver.push_bundle", req.PackageID, "failure", map[string]any{
					"package_id":     req.PackageID,
					"instance":       instance,
					"node_ids":       targetNodeIDs,
					"group":          strings.TrimSpace(req.Group),
					"arch":           arch,
					"include_images": includeImages,
					"target_dir":     overrideTargetDir,
					"delivery_mode":  "push_bundle",
					"error":          safeErr,
				}, allSecrets...)
				writeError(w, http.StatusBadRequest, safeErr)
				return
			}
			archBundles[arch] = stagedArchBundle{opts: opts, dir: stageDir, summary: summary}
		}

		results := make([]pushBundleNodeResult, 0, len(plans))
		succeeded := 0
		failed := 0

		for _, plan := range plans {
			res := pushBundleNodeResult{
				NodeID:        plan.node.ID,
				Hostname:      plan.node.Hostname,
				RemoteDir:     plan.remoteDir,
				UploadedFiles: []string{},
				SkippedFiles:  []string{},
			}
			if plan.archErr != "" {
				res.Error = plan.archErr
				failed++
				results = append(results, res)
				continue
			}

			client, observedFP, dialErr := pushBundleDialFn(r.Context(), plan.conn.params)
			if dialErr != nil {
				res.Error = scrubSecretsFromMessage(dialErr.Error(), allSecrets...)
				failed++
				results = append(results, res)
				continue
			}
			if observedFP != "" && strings.TrimSpace(plan.node.SSH.HostKeyFP) == "" {
				cfg := plan.node.SSH
				cfg.HostKeyFP = observedFP
				_ = st.UpdateNodeSSH(r.Context(), plan.node.ID, cfg)
			}

			staged := archBundles[plan.arch]
			pushRes, pushErr := deliver.PushStagedBundleToHost(r.Context(), client, plan.remoteDir, staged.dir, staged.summary, staged.opts.Registries)
			_ = client.Close()
			if pushErr != nil {
				res.Error = scrubSecretsFromMessage(pushErr.Error(), allSecrets...)
				failed++
				results = append(results, res)
				continue
			}

			res.RemoteDir = pushRes.RemoteDir
			if pushRes.UploadedFiles != nil {
				res.UploadedFiles = pushRes.UploadedFiles
			}
			if pushRes.SkippedFiles != nil {
				res.SkippedFiles = pushRes.SkippedFiles
			}
			res.RunCommand = pushRes.RunCommand
			if recErr := recordPushedCandidate(r.Context(), st, instance, dp, plan.node.ID, pushRes.RemoteDir, pushRes.CandidateDir, staged.summary, staged.opts.Params); recErr != nil {
				res.Error = scrubSecretsFromMessage(recErr.Error(), allSecrets...)
				failed++
				results = append(results, res)
				continue
			}
			succeeded++
			results = append(results, res)
		}

		auditOutcome := "success"
		if succeeded == 0 && failed > 0 {
			auditOutcome = "failure"
		}
		writeDeliverAudit(r, st, "deliver.push_bundle", req.PackageID, auditOutcome, map[string]any{
			"package_id":     req.PackageID,
			"instance":       instance,
			"node_ids":       targetNodeIDs,
			"group":          strings.TrimSpace(req.Group),
			"arch":           overrideArch,
			"include_images": includeImages,
			"target_dir":     overrideTargetDir,
			"delivery_mode":  "push_bundle",
			"succeeded":      succeeded,
			"failed":         failed,
		}, allSecrets...)

		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	}
}

// recordPushedCandidate records a push-only candidate without promoting it to
// the running release. The live current_version stays unchanged; pending_version
// names the bundle waiting to be installed and verified.
func recordPushedCandidate(ctx context.Context, st *store.Store, instance string, dp *deployPackage, nodeID, releaseDir, candidateDir string, summary deliver.BundleSummary, params map[string]any) error {
	if st == nil || dp == nil || dp.pkg == nil || instance == "" || nodeID == "" {
		return errors.New("pending delivery identity is incomplete")
	}
	now := time.Now()
	valuesJSON := "{}"
	if safeParams := sanitizeParamsForStorage(dp.pkg, params); len(safeParams) > 0 {
		if vb, merr := json.Marshal(safeParams); merr == nil {
			valuesJSON = string(vb)
		}
	}
	dep, err := st.GetDeploymentByName(ctx, instance)
	created := false
	if errors.Is(err, store.ErrNotFound) {
		targetsJSON, _ := json.Marshal(map[string]any{"nodes": []string{nodeID}})
		u, uerr := uuid.NewV7()
		if uerr != nil {
			return uerr
		}
		dep = store.DeploymentRecord{
			ID:        u.String(),
			Name:      instance,
			PackageID: dp.rec.ID,
			Runtime:   "compose",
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
					return gerr
				}
			} else {
				slog.Warn("api: record pushed candidate deployment", "instance", instance, "error", cerr)
				return cerr
			}
		} else {
			created = true
		}
	} else if err != nil {
		slog.Warn("api: lookup deployment for pushed candidate", "instance", instance, "error", err)
		return err
	} else {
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
	}

	node := store.DeploymentNode{
		DeploymentID: dep.ID,
		NodeID:       nodeID,
		Status:       store.DeploymentNodeStatusPushed,
		ReleaseDir:   releaseDir,
		UpdatedAt:    now,
	}
	existing, gerr := st.GetDeploymentNode(ctx, dep.ID, nodeID)
	switch {
	case gerr == nil:
		node = existing
		node.UpdatedAt = now
		if strings.TrimSpace(node.ReleaseDir) == "" {
			node.ReleaseDir = releaseDir
		}
		if strings.TrimSpace(node.CurrentVersion) == "" {
			node.Status = store.DeploymentNodeStatusPushed
		}
	case errors.Is(gerr, store.ErrNotFound):
		if created {
			node.Status = store.DeploymentNodeStatusPushed
		}
	default:
		slog.Warn("api: load deployment node for pushed candidate", "deployment_id", dep.ID, "node_id", nodeID, "error", gerr)
		return gerr
	}
	if gerr == nil || errors.Is(gerr, store.ErrNotFound) {
		if err := st.UpsertDeploymentNode(ctx, node); err != nil {
			slog.Warn("api: upsert pushed candidate node", "deployment_id", dep.ID, "node_id", nodeID, "error", err)
			return err
		}
	}
	if err := st.UpsertPendingDelivery(ctx, store.PendingDelivery{
		DeploymentID:   dep.ID,
		NodeID:         nodeID,
		PackageID:      dp.rec.ID,
		Version:        dp.pkg.Metadata.Version,
		ManifestSHA256: deliver.ManifestSHA256(summary),
		ParamsRef:      valuesJSON,
		CandidateDir:   candidateDir,
		CreatedAt:      now,
	}); err != nil {
		slog.Warn("api: save pending delivery", "deployment_id", dep.ID, "node_id", nodeID, "error", err)
		return err
	}
	return nil
}

func expandPushTargets(ctx context.Context, st *store.Store, req pushBundleRequest) ([]deployTarget, int, error) {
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
			slog.Error("api: list nodes for push-bundle", "group", group, "error", err)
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
		seen := make(map[string]bool, len(req.NodeIDs))
		for _, id := range req.NodeIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				return nil, http.StatusBadRequest, errors.New("node_ids must not contain empty ids")
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			n, err := st.GetNode(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return nil, http.StatusNotFound, fmt.Errorf("node %s not found", id)
			}
			if err != nil {
				slog.Error("api: get node for push-bundle", "node_id", id, "error", err)
				return nil, http.StatusInternalServerError, errors.New("internal error")
			}
			targets = append(targets, deployTarget{id: id, node: &n})
		}
		return targets, 0, nil
	}
}

func normalizeDeliverArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "amd64", "x86_64":
		return "amd64", nil
	case "arm64", "aarch64":
		return "arm64", nil
	case "loong64", "loongarch64":
		return "loong64", nil
	default:
		return "", fmt.Errorf("unsupported target arch %q (want amd64, arm64, or loong64)", raw)
	}
}

func resolveDeliveryInstance(pkg *pkgformat.Package, raw string) (string, error) {
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("invalid instance name %q", raw)
		}
	}
	name := strings.TrimSpace(raw)
	if name == "" {
		name = strings.TrimSpace(pkg.Metadata.Name)
	}
	if name == "" {
		return "", errors.New("instance name must not be empty")
	}
	if hasSpaceOrControl(name) || strings.ContainsAny(name, `/\"';`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid instance name %q", name)
	}
	return name, nil
}

func validatePushRemoteDir(raw string) (string, error) {
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", errors.New("target_dir must not contain control characters")
		}
	}
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("target_dir must not be empty")
	}
	if strings.Contains(v, "\\") {
		return "", errors.New("target_dir must not contain backslashes")
	}
	if !strings.HasPrefix(v, "/") {
		return "", errors.New("target_dir must be an absolute path")
	}
	if strings.Contains(v, "..") {
		return "", errors.New("target_dir must not contain path traversal")
	}
	cleaned := path.Clean(v)
	if !path.IsAbs(cleaned) || cleaned == "/" || cleaned == "." {
		return "", errors.New("target_dir must be a non-root absolute path")
	}
	return cleaned, nil
}

func sanitizeDownloadToken(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "bundle"
	}
	return out
}

func collectOneShotSSHSecrets(creds map[string]sshOneShotCred) []string {
	var out []string
	for _, c := range creds {
		if c.Password != "" {
			out = append(out, c.Password)
		}
		if c.PrivateKeyPEM != "" {
			out = append(out, c.PrivateKeyPEM)
		}
		if c.Passphrase != "" {
			out = append(out, c.Passphrase)
		}
		if c.JumpPassword != "" {
			out = append(out, c.JumpPassword)
		}
		if c.JumpPrivateKeyPEM != "" {
			out = append(out, c.JumpPrivateKeyPEM)
		}
		if c.JumpPassphrase != "" {
			out = append(out, c.JumpPassphrase)
		}
	}
	return out
}

func writeDeliverAudit(r *http.Request, st *store.Store, action, targetID, result string, fields map[string]any, secrets ...string) {
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	params, err := json.Marshal(fields)
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "deliver",
		TargetID:   targetID,
		Params:     scrubSecretsFromMessage(string(params), secrets...),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write deliver audit", "action", action, "target_id", targetID, "error", err)
	}
}

type cachedImageEntry struct {
	path   string
	sha256 string
	size   int64
}

type cachingImagePuller struct {
	base     deliver.ImagePuller
	cacheDir string
	mu       sync.Mutex
	seq      int
	entries  map[string]cachedImageEntry
}

func (c *cachingImagePuller) PullToDockerTar(
	ctx context.Context,
	imageRef string,
	targetArch string,
	creds []deploy.RegistryCredential,
	destPath string,
) (string, int64, error) {
	key := targetArch + "\x00" + imageRef
	c.mu.Lock()
	ent, ok := c.entries[key]
	c.mu.Unlock()
	if ok {
		if err := linkOrCopyFile(ent.path, destPath); err != nil {
			return "", 0, err
		}
		return ent.sha256, ent.size, nil
	}

	if err := os.MkdirAll(c.cacheDir, 0o755); err != nil {
		return "", 0, err
	}
	c.mu.Lock()
	c.seq++
	cachePath := filepath.Join(c.cacheDir, fmt.Sprintf("img-%d.tar", c.seq))
	c.mu.Unlock()

	shaHex, size, err := c.base.PullToDockerTar(ctx, imageRef, targetArch, creds, cachePath)
	if err != nil {
		_ = os.Remove(cachePath)
		return "", 0, err
	}

	c.mu.Lock()
	c.entries[key] = cachedImageEntry{path: cachePath, sha256: shaHex, size: size}
	c.mu.Unlock()

	if err := linkOrCopyFile(cachePath, destPath); err != nil {
		return "", 0, err
	}
	return shaHex, size, nil
}

func linkOrCopyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return closeErr
	}
	return nil
}
