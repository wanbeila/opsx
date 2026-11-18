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

// Package deployment implements the control-plane deployment orchestration
// service: it persists deployment instances (one package bound to a set of
// target nodes) and rolls them out node by node in batches, tracking each
// node's release directory and running version. It builds the per-node step
// sequence through internal/deploy (systemd or compose), creates the task
// through internal/task with the package preflight, then polls the task to a
// terminal status to settle the node state. Batch rollout stops once a batch
// exceeds its max_failures tolerance, leaving the remaining nodes pending.
//
// The package deliberately does not import internal/api: the package loading,
// platform resolution and parameter merging helpers mirror the deploy API's
// pattern (internal/api/deploy.go) so the orchestration stays self-contained.
package deployment

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// DefaultPollInterval is how often Deploy re-reads a task's status while
// waiting for it to reach a terminal state. Tests override PollInterval with
// a millisecond value so they settle quickly.
const DefaultPollInterval = time.Second

// defaultPlatform is the fallback node platform used when a node has not
// reported facts (or reported no architecture), matching the deploy API.
const defaultPlatform = "linux/amd64"

// Service orchestrates deployment instances over the store and task service.
type Service struct {
	store    *store.Store
	tasks    *task.Service
	sessions task.SessionLookup
	log      *slog.Logger

	// PollInterval is the task-status polling cadence used by Deploy.
	PollInterval time.Duration
}

// NewService creates a deployment service. A nil logger falls back to
// slog.Default(). sessions is retained for node-session lookups used by the
// upgrade/rollback flows; Deploy itself dispatches through the task service.
func NewService(st *store.Store, tasks *task.Service, sessions task.SessionLookup, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:        st,
		tasks:        tasks,
		sessions:     sessions,
		log:          logger,
		PollInterval: DefaultPollInterval,
	}
}

// Create validates and persists a new deployment instance. Runtime must be
// systemd or compose and Targets must select at least one group or node. A
// duplicate name returns store.ErrDeploymentExists verbatim.
func (s *Service) Create(ctx context.Context, dep store.DeploymentRecord) error {
	if dep.Runtime != "systemd" && dep.Runtime != "compose" {
		return fmt.Errorf("deployment: runtime must be systemd or compose, got %q", dep.Runtime)
	}
	if strings.TrimSpace(dep.Name) == "" {
		return fmt.Errorf("deployment: name is required")
	}
	if strings.TrimSpace(dep.PackageID) == "" {
		return fmt.Errorf("deployment: package_id is required")
	}
	group, nodes, err := parseTargets(dep.Targets)
	if err != nil {
		return err
	}
	if group == "" && len(nodes) == 0 {
		return fmt.Errorf("deployment: targets must specify a group or nodes")
	}
	return s.store.CreateDeployment(ctx, dep)
}

// Get returns the deployment with the given id, or store.ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (store.DeploymentRecord, error) {
	return s.store.GetDeployment(ctx, id)
}

// List returns all deployments, newest first.
func (s *Service) List(ctx context.Context) ([]store.DeploymentRecord, error) {
	return s.store.ListDeployments(ctx)
}

// Delete removes the deployment and its per-node state.
func (s *Service) Delete(ctx context.Context, id string) error {
	return s.store.DeleteDeployment(ctx, id)
}

// Nodes returns the per-node rollout state of a deployment, ordered by node id.
func (s *Service) Nodes(ctx context.Context, depID string) ([]store.DeploymentNode, error) {
	return s.store.ListDeploymentNodes(ctx, depID)
}

// Deploy rolls out the deployment synchronously (the API layer runs it in a
// goroutine and answers 202). It expands the targets, loads the package, then
// processes nodes in rollout.batch-sized batches: each node builds its step
// sequence, creates a task with the package preflight and is polled to a
// terminal status, settling its DeploymentNode to running (with the package
// version) or failed. When a batch's failure count exceeds max_failures the
// remaining batches are skipped and those nodes stay pending. A non-nil error
// summarizes any failed nodes; a cancelled context aborts the rollout.
func (s *Service) Deploy(ctx context.Context, depID string) error {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return err
	}
	group, nodeIDs, err := parseTargets(rec.Targets)
	if err != nil {
		return err
	}
	targets, err := s.expandTargets(ctx, group, nodeIDs)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("deployment %s: no targets", rec.Name)
	}
	batch, maxFailures, err := parseRollout(rec.Rollout)
	if err != nil {
		return err
	}
	values, err := parseValues(rec.Values)
	if err != nil {
		return err
	}
	dp, err := s.loadPackage(ctx, rec.PackageID, rec.Runtime)
	if err != nil {
		return err
	}

	// Seed every target as pending so nodes skipped by an early stop keep a
	// pending record rather than being absent.
	for _, nodeID := range targets {
		if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusPending, "", ""); err != nil {
			return err
		}
	}

	s.log.Info("deployment: rollout start", "deployment", rec.Name, "runtime", rec.Runtime,
		"nodes", len(targets), "batch", batch, "max_failures", maxFailures)

	failedTotal := 0
	stopped := false
	for i := 0; i < len(targets); i += batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := i + batch
		if end > len(targets) {
			end = len(targets)
		}
		batchFailures := 0
		for _, nodeID := range targets[i:end] {
			if err := s.deployNode(ctx, rec, dp, nodeID, values); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				batchFailures++
				failedTotal++
				s.log.Warn("deployment: node failed", "deployment", rec.Name, "node_id", nodeID, "err", err)
				continue
			}
			s.log.Info("deployment: node running", "deployment", rec.Name, "node_id", nodeID,
				"version", dp.pkg.Metadata.Version)
		}
		if batchFailures > maxFailures {
			stopped = true
			s.log.Warn("deployment: batch failure threshold exceeded, stopping rollout",
				"deployment", rec.Name, "batch_failures", batchFailures, "max_failures", maxFailures)
			break
		}
	}

	if failedTotal > 0 {
		suffix := ""
		if stopped {
			suffix = "; rollout stopped early, remaining nodes left pending"
		}
		return fmt.Errorf("deployment %s: %d node(s) failed%s", rec.Name, failedTotal, suffix)
	}
	s.log.Info("deployment: rollout complete", "deployment", rec.Name, "nodes", len(targets))
	return nil
}

// deployNode builds and runs the deployment task of one node, settling its
// DeploymentNode state. It returns nil when the node reaches running, or an
// error describing the failure (unsupported platform, build error, preflight
// failure, or a non-succeeded terminal task status).
func (s *Service) deployNode(ctx context.Context, rec store.DeploymentRecord, dp *deployPackage, nodeID string, values map[string]any) error {
	layout := deploy.NewLayout(dp.pkg, rec.Name)

	platform, fallback := s.nodePlatform(ctx, nodeID)
	if fallback {
		s.log.Warn("deployment: node platform unknown, using fallback", "node_id", nodeID, "platform", platform)
	}
	if !slices.Contains(dp.pkg.Platforms, platform) {
		if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", ""); err != nil {
			return err
		}
		return fmt.Errorf("package %s does not support platform %s", dp.pkg.ID(), platform)
	}

	arch := platformArch(platform)
	params := mergeParams(dp.pkg, arch, values)
	opts := deploy.BuildOptions{Arch: arch, Params: params, Instance: rec.Name}
	var steps []*agentv1.Step
	var err error
	switch rec.Runtime {
	case "compose":
		steps, _, err = deploy.BuildComposeSteps(dp.pkg, dp.lock, dp.templates, opts)
	default:
		steps, _, err = deploy.BuildSystemdSteps(dp.pkg, dp.lock, dp.templates, opts)
	}
	if err != nil {
		if uerr := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", ""); uerr != nil {
			return uerr
		}
		return err
	}

	if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusDeploying, "", layout.Release); err != nil {
		return err
	}

	ctxData := renderContext(dp.pkg, arch, params, rec.Name)
	t, err := s.tasks.CreateWithPreflight(ctx, nodeID, rec.Name, steps, dp.preflight, ctxData)
	if err != nil {
		// A failed preflight still creates a failed task; a lock conflict does
		// not. Either way the node is failed.
		if uerr := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", layout.Release); uerr != nil {
			return uerr
		}
		return err
	}

	final, err := s.waitForTask(ctx, t.ID)
	if err != nil {
		return err
	}
	if final.Status == store.TaskStatusSucceeded {
		return s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusRunning, dp.pkg.Metadata.Version, layout.Release)
	}
	if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", layout.Release); err != nil {
		return err
	}
	return fmt.Errorf("task %s ended with status %s", t.ID, final.Status)
}

// waitForTask polls the task until it reaches a terminal status, returning
// immediately on context cancellation.
func (s *Service) waitForTask(ctx context.Context, taskID string) (store.Task, error) {
	interval := s.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		t, err := s.store.GetTask(ctx, taskID)
		if err != nil {
			return store.Task{}, err
		}
		switch t.Status {
		case store.TaskStatusSucceeded, store.TaskStatusFailed, store.TaskStatusCancelled:
			return t, nil
		}
		select {
		case <-ctx.Done():
			return store.Task{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// setNode upserts one node's rollout state with a fresh timestamp.
func (s *Service) setNode(ctx context.Context, depID, nodeID, status, version, releaseDir string) error {
	return s.store.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:   depID,
		NodeID:         nodeID,
		Status:         status,
		CurrentVersion: version,
		ReleaseDir:     releaseDir,
		UpdatedAt:      time.Now(),
	})
}

// expandTargets resolves the group or explicit node ids into an ordered node
// id list. A group selects every node whose Group matches; explicit ids are
// kept in order with blanks trimmed.
func (s *Service) expandTargets(ctx context.Context, group string, nodeIDs []string) ([]string, error) {
	if group != "" {
		nodes, err := s.store.ListNodes(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0)
		for i := range nodes {
			if nodes[i].Group == group {
				out = append(out, nodes[i].ID)
			}
		}
		return out, nil
	}
	out := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out, nil
}

// deployPackage holds the parsed deploy inputs of one package: its manifest,
// lock, template contents and normalized preflight items.
type deployPackage struct {
	pkg       *pkgformat.Package
	lock      *pkgformat.Lock
	templates map[string]string
	preflight []pkgformat.PreflightItem
}

// loadPackage reads and parses the package record for deployment, verifying
// it declares the requested runtime. It mirrors the deploy API's
// loadDeployPackage (internal/api/deploy.go) without importing that package.
func (s *Service) loadPackage(ctx context.Context, packageID, runtime string) (*deployPackage, error) {
	rec, err := s.store.GetPackage(ctx, packageID)
	if err != nil {
		return nil, fmt.Errorf("deployment: get package %s: %w", packageID, err)
	}
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return nil, fmt.Errorf("deployment: parse manifest of %s: %w", packageID, err)
	}
	lock, err := pkgformat.ParseLock(rec.Lock)
	if err != nil {
		return nil, fmt.Errorf("deployment: parse lock of %s: %w", packageID, err)
	}
	if _, ok := pkg.Runtimes[runtime]; !ok {
		return nil, fmt.Errorf("deployment: package %s has no %s runtime", packageID, runtime)
	}
	templates, err := packageTemplates(rec)
	if err != nil {
		return nil, err
	}
	preflight, err := pkgformat.ParsePreflight(pkg.Preflight)
	if err != nil {
		return nil, fmt.Errorf("deployment: invalid preflight of %s: %w", packageID, err)
	}
	return &deployPackage{pkg: pkg, lock: lock, templates: templates, preflight: preflight}, nil
}

// packageTemplates resolves the template contents of a package record:
// built-in packages use the control-plane embedded templates, imported
// packages use the JSON map stored at import time.
func packageTemplates(rec store.PackageRecord) (map[string]string, error) {
	if rec.Trust == builtin.TrustBuiltin {
		if rec.ID == builtin.DockerPackageID {
			return builtin.DockerTemplates(), nil
		}
		return map[string]string{}, nil
	}
	templates := make(map[string]string)
	if len(rec.Templates) > 0 {
		if err := json.Unmarshal(rec.Templates, &templates); err != nil {
			return nil, fmt.Errorf("deployment: parse stored templates of %s: %w", rec.ID, err)
		}
	}
	return templates, nil
}

// nodePlatform resolves the node's os/arch platform from its latest facts
// blob, falling back to linux/amd64 when facts are missing or incomplete.
// fallback reports whether the default was used.
func (s *Service) nodePlatform(ctx context.Context, nodeID string) (platform string, fallback bool) {
	blob, err := s.store.GetFacts(ctx, nodeID)
	if err != nil {
		return defaultPlatform, true
	}
	var f agentv1.Facts
	if err := proto.Unmarshal(blob, &f); err != nil {
		s.log.Warn("deployment: decode node facts", "node_id", nodeID, "err", err)
		return defaultPlatform, true
	}
	osName, arch := f.GetOs(), f.GetArch()
	if arch == "" {
		return defaultPlatform, true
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

// mergeParams overlays the deployment values on the package's schema defaults
// for the target architecture.
func mergeParams(pkg *pkgformat.Package, arch string, values map[string]any) map[string]any {
	merged := render.NewValidateContext(pkg, arch).Params
	for k, v := range values {
		merged[k] = v
	}
	return merged
}

// renderContext builds the template context shared by step building and
// preflight rendering: merged params plus the instance layout of the
// deployment name.
func renderContext(pkg *pkgformat.Package, arch string, params map[string]any, instance string) render.ValidateContext {
	layout := deploy.NewLayout(pkg, instance)
	ctx := render.NewValidateContext(pkg, arch)
	ctx.Params = params
	ctx.Instance = render.InstanceInfo{Name: layout.Instance, Release: layout.Release, Shared: layout.Shared, Current: layout.Current}
	return ctx
}

// parseTargets decodes the targets JSON selector ({"group":...} or
// {"nodes":[...]}).
func parseTargets(raw string) (group string, nodes []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil, fmt.Errorf("deployment: targets are required")
	}
	var t struct {
		Group string   `json:"group"`
		Nodes []string `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(raw), &t); err != nil {
		return "", nil, fmt.Errorf("deployment: parse targets: %w", err)
	}
	return strings.TrimSpace(t.Group), t.Nodes, nil
}

// parseRollout decodes the rollout JSON ({"batch":N,"max_failures":M}),
// defaulting batch to 1 and max_failures to 0. A non-positive batch is
// normalized to 1.
func parseRollout(raw string) (batch, maxFailures int, err error) {
	if strings.TrimSpace(raw) == "" {
		return 1, 0, nil
	}
	var r struct {
		Batch       int `json:"batch"`
		MaxFailures int `json:"max_failures"`
	}
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return 0, 0, fmt.Errorf("deployment: parse rollout: %w", err)
	}
	if r.Batch <= 0 {
		r.Batch = 1
	}
	return r.Batch, r.MaxFailures, nil
}

// parseValues decodes the values JSON into a template parameter map; an empty
// string yields an empty map.
func parseValues(raw string) (map[string]any, error) {
	values := make(map[string]any)
	if strings.TrimSpace(raw) == "" {
		return values, nil
	}
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, fmt.Errorf("deployment: parse values: %w", err)
	}
	return values, nil
}
