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
// Upgrade reuses the same flow per node and, on failure, applies the new
// package's rollback strategy: switch (the default) automatically points
// the current symlink back at the previous release and restarts the
// service; restore_required/none stop for manual handling. Rollback
// performs that switch manually for nodes that remember a previous
// release. Preview projects the same build into a dry-run plan (steps,
// rendered files, changes, preflight) without dispatching anything.
//
// The package deliberately does not import internal/api: the package loading,
// platform resolution and parameter merging helpers mirror the deploy API's
// pattern (internal/api/deploy.go) so the orchestration stays self-contained.
package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/metrics"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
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
	scrape   *metrics.Sync

	// secrets, cfg and ext back binding resolution (resolveContext): site-
	// and instance-level secret injection, referenced config groups and
	// external-service / running-instance dependency outputs. They may be
	// nil; resolveContext only touches the service a package actually needs
	// (secret params, uses, requires) and fails closed when it is missing.
	secrets *sitesecret.Service
	cfg     *config.Service
	ext     *external.Service

	// gw backs the gateway route conflict precheck (spec 03 section 12,
	// D-32). It is injected via SetGateway after construction; nil keeps
	// the legacy behavior of skipping the route precheck entirely.
	gw *gateway.Service

	// PollInterval is the task-status polling cadence used by Deploy.
	PollInterval time.Duration

	// changeGate, when set, rejects Deploy/Upgrade/Rollback. Nil keeps
	// the previous behavior so existing callers and tests are unchanged.
	changeGate func(context.Context) error

	// allowOnlinePull enables online docker.pull / docker.install fallback
	// and automatic docker_ready preflight for compose deployments.
	allowOnlinePull bool
	masterKey       seal.Key
}

// SetOnlinePull configures online image pull (using configured external
// container registries decrypted with key) and automatic docker_ready
// preflight checks on compose deployments.
func (s *Service) SetOnlinePull(enabled bool, key seal.Key) {
	s.allowOnlinePull = enabled
	s.masterKey = key
}

func (s *Service) loadRegistries(ctx context.Context, redact bool) ([]deploy.RegistryCredential, []string) {
	if !s.allowOnlinePull || s.store == nil {
		return nil, nil
	}
	rows, err := s.store.ListContainerRegistries(ctx)
	if err != nil || len(rows) == 0 {
		return nil, nil
	}
	creds := make([]deploy.RegistryCredential, 0, len(rows))
	secrets := make([]string, 0, len(rows))
	for _, r := range rows {
		c := deploy.RegistryCredential{
			Server:   r.Server,
			Prefix:   r.Prefix,
			Username: r.Username,
		}
		if len(r.SecretSealed) > 0 {
			if redact {
				c.Password = "***"
			} else if s.masterKey != (seal.Key{}) {
				if plain, err := seal.Open(s.masterKey, r.SecretSealed, []byte("container-registry:"+r.ID)); err == nil && len(plain) > 0 {
					c.Password = string(plain)
					secrets = append(secrets, c.Password)
				}
			}
		}
		creds = append(creds, c)
	}
	return creds, secrets
}

func (s *Service) preflightForRuntime(declared []pkgformat.PreflightItem, runtime string) []pkgformat.PreflightItem {
	if !s.allowOnlinePull || runtime != "compose" {
		return declared
	}
	for _, it := range declared {
		if it.Type == "docker_ready" {
			return declared
		}
	}
	out := make([]pkgformat.PreflightItem, 0, len(declared)+1)
	out = append(out, declared...)
	out = append(out, pkgformat.PreflightItem{Type: "docker_ready", Args: json.RawMessage(`{}`)})
	return out
}

// SetGateway injects the gateway route service used by the deploy/upgrade
// route conflict precheck. Passing nil disables the precheck (legacy
// behavior). It is a setter rather than a NewService parameter so existing
// call sites keep compiling while the wiring lands.
func (s *Service) SetGateway(gw *gateway.Service) {
	s.gw = gw
}

// SetChangeGate installs the change-window and freeze check. A nil gate
// disables it.
func (s *Service) SetChangeGate(gate func(context.Context) error) {
	s.changeGate = gate
}

func (s *Service) enforceChange(ctx context.Context) error {
	if s.changeGate == nil {
		return nil
	}
	return s.changeGate(ctx)
}

// bindEnvironment attaches the deployment's environment so the change
// gate can prefer that environment's window and freeze. A missing
// deployment leaves ctx unchanged; the gate still runs, and the caller
// reports the missing record afterward.
func (s *Service) bindEnvironment(ctx context.Context, depID string) context.Context {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil || strings.TrimSpace(rec.Environment) == "" {
		return ctx
	}
	return change.WithEnvironment(ctx, rec.Environment)
}

// CheckChange runs the change-window and freeze gate. A nil gate allows
// the change. The API calls this before answering 202 so a freeze or a
// closed window is a 403 rather than a logged failure after the fact.
func (s *Service) CheckChange(ctx context.Context) error {
	return s.enforceChange(ctx)
}

// NewService creates a deployment service. A nil logger falls back to
// slog.Default(). sessions is retained for node-session lookups; the
// deploy/upgrade/rollback flows dispatch through the task service. secrets,
// cfg and ext enable binding resolution; passing nil keeps the legacy
// behavior for packages that declare no secret params, uses or requires.
func NewService(st *store.Store, tasks *task.Service, sessions task.SessionLookup, secrets *sitesecret.Service, cfg *config.Service, ext *external.Service, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:        st,
		tasks:        tasks,
		sessions:     sessions,
		secrets:      secrets,
		cfg:          cfg,
		ext:          ext,
		log:          logger,
		scrape:       metrics.NewSync(st, sessions, logger),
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
// Secret parameter values in Values are masked (write-only, spec 03 §5).
func (s *Service) Get(ctx context.Context, id string) (store.DeploymentRecord, error) {
	rec, err := s.store.GetDeployment(ctx, id)
	if err != nil {
		return store.DeploymentRecord{}, err
	}
	return s.MaskSecrets(ctx, rec), nil
}

// List returns all deployments, newest first, with secret parameter values
// masked (write-only, spec 03 §5).
func (s *Service) List(ctx context.Context) ([]store.DeploymentRecord, error) {
	records, err := s.store.ListDeployments(ctx)
	if err != nil {
		return nil, err
	}
	for i := range records {
		records[i] = s.MaskSecrets(ctx, records[i])
	}
	return records, nil
}

// Delete removes the deployment and its per-node state, then tells each
// former target node to drop this deployment's scrape targets.
func (s *Service) Delete(ctx context.Context, id string) error {
	nodes, err := s.store.ListDeploymentNodes(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteDeployment(ctx, id); err != nil {
		return err
	}
	for _, n := range nodes {
		_ = s.PushScrapeTargets(ctx, n.NodeID)
	}
	return nil
}

// PushScrapeTargets sends the node's stored scrape targets. Offline nodes
// and RPC failures are logged inside the sync and do not fail the caller.
func (s *Service) PushScrapeTargets(ctx context.Context, nodeID string) error {
	return s.scrape.Push(ctx, nodeID)
}

// recordScrapeTargets renders the package metrics block and replaces the
// node's stored targets, then pushes them. A bad port or a failed push is
// logged and does not change the node status.
func (s *Service) recordScrapeTargets(ctx context.Context, rec store.DeploymentRecord, pkg *pkgformat.Package, nodeID string, rctx render.ValidateContext) {
	targets := make([]store.ScrapeTarget, 0, len(pkg.Metrics))
	for i, m := range pkg.Metrics {
		port, err := render.Render(m.Port, rctx)
		if err != nil {
			s.log.Warn("deployment: render scrape port", "deployment", rec.Name, "err", err)
			continue
		}
		url, err := metrics.RenderScrapeURL(port, m.Path)
		if err != nil {
			s.log.Warn("deployment: scrape url", "deployment", rec.Name, "port", port, "err", err)
			continue
		}
		targets = append(targets, store.ScrapeTarget{
			ID:              fmt.Sprintf("%s/%s/%d", rec.ID, nodeID, i),
			DeploymentID:    rec.ID,
			NodeID:          nodeID,
			Job:             metrics.ScrapeJob(pkg.Metadata.Name, m.Companion),
			Instance:        rec.Name,
			Version:         pkg.Metadata.Version,
			URL:             url,
			IntervalSeconds: 15,
		})
	}
	if err := s.store.ReplaceScrapeTargets(ctx, rec.ID, nodeID, targets); err != nil {
		s.log.Warn("deployment: store scrape targets", "deployment", rec.Name, "node", nodeID, "err", err)
		return
	}
	_ = s.PushScrapeTargets(ctx, nodeID)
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
	ctx = s.bindEnvironment(ctx, depID)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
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

// nodeBuild holds the per-node inputs of one release task: the instance
// layout, the built step sequence, the fully resolved template context
// shared with the package preflight, the secret plaintexts used while
// rendering (registered with the task for log masking), and the gateway
// route precheck's nested-overlap warnings (recorded as task events once
// the task exists).
type nodeBuild struct {
	layout        deploy.Layout
	steps         []*agentv1.Step
	ctxData       render.ValidateContext
	secrets       []string
	routeWarnings []string
}

// buildNode resolves the node platform and the full rendering context
// (secret params, config groups, dependency outputs and needs), checks the
// health of bound external services and the gateway route conflicts, then
// builds the step sequence for the deployment's runtime against that
// context. It is shared by Deploy and Upgrade; it settles no node state. A
// resolution, dependency-health or route-conflict failure returns an error
// so the caller marks the node failed without dispatching anything.
func (s *Service) buildNode(ctx context.Context, rec store.DeploymentRecord, dp *deployPackage, nodeID string, values map[string]any) (*nodeBuild, error) {
	layout := deploy.NewLayout(dp.pkg, rec.Name)

	platform, fallback := s.nodePlatform(ctx, nodeID)
	if fallback {
		s.log.Warn("deployment: node platform unknown, using fallback", "node_id", nodeID, "platform", platform)
	}
	if !slices.Contains(dp.pkg.Platforms, platform) {
		return nil, fmt.Errorf("package %s does not support platform %s", dp.pkg.ID(), platform)
	}

	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	rctx, secrets, err := s.resolveContext(ctx, rec, node, dp.pkg)
	if err != nil {
		return nil, err
	}
	if err := s.checkDependencyHealth(ctx, rec, dp.pkg); err != nil {
		return nil, err
	}
	routeWarnings, err := s.checkRouteConflicts(ctx, rec, dp.pkg, rctx)
	if err != nil {
		return nil, err
	}

	regCreds, regSecrets := s.loadRegistries(ctx, false)
	secrets = append(secrets, regSecrets...)
	opts := deploy.BuildOptions{
		Arch:            rctx.Arch,
		Instance:        rec.Name,
		Context:         &rctx,
		AllowOnlinePull: s.allowOnlinePull,
		Registries:      regCreds,
	}
	var steps []*agentv1.Step
	switch rec.Runtime {
	case "compose":
		steps, _, err = deploy.BuildComposeSteps(dp.pkg, dp.lock, dp.templates, opts)
	default:
		steps, _, err = deploy.BuildSystemdSteps(dp.pkg, dp.lock, dp.templates, opts)
	}
	if err != nil {
		return nil, err
	}
	if _, err := applyPatches(ctx, s.store, rec.ID, steps, layout); err != nil {
		return nil, err
	}
	if err := recordExpectedFiles(ctx, s.store, rec.ID, nodeID, steps, layout); err != nil {
		return nil, err
	}
	return &nodeBuild{layout: layout, steps: steps, ctxData: rctx, secrets: secrets, routeWarnings: routeWarnings}, nil
}

// checkDependencyHealth revalidates the connectivity of every bound
// external service before a release is dispatched. A service that fails
// its probe (unreachable, or a postgres database/privilege check failure)
// rejects the build so the node is marked failed without dispatching.
// Deployment targets are not probed here — resolveContext already requires
// a running node for them. Packages without requires, or a nil external
// service, skip the check.
func (s *Service) checkDependencyHealth(ctx context.Context, rec store.DeploymentRecord, pkg *pkgformat.Package) error {
	if s.ext == nil || len(pkg.Requires) == 0 {
		return nil
	}
	bind, err := parseBind(rec.Bind)
	if err != nil {
		return fmt.Errorf("deployment %s: %w", rec.Name, err)
	}
	for _, name := range sortedMapKeys(pkg.Requires) {
		target := strings.TrimSpace(bind[name])
		if target == "" {
			continue
		}
		if _, err := s.ext.Get(ctx, target); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue // a deployment target, validated by resolveContext
			}
			return fmt.Errorf("deployment %s: dependency %q (target %q): %w", rec.Name, name, target, err)
		}
		res, err := s.ext.Check(ctx, target)
		if err != nil {
			return fmt.Errorf("deployment %s: dependency %q health check (external %q): %w", rec.Name, name, target, err)
		}
		if !res.Reachable {
			reason := res.Error
			if reason == "" {
				reason = "unreachable"
			}
			return fmt.Errorf("deployment %s: dependency %q (external %q) unhealthy: %s", rec.Name, name, target, reason)
		}
	}
	return nil
}

// checkRouteConflicts runs the gateway route precheck (spec 03 section 12,
// D-32) before a release is dispatched: this deployment's package routes
// (ports rendered against the resolved context) are checked against every
// other running deployment's package routes and the registered custom
// routes. A non-nested (identical path) conflict involving this deployment
// rejects the build so the node fails without dispatching; prefix nesting
// only warns — the returned messages are recorded as task events by the
// caller. A nil gateway service or a package without gateway routes skips
// the check (legacy behavior).
func (s *Service) checkRouteConflicts(ctx context.Context, rec store.DeploymentRecord, pkg *pkgformat.Package, rctx render.ValidateContext) ([]string, error) {
	if s.gw == nil || pkg.Gateway == nil || len(pkg.Gateway.Routes) == 0 {
		return nil, nil
	}
	mine := make([]pkgformat.RouteEntry, 0, len(pkg.Gateway.Routes))
	for _, route := range pkg.Gateway.Routes {
		if _, err := render.Render(route.Port, rctx); err != nil {
			return nil, fmt.Errorf("deployment %s: gateway route %q port: %w", rec.Name, route.Path, err)
		}
		mine = append(mine, pkgformat.RouteEntry{Path: route.Path, Source: rec.Name})
	}
	others, err := s.otherDeploymentRoutes(ctx, rec.ID)
	if err != nil {
		return nil, err
	}
	custom, err := s.gw.Entries(ctx)
	if err != nil {
		return nil, fmt.Errorf("deployment %s: gateway routes: %w", rec.Name, err)
	}
	entries := make([]pkgformat.RouteEntry, 0, len(mine)+len(others)+len(custom))
	entries = append(entries, mine...)
	entries = append(entries, others...)
	entries = append(entries, custom...)

	var warnings, blocking []string
	for _, c := range pkgformat.CheckRouteConflicts(entries) {
		if c.A != rec.Name && c.B != rec.Name {
			continue // an overlap between other components does not block this deployment
		}
		if c.Nested {
			s.log.Warn("deployment: gateway route nested overlap, operator confirmation required",
				"deployment", rec.Name, "a", c.A, "b", c.B)
			warnings = append(warnings, fmt.Sprintf("gateway route nesting: %q and %q overlap, operator confirmation required", c.A, c.B))
			continue
		}
		blocking = append(blocking, fmt.Sprintf("%q and %q", c.A, c.B))
	}
	if len(blocking) > 0 {
		return nil, fmt.Errorf("deployment %s: gateway route conflict (identical path): %s", rec.Name, strings.Join(blocking, "; "))
	}
	return warnings, nil
}

// otherDeploymentRoutes collects the gateway routes of every other running
// deployment site-wide (the gateway serves the whole site, not one node).
// Each provider's port templates render against its own defaults overlaid
// with its deployment values; a deployment contributes its routes once
// regardless of how many nodes run it. A provider whose package cannot be
// loaded or rendered rejects the check (fail closed, matching binding
// resolution) rather than silently ignoring unknown routes.
func (s *Service) otherDeploymentRoutes(ctx context.Context, excludeID string) ([]pkgformat.RouteEntry, error) {
	deployments, err := s.store.ListDeployments(ctx)
	if err != nil {
		return nil, err
	}
	var entries []pkgformat.RouteEntry
	for _, dep := range deployments {
		if dep.ID == excludeID {
			continue // this deployment's own routes are collected separately
		}
		running, err := s.runningNodes(ctx, dep.ID)
		if err != nil {
			return nil, err
		}
		if len(running) == 0 {
			continue
		}
		dp, err := s.loadPackage(ctx, dep.PackageID, dep.Runtime)
		if err != nil {
			return nil, fmt.Errorf("gateway route precheck: %w", err)
		}
		if dp.pkg.Gateway == nil {
			continue
		}
		pctx, err := s.providerContext(ctx, dep, dp, running[0].NodeID)
		if err != nil {
			return nil, fmt.Errorf("gateway route precheck: deployment %s: %w", dep.Name, err)
		}
		for _, route := range dp.pkg.Gateway.Routes {
			if _, err := render.Render(route.Port, pctx); err != nil {
				return nil, fmt.Errorf("gateway route precheck: deployment %s route %q port: %w", dep.Name, route.Path, err)
			}
			entries = append(entries, pkgformat.RouteEntry{Path: route.Path, Source: dep.Name})
		}
	}
	return entries, nil
}

// recordRouteWarnings attaches the route precheck's nested-overlap
// warnings to the created task as one non-status-driving warning event.
// Seq 0 precedes the agent's events (which start at seq 1) and cannot
// collide with them; a write failure only logs, it never fails the deploy.
func (s *Service) recordRouteWarnings(nodeID, taskID string, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	ev := &agentv1.TaskEvent{
		TaskId:    taskID,
		Seq:       0,
		Type:      "warning",
		Timestamp: time.Now().UnixMilli(),
		Message:   strings.Join(warnings, "; "),
	}
	if err := s.tasks.IngestEvents(nodeID, []*agentv1.TaskEvent{ev}); err != nil {
		s.log.Warn("deployment: record route warning event", "task_id", taskID, "err", err)
	}
}

// deployNode builds and runs the deployment task of one node, settling its
// DeploymentNode state. It returns nil when the node reaches running, or an
// error describing the failure (unsupported platform, build error, preflight
// failure, or a non-succeeded terminal task status).
func (s *Service) deployNode(ctx context.Context, rec store.DeploymentRecord, dp *deployPackage, nodeID string, values map[string]any) error {
	nb, err := s.buildNode(ctx, rec, dp, nodeID, values)
	if err != nil {
		if uerr := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", ""); uerr != nil {
			return uerr
		}
		return err
	}

	if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusDeploying, "", nb.layout.Release); err != nil {
		return err
	}

	t, err := s.tasks.CreateWithPreflightSecrets(ctx, nodeID, rec.Name, nb.steps, s.preflightForRuntime(dp.preflight, rec.Runtime), nb.ctxData, nb.secrets)
	if err != nil {
		// A failed preflight still creates a failed task; a lock conflict does
		// not. Either way the node is failed.
		if uerr := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusFailed, "", nb.layout.Release); uerr != nil {
			return uerr
		}
		return err
	}
	s.recordRouteWarnings(nodeID, t.ID, nb.routeWarnings)

	final, err := s.waitForTask(ctx, t.ID)
	if err != nil {
		return err
	}
	if final.Status == store.TaskStatusSucceeded {
		if err := s.setNode(ctx, rec.ID, nodeID, store.DeploymentNodeStatusRunning, dp.pkg.Metadata.Version, nb.layout.Release); err != nil {
			return err
		}
		s.recordScrapeTargets(ctx, rec, dp.pkg, nodeID, nb.ctxData)
		return nil
	}
	next := store.DeploymentNodeStatusFailed
	if final.Status == store.TaskStatusUnknown {
		next = store.DeploymentNodeStatusUnknown
	}
	if err := s.setNode(ctx, rec.ID, nodeID, next, "", nb.layout.Release); err != nil {
		return err
	}
	return fmt.Errorf("task %s ended with status %s", t.ID, final.Status)
}

// Upgrade rolls out a new package version to the deployment's targets in
// rollout.batch-sized batches, reusing the Deploy single-node flow. Each
// node must already run a release: its current version/release directory
// become the previous ones. On success the node runs the new version with
// the old one remembered for rollback, and the deployment record is
// rebound to the new package. On task failure the new package's
// upgrade.rollback strategy decides: "" or switch auto-rolls the node back
// to its previous release (status rolled_back), restore_required/none
// stop and mark the node failed for manual handling. Failures before any
// task dispatch (platform/build/preflight) leave the node on its old
// release and mark it failed without a rollback — nothing changed on the
// node. A batch exceeding max_failures stops the remaining batches; nodes
// left untouched keep their old state. A non-nil error summarizes nodes
// that did not reach the new version (rolled_back included).
func (s *Service) Upgrade(ctx context.Context, depID, newPackageID string) error {
	ctx = s.bindEnvironment(ctx, depID)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return err
	}
	prev, prevErr := s.store.GetMaintenance(ctx, "deployment", depID)
	if prevErr != nil && !errors.Is(prevErr, store.ErrNotFound) {
		return prevErr
	}
	had := prevErr == nil
	until := time.Now().Add(time.Hour)
	reason := "upgrade"
	if had && prev.Until.After(until) {
		until = prev.Until
		reason = prev.Reason
	}
	if err := s.store.UpsertMaintenance(ctx, store.Maintenance{
		TargetType: "deployment", TargetID: depID, Until: until, Reason: reason,
	}); err != nil {
		return err
	}
	defer func() {
		bg := context.WithoutCancel(ctx)
		if had {
			_ = s.store.UpsertMaintenance(bg, prev)
			return
		}
		_ = s.store.ClearMaintenance(bg, "deployment", depID)
	}()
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
	newDP, err := s.loadPackage(ctx, newPackageID, rec.Runtime)
	if err != nil {
		return err
	}
	// The pre-upgrade package backs the automatic rollback. A missing or
	// broken old package disables auto rollback (affected nodes then
	// fail), but does not block the upgrade itself.
	oldDP, oldErr := s.loadPackage(ctx, rec.PackageID, rec.Runtime)
	if oldErr != nil {
		s.log.Warn("deployment: old package unavailable, auto rollback disabled",
			"deployment", rec.Name, "package_id", rec.PackageID, "err", oldErr)
		oldDP = nil
	}

	s.log.Info("deployment: upgrade start", "deployment", rec.Name, "runtime", rec.Runtime,
		"package_id", newPackageID, "nodes", len(targets), "batch", batch, "max_failures", maxFailures)

	failedTotal := 0
	stopped := false
	upgraded := false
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
			if err := s.upgradeNode(ctx, rec, newDP, oldDP, nodeID, values); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				batchFailures++
				failedTotal++
				s.log.Warn("deployment: node upgrade failed", "deployment", rec.Name, "node_id", nodeID, "err", err)
				continue
			}
			upgraded = true
			s.log.Info("deployment: node upgraded", "deployment", rec.Name, "node_id", nodeID,
				"version", newDP.pkg.Metadata.Version)
		}
		if batchFailures > maxFailures {
			stopped = true
			s.log.Warn("deployment: batch failure threshold exceeded, stopping upgrade",
				"deployment", rec.Name, "batch_failures", batchFailures, "max_failures", maxFailures)
			break
		}
	}

	if upgraded {
		if err := s.store.UpdateDeploymentPackage(ctx, rec.ID, newPackageID); err != nil {
			return err
		}
	}
	if failedTotal > 0 {
		suffix := ""
		if stopped {
			suffix = "; upgrade stopped early, remaining nodes keep their current version"
		}
		return fmt.Errorf("deployment %s: %d node(s) failed to upgrade%s", rec.Name, failedTotal, suffix)
	}
	s.log.Info("deployment: upgrade complete", "deployment", rec.Name, "nodes", len(targets))
	return nil
}

// upgradeNode runs the new release on one node and settles its state,
// applying the rollback policy on task failure. It returns nil only when
// the node reaches running on the new version.
func (s *Service) upgradeNode(ctx context.Context, rec store.DeploymentRecord, newDP, oldDP *deployPackage, nodeID string, values map[string]any) error {
	prev, err := s.store.GetDeploymentNode(ctx, rec.ID, nodeID)
	if err != nil || prev.CurrentVersion == "" || prev.ReleaseDir == "" {
		if uerr := s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusFailed,
		}); uerr != nil {
			return uerr
		}
		return fmt.Errorf("node %s has no deployed release to upgrade", nodeID)
	}
	prevVersion, prevRelease := prev.CurrentVersion, prev.ReleaseDir

	// settleUndispatched marks the node failed while keeping its old
	// release: nothing ran on the node, so no rollback is needed.
	settleUndispatched := func() error {
		return s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusFailed,
			CurrentVersion: prevVersion, ReleaseDir: prevRelease,
			PreviousVersion: prev.PreviousVersion, PreviousReleaseDir: prev.PreviousReleaseDir,
		})
	}

	nb, err := s.buildNode(ctx, rec, newDP, nodeID, values)
	if err != nil {
		if uerr := settleUndispatched(); uerr != nil {
			return uerr
		}
		return err
	}

	if err := s.upsertNode(ctx, store.DeploymentNode{
		DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusDeploying,
		CurrentVersion: prevVersion, ReleaseDir: prevRelease,
	}); err != nil {
		return err
	}

	t, err := s.tasks.CreateWithPreflightSecrets(ctx, nodeID, rec.Name, nb.steps, s.preflightForRuntime(newDP.preflight, rec.Runtime), nb.ctxData, nb.secrets)
	if err != nil {
		// Preflight failed before dispatch: the node is untouched.
		if uerr := settleUndispatched(); uerr != nil {
			return uerr
		}
		return err
	}
	s.recordRouteWarnings(nodeID, t.ID, nb.routeWarnings)

	final, err := s.waitForTask(ctx, t.ID)
	if err != nil {
		return err
	}
	if final.Status == store.TaskStatusSucceeded {
		if err := s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusRunning,
			CurrentVersion: newDP.pkg.Metadata.Version, ReleaseDir: nb.layout.Release,
			PreviousVersion: prevVersion, PreviousReleaseDir: prevRelease,
		}); err != nil {
			_ = s.upsertNode(ctx, store.DeploymentNode{
				DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusUnknown,
				CurrentVersion: prevVersion, ReleaseDir: prevRelease,
				PreviousVersion: prev.PreviousVersion, PreviousReleaseDir: prev.PreviousReleaseDir,
			})
			return err
		}
		s.recordScrapeTargets(ctx, rec, newDP.pkg, nodeID, nb.ctxData)
		return nil
	}
	if final.Status == store.TaskStatusUnknown {
		if uerr := s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusUnknown,
			CurrentVersion: prevVersion, ReleaseDir: prevRelease,
			PreviousVersion: prev.PreviousVersion, PreviousReleaseDir: prev.PreviousReleaseDir,
		}); uerr != nil {
			return uerr
		}
		return fmt.Errorf("task %s ended with status %s", t.ID, final.Status)
	}
	return s.failUpgrade(ctx, rec, newDP, oldDP, nodeID, values, prevVersion, prevRelease, nb.layout.Release,
		fmt.Errorf("task %s ended with status %s", t.ID, final.Status))
}

// failUpgrade applies the new package's rollback policy after the upgrade
// task ran and failed: switch (or "") rolls the node back to its previous
// release automatically; restore_required/none stop for manual handling.
// The returned error always describes the upgrade failure.
func (s *Service) failUpgrade(ctx context.Context, rec store.DeploymentRecord, newDP, oldDP *deployPackage, nodeID string, values map[string]any, prevVersion, prevRelease, newRelease string, cause error) error {
	strategy := newDP.pkg.Upgrade.Rollback
	if strategy == "restore_required" || strategy == "none" || jobsDeclareRollbackBoundary(newDP.pkg.Jobs) {
		s.log.Warn("deployment: upgrade failed, manual intervention required",
			"deployment", rec.Name, "node_id", nodeID, "rollback", strategy, "err", cause)
		if uerr := s.markUpgradeFailed(ctx, rec.ID, nodeID, newDP.pkg.Metadata.Version, newRelease, prevVersion, prevRelease); uerr != nil {
			return uerr
		}
		return cause
	}

	// "" or switch: automatic rollback to the previous release.
	if oldDP == nil {
		if uerr := s.markUpgradeFailed(ctx, rec.ID, nodeID, newDP.pkg.Metadata.Version, newRelease, prevVersion, prevRelease); uerr != nil {
			return uerr
		}
		return fmt.Errorf("%w; auto rollback unavailable: pre-upgrade package not loadable", cause)
	}
	s.log.Info("deployment: upgrade failed, rolling back", "deployment", rec.Name, "node_id", nodeID,
		"previous_version", prevVersion, "err", cause)
	if rbErr := s.runRollbackTask(ctx, rec, oldDP, nodeID, values, prevRelease); rbErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Rollback failed too: record the attempted release and keep the
		// previous fields so a manual rollback can retry.
		if uerr := s.markUpgradeFailed(ctx, rec.ID, nodeID, newDP.pkg.Metadata.Version, newRelease, prevVersion, prevRelease); uerr != nil {
			return uerr
		}
		return fmt.Errorf("upgrade failed (%v); auto rollback failed: %w", cause, rbErr)
	}
	if uerr := s.upsertNode(ctx, store.DeploymentNode{
		DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusRolledBack,
		CurrentVersion: prevVersion, ReleaseDir: prevRelease,
	}); uerr != nil {
		_ = s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusUnknown,
			CurrentVersion: prevVersion, ReleaseDir: prevRelease,
		})
		return uerr
	}
	return fmt.Errorf("upgrade failed, rolled back to %s: %w", prevVersion, cause)
}

// markUpgradeFailed records a failed upgrade that left the node on the
// attempted new release, keeping the previous fields for manual recovery.
func (s *Service) markUpgradeFailed(ctx context.Context, depID, nodeID, newVersion, newRelease, prevVersion, prevRelease string) error {
	return s.upsertNode(ctx, store.DeploymentNode{
		DeploymentID: depID, NodeID: nodeID, Status: store.DeploymentNodeStatusFailed,
		CurrentVersion: newVersion, ReleaseDir: newRelease,
		PreviousVersion: prevVersion, PreviousReleaseDir: prevRelease,
	})
}

// runRollbackTask builds and runs the rollback task switching one node's
// current symlink back to previousRelease, restarting the service through
// it and waiting for readiness. dp is the package whose runtime identity
// (unit name / compose file) matches the previous release. It settles no
// node state; the caller records the outcome.
func (s *Service) runRollbackTask(ctx context.Context, rec store.DeploymentRecord, dp *deployPackage, nodeID string, values map[string]any, previousRelease string) error {
	platform, fallback := s.nodePlatform(ctx, nodeID)
	if fallback {
		s.log.Warn("deployment: node platform unknown, using fallback", "node_id", nodeID, "platform", platform)
	}
	arch := platformArch(platform)
	params := mergeParams(dp.pkg, arch, values)
	opts := deploy.BuildOptions{Arch: arch, Params: params, Instance: rec.Name}
	// Restrict the package view to the deployment runtime so
	// BuildRollbackSteps picks the matching restart path even when the
	// package declares both runtimes.
	rbPkg := *dp.pkg
	rbPkg.Runtimes = map[string]yaml.Node{rec.Runtime: dp.pkg.Runtimes[rec.Runtime]}
	steps, err := deploy.BuildRollbackSteps(&rbPkg, dp.lock, dp.templates, opts, previousRelease)
	if err != nil {
		return err
	}
	ctxData := renderContext(dp.pkg, arch, params, rec.Name)
	t, err := s.tasks.CreateWithPreflight(ctx, nodeID, rec.Name, steps, dp.preflight, ctxData)
	if err != nil {
		return err
	}
	final, err := s.waitForTask(ctx, t.ID)
	if err != nil {
		return err
	}
	if final.Status != store.TaskStatusSucceeded {
		return fmt.Errorf("rollback task %s ended with status %s", t.ID, final.Status)
	}
	return nil
}

// Rollback manually switches every target node back to its previous
// release (release.switch + restart + readiness), settling each node to
// rolled_back with the previous version/release promoted to current and
// the previous fields cleared. Nodes without a previous version/release
// are reported as errors and left untouched.
//
// P1 simplification: the rollback steps are built from the deployment's
// current package (record.PackageID), which supplies the unit name /
// compose file identity. This is correct while upgrades stay within one
// package name; cross-package rollback boundaries are deferred to P3.
func (s *Service) Rollback(ctx context.Context, depID string) error {
	ctx = s.bindEnvironment(ctx, depID)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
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
	values, err := parseValues(rec.Values)
	if err != nil {
		return err
	}
	dp, err := s.loadPackage(ctx, rec.PackageID, rec.Runtime)
	if err != nil {
		return err
	}

	s.log.Info("deployment: rollback start", "deployment", rec.Name, "nodes", len(targets),
		"package_id", rec.PackageID,
		"note", "P1 builds rollback steps from the current package; cross-package rollback is not supported")

	failedTotal := 0
	for _, nodeID := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := s.store.GetDeploymentNode(ctx, rec.ID, nodeID)
		if err != nil || n.PreviousVersion == "" || n.PreviousReleaseDir == "" {
			failedTotal++
			s.log.Warn("deployment: node has no previous version to roll back to",
				"deployment", rec.Name, "node_id", nodeID)
			continue
		}
		if err := s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusDeploying,
			CurrentVersion: n.CurrentVersion, ReleaseDir: n.ReleaseDir,
			PreviousVersion: n.PreviousVersion, PreviousReleaseDir: n.PreviousReleaseDir,
		}); err != nil {
			return err
		}
		if err := s.runRollbackTask(ctx, rec, dp, nodeID, values, n.PreviousReleaseDir); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failedTotal++
			s.log.Warn("deployment: node rollback failed", "deployment", rec.Name, "node_id", nodeID, "err", err)
			status := store.DeploymentNodeStatusFailed
			if strings.Contains(err.Error(), "status unknown") {
				status = store.DeploymentNodeStatusUnknown
			}
			// Keep current/previous so the rollback can be retried.
			if uerr := s.upsertNode(ctx, store.DeploymentNode{
				DeploymentID: rec.ID, NodeID: nodeID, Status: status,
				CurrentVersion: n.CurrentVersion, ReleaseDir: n.ReleaseDir,
				PreviousVersion: n.PreviousVersion, PreviousReleaseDir: n.PreviousReleaseDir,
			}); uerr != nil {
				return uerr
			}
			continue
		}
		if err := s.upsertNode(ctx, store.DeploymentNode{
			DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusRolledBack,
			CurrentVersion: n.PreviousVersion, ReleaseDir: n.PreviousReleaseDir,
		}); err != nil {
			_ = s.upsertNode(ctx, store.DeploymentNode{
				DeploymentID: rec.ID, NodeID: nodeID, Status: store.DeploymentNodeStatusUnknown,
				CurrentVersion: n.CurrentVersion, ReleaseDir: n.ReleaseDir,
				PreviousVersion: n.PreviousVersion, PreviousReleaseDir: n.PreviousReleaseDir,
			})
			return err
		}
		s.log.Info("deployment: node rolled back", "deployment", rec.Name, "node_id", nodeID,
			"version", n.PreviousVersion)
	}
	if failedTotal > 0 {
		return fmt.Errorf("deployment %s: %d node(s) could not roll back (no previous version or rollback failed)", rec.Name, failedTotal)
	}
	s.log.Info("deployment: rollback complete", "deployment", rec.Name, "nodes", len(targets))
	return nil
}

// StepSummary is the preview projection of one task step: its id, module
// and JSON args, without executing anything.
type StepSummary struct {
	ID     string
	Module string
	Args   json.RawMessage
}

// DeployPlan is the dry-run projection of deploying a package to a
// deployment's targets: the step sequence, every rendered file, the
// changes relative to the nodes' current version and the package
// preflight. Changes are described at version/file granularity (see
// Preview). OverwrittenDrift lists open drift paths this plan will
// replace; AppliedPatches lists accepted patches this plan keeps.
type DeployPlan struct {
	Steps            []StepSummary
	Files            []deploy.RenderedFile
	Changes          []string
	Preflight        []pkgformat.PreflightItem
	OverwrittenDrift []string
	AppliedPatches   []string
}

// Preview builds the deployment plan of packageID without dispatching
// anything. Steps are built for the first target node's platform
// (linux/amd64 when there are no nodes) and all templates are rendered.
// Changes compare against the first target node's current version: an
// absent version is a first deploy, a different one an upgrade — both
// list every rendered file as a new/changed candidate (plus compose
// image refs); the same version is a config-only change, skipping the
// artifact delivery steps (artifact.fetch/file.extract/docker.load).
// Preflight items come from the package declaration.
func (s *Service) Preview(ctx context.Context, depID, packageID string) (*DeployPlan, error) {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return nil, err
	}
	dp, err := s.loadPackage(ctx, packageID, rec.Runtime)
	if err != nil {
		return nil, err
	}
	group, nodeIDs, err := parseTargets(rec.Targets)
	if err != nil {
		return nil, err
	}
	targets, err := s.expandTargets(ctx, group, nodeIDs)
	if err != nil {
		return nil, err
	}
	platform := defaultPlatform
	if len(targets) > 0 {
		platform, _ = s.nodePlatform(ctx, targets[0])
	}
	arch := platformArch(platform)

	// Resolve the full rendering context (and the secret plaintexts used)
	// for the first target node so the preview renders real dependency /
	// config / secret values and can mask them. With no targets the legacy
	// defaults-only context is used (nothing to resolve or mask).
	var rctx render.ValidateContext
	var secrets []string
	if len(targets) > 0 {
		node, nerr := s.store.GetNode(ctx, targets[0])
		if nerr != nil {
			return nil, nerr
		}
		rctx, secrets, err = s.resolveContext(ctx, rec, node, dp.pkg)
		if err != nil {
			return nil, err
		}
	} else {
		values, verr := parseValues(rec.Values)
		if verr != nil {
			return nil, verr
		}
		rctx = renderContext(dp.pkg, arch, mergeParams(dp.pkg, arch, values), rec.Name)
	}
	regCreds, _ := s.loadRegistries(ctx, true)
	opts := deploy.BuildOptions{
		Arch:            arch,
		Instance:        rec.Name,
		Context:         &rctx,
		AllowOnlinePull: s.allowOnlinePull,
		Registries:      regCreds,
	}

	var steps []*agentv1.Step
	var files []deploy.RenderedFile
	switch rec.Runtime {
	case "compose":
		steps, files, err = deploy.BuildComposeSteps(dp.pkg, dp.lock, dp.templates, opts)
	default:
		steps, files, err = deploy.BuildSystemdSteps(dp.pkg, dp.lock, dp.templates, opts)
	}
	if err != nil {
		return nil, err
	}

	layout := deploy.NewLayout(dp.pkg, rec.Name)
	applied, err := applyPatches(ctx, s.store, rec.ID, steps, layout)
	if err != nil {
		return nil, err
	}
	syncRenderedFiles(files, steps)
	overwritten, err := overwrittenDriftForTargets(ctx, s.store, rec.ID, targets, steps, layout, applied)
	if err != nil {
		return nil, err
	}

	// Secret plaintexts never surface in a preview: mask every rendered
	// file's content (spec 03 section 5, spec 04 section 8).
	for i := range files {
		files[i].Content = maskSecretStrings(files[i].Content, secrets)
	}

	// Compare against the first target node's current version (the plan
	// is built for that node). P1 stores no file hashes, so same-version
	// previews are config-only and cross-version previews list every
	// rendered file as a candidate.
	currentVersion := ""
	if len(targets) > 0 {
		if n, nerr := s.store.GetDeploymentNode(ctx, rec.ID, targets[0]); nerr == nil {
			currentVersion = n.CurrentVersion
		}
	}
	version := dp.pkg.Metadata.Version
	configOnly := currentVersion != "" && currentVersion == version

	changes := make([]string, 0, len(files)+2)
	switch {
	case configOnly:
		changes = append(changes, fmt.Sprintf("仅配置变更（版本 %s 不变）", version))
	case currentVersion == "":
		changes = append(changes, "首次部署 "+version)
	default:
		changes = append(changes, "升级到 "+version)
	}
	if !configOnly && rec.Runtime == "compose" {
		rt, perr := pkgformat.ParseCompose(dp.pkg.Runtimes["compose"])
		if perr != nil {
			return nil, perr
		}
		for _, img := range rt.Images {
			ref, rerr := render.Render(img.Ref, rctx)
			if rerr != nil {
				return nil, fmt.Errorf("deployment: preview image ref: %w", rerr)
			}
			changes = append(changes, "新镜像: "+maskSecretStrings(ref, secrets))
		}
	}
	for _, f := range files {
		changes = append(changes, "新文件/变更文件: "+f.Path)
	}

	if configOnly {
		filtered := make([]*agentv1.Step, 0, len(steps))
		for _, st := range steps {
			switch st.GetModule() {
			case "artifact.fetch", "file.extract", "docker.load":
				continue
			}
			filtered = append(filtered, st)
		}
		steps = filtered
	}

	summaries := make([]StepSummary, 0, len(steps))
	for _, st := range steps {
		summaries = append(summaries, StepSummary{
			ID:     st.GetId(),
			Module: st.GetModule(),
			Args:   maskStepArgs(st.GetArgs(), secrets),
		})
	}
	return &DeployPlan{
		Steps: summaries, Files: files, Changes: changes, Preflight: dp.preflight,
		OverwrittenDrift: overwritten, AppliedPatches: applied,
	}, nil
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
		case store.TaskStatusSucceeded, store.TaskStatusFailed, store.TaskStatusCancelled, store.TaskStatusUnknown:
			return t, nil
		}
		select {
		case <-ctx.Done():
			return store.Task{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// setNode upserts one node's rollout state with a fresh timestamp. It is
// the initial-deploy path: previous version/release fields stay empty.
func (s *Service) setNode(ctx context.Context, depID, nodeID, status, version, releaseDir string) error {
	return s.upsertNode(ctx, store.DeploymentNode{
		DeploymentID:   depID,
		NodeID:         nodeID,
		Status:         status,
		CurrentVersion: version,
		ReleaseDir:     releaseDir,
	})
}

// upsertNode persists a full node state (including the previous
// version/release fields used by upgrade and rollback) with a fresh
// timestamp.
func (s *Service) upsertNode(ctx context.Context, n store.DeploymentNode) error {
	n.UpdatedAt = time.Now()
	return s.store.UpsertDeploymentNode(ctx, n)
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

func jobsDeclareRollbackBoundary(jobs yaml.Node) bool {
	if jobs.Kind == 0 {
		return false
	}
	raw, err := yaml.Marshal(&jobs)
	if err != nil {
		return false
	}
	text := string(raw)
	return strings.Contains(text, "rollback_boundary: true") || strings.Contains(text, "rollback_boundary:true")
}

// packageTemplates resolves the template contents of a package record:
// stored templates take precedence when present (including locally edited
// built-in packages), falling back to the embedded templates for built-in
// packages.
func packageTemplates(rec store.PackageRecord) (map[string]string, error) {
	templates := make(map[string]string)
	if len(rec.Templates) > 0 {
		if err := json.Unmarshal(rec.Templates, &templates); err != nil {
			return nil, fmt.Errorf("deployment: parse stored templates of %s: %w", rec.ID, err)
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
