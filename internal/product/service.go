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

// Package product implements the product-version (Bundle) orchestration
// layer: it expands a registered Bundle into a set of Deployments and rolls
// them out stage by stage through internal/deployment, maintaining the
// installed-product state machine (installing/running/failed). Install
// validates the bundle's component packages, external replacements, scale
// topology placement, required parameters and gateway route conflicts
// (spec 03 sections 18/20, decisions D-32/D-36) before creating anything,
// then deploys components in stage order. A stage failure marks the product
// failed while keeping already-deployed components for diagnosis. Upgrade,
// boundary rollback and backup confirmation are layered on in upgrade.go /
// backup.go (Tasks 6/7).
package product

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/env"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// taskCreator persists a task and dispatches it when the node is online.
// *task.Service implements it. Tests inject a creator that needs no agent.
type taskCreator interface {
	Create(ctx context.Context, nodeID, instance string, steps []*agentv1.Step) (store.Task, error)
}

// Service orchestrates installed products over the store and the deployment
// service.
type Service struct {
	store *store.Store
	deps  *deployment.Service
	tasks taskCreator
	log   *slog.Logger

	// changeGate, when set, rejects Install/Upgrade/Resume/ConfirmBackup.
	// Nil keeps the previous behavior.
	changeGate func(context.Context) error
}

// NewService creates a product service. A nil logger falls back to
// slog.Default().
func NewService(st *store.Store, deps *deployment.Service, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{store: st, deps: deps, log: logger}
}

// SetChangeGate installs the change-window and freeze check. A nil gate
// disables it.
func (s *Service) SetChangeGate(gate func(context.Context) error) {
	s.changeGate = gate
}

// SetTaskCreator installs the creator used for cluster init, promote and
// dependent restart. Production passes *task.Service so Create dispatches
// a live session. A nil creator leaves those tasks undispatched.
func (s *Service) SetTaskCreator(c taskCreator) {
	s.tasks = c
}

func (s *Service) enforceChange(ctx context.Context) error {
	if s.changeGate == nil {
		return nil
	}
	return s.changeGate(ctx)
}

// CheckChange runs the change-window and freeze gate. A nil gate allows
// the change.
func (s *Service) CheckChange(ctx context.Context) error {
	return s.enforceChange(ctx)
}

// ContextFor tags ctx with the installed product's environment so the
// HTTP change gate sees the same window and freeze as the service.
func (s *Service) ContextFor(ctx context.Context, productName string) context.Context {
	return s.bindProductEnvironment(ctx, productName)
}

// bindProductEnvironment attaches the installed product's environment so
// the change gate can prefer that environment's window and freeze. A
// missing product leaves ctx unchanged.
func (s *Service) bindProductEnvironment(ctx context.Context, productName string) context.Context {
	if _, err := s.store.GetInstalledProduct(ctx, productName); err != nil {
		return ctx
	}
	name, err := s.environmentOf(ctx, productName)
	if err != nil || strings.TrimSpace(name) == "" {
		return ctx
	}
	return change.WithEnvironment(ctx, name)
}

// scopedName keys a product or deployment name by environment. The
// default environment keeps the bare name so existing installs stay
// addressable. Any other environment gets a suffix, so a successful
// install there does not occupy the same name in another environment.
func scopedName(env, name string) string {
	env = strings.TrimSpace(env)
	if env == "" || env == "default" {
		return name
	}
	return name + "@" + env
}

// BundleName is the registered bundle name for a stored product id.
// agora@test is stored so test and prod can both exist; the bundle row
// stays agora.
func (s *Service) BundleName(ctx context.Context, stored string) (string, error) {
	envName, err := s.environmentOf(ctx, stored)
	if err != nil {
		return "", err
	}
	return logicalProduct(envName, stored), nil
}

// logicalProduct is the bundle product name recorded for promotion.
// A stored name keyed by environment strips that suffix.
func logicalProduct(env, stored string) string {
	env = strings.TrimSpace(env)
	suffix := "@" + env
	if env != "" && env != "default" && strings.HasSuffix(stored, suffix) {
		return strings.TrimSuffix(stored, suffix)
	}
	return stored
}

// environmentOf returns the environment of the product's deployments.
// A product with no deployment yet is in the default environment.
func (s *Service) environmentOf(ctx context.Context, productName string) (string, error) {
	comps, err := s.store.ListProductComponents(ctx, productName)
	if err != nil {
		return "", err
	}
	for _, c := range comps {
		if c.DeploymentID == "" {
			continue
		}
		d, err := s.store.GetDeployment(ctx, c.DeploymentID)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(d.Environment) != "" {
			return d.Environment, nil
		}
	}
	return "default", nil
}

// InstallOptions carries the operator's install choices. Topology selects a
// scale template from the bundle. Placement overrides the template's
// automatic node allocation per component. Replacements substitutes
// replaceable_by_external components with registered external services.
// Values supplies per-component parameter values; Bindings overrides the
// bundle's default per-component bindings. Environment selects the
// deployment environment; empty means default.
type InstallOptions struct {
	Topology     string
	Placement    map[string][]string
	Replacements map[string]string
	Values       map[string]map[string]any
	Bindings     map[string]map[string]string
	Environment  string
}

// Install expands bundleName/version into Deployments and rolls them out in
// stage order. All validation (component packages, independent_rollback
// rollback strategy, external replacements, topology/placement, required
// parameters, gateway route conflicts) runs before any record is created.
// On success the returned product is running; on a stage failure the product
// is persisted as failed (already-deployed components kept) and a non-nil
// error is returned. Validation failures leave no product behind.
func (s *Service) Install(ctx context.Context, bundleName, version string, opts InstallOptions) (*store.InstalledProduct, error) {
	envName := strings.TrimSpace(opts.Environment)
	if envName == "" {
		envName = "default"
	}
	if err := env.CheckPromotion(ctx, s.store, envName, bundleName, version); err != nil {
		return nil, err
	}
	ctx = change.WithEnvironment(ctx, envName)
	if err := s.enforceChange(ctx); err != nil {
		return nil, err
	}
	// Step 1: load and parse the bundle.
	rec, err := s.store.GetProductBundle(ctx, bundleName, version)
	if err != nil {
		return nil, fmt.Errorf("product: get bundle %s/%s: %w", bundleName, version, err)
	}
	bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
	if err != nil {
		return nil, fmt.Errorf("product: parse bundle %s/%s: %w", bundleName, version, err)
	}
	productName := bundle.Metadata.Name

	// Step 2: validate external replacements (must be replaceable and exist).
	replaced := make(map[string]string)    // component -> external service name
	extVersions := make(map[string]string) // component -> external version
	for _, comp := range sortedKeys(opts.Replacements) {
		extName := opts.Replacements[comp]
		bc, ok := bundle.Components[comp]
		if !ok {
			return nil, fmt.Errorf("product: replacement references unknown component %q", comp)
		}
		if !bc.ReplaceableByExternal {
			return nil, fmt.Errorf("product: component %q is not replaceable_by_external", comp)
		}
		es, err := s.store.GetExternalService(ctx, extName)
		if err != nil {
			return nil, fmt.Errorf("product: replacement of %q: external service %q: %w", comp, extName, err)
		}
		if es.Retired {
			return nil, fmt.Errorf("product: external service %q is retired", extName)
		}
		replaced[comp] = extName
		extVersions[comp] = es.Version
	}

	// Components that will actually be deployed (replaced ones are skipped).
	deployable := make([]string, 0, len(bundle.Components))
	for _, comp := range sortedKeys(bundle.Components) {
		if _, ok := replaced[comp]; !ok {
			deployable = append(deployable, comp)
		}
	}

	// Step 1 (cont.): load each deployable component's package, matching the
	// bundle version, and enforce independent_rollback => rollback: switch
	// (spec 03 section 20.8). An omitted upgrade.rollback defaults to switch,
	// matching the deployment engine's interpretation.
	allPkgs, err := s.store.ListPackages(ctx)
	if err != nil {
		return nil, fmt.Errorf("product: list packages: %w", err)
	}
	pkgs := make(map[string]*pkgformat.Package, len(deployable))
	pkgIDs := make(map[string]string, len(deployable))
	for _, comp := range deployable {
		bc := bundle.Components[comp]
		id, pkg, _, err := loadComponentPackage(allPkgs, bc.Package, bc.Version)
		if err != nil {
			return nil, fmt.Errorf("product: component %q: %w", comp, err)
		}
		if err := checkIndependentRollback(comp, bc.IndependentRollback, pkg); err != nil {
			return nil, err
		}
		pkgs[comp] = pkg
		pkgIDs[comp] = id
	}

	// Step 3: topology, node availability and placement.
	topo, ok := bundle.Topologies[opts.Topology]
	if !ok {
		return nil, fmt.Errorf("product: unknown topology %q", opts.Topology)
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("product: list nodes: %w", err)
	}
	nodeIDs := make([]string, 0, len(nodes))
	nodeSet := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, n.ID)
		nodeSet[n.ID] = true
	}
	if len(nodeIDs) < topo.Nodes {
		return nil, fmt.Errorf("product: topology %q needs %d nodes, only %d registered", opts.Topology, topo.Nodes, len(nodeIDs))
	}
	clusterMembers, clusterInits, err := planClusters(pkgs, topo, deployable, nodeIDs)
	if err != nil {
		return nil, err
	}
	clusterNodes := make(map[string][]string, len(clusterMembers))
	for comp, members := range clusterMembers {
		clusterNodes[comp] = memberNodes(members)
	}
	for comp := range opts.Placement {
		if _, ok := bundle.Components[comp]; !ok {
			return nil, fmt.Errorf("product: placement references unknown component %q", comp)
		}
	}
	placement, err := allocatePlacement(topo, deployable, opts.Placement, nodeIDs, nodeSet, clusterNodes)
	if err != nil {
		return nil, err
	}

	// Steps 4 & 5: required parameters and gateway route conflicts.
	entries, err := s.collectRoutesAndValidateParams(ctx, bundle, deployable, pkgs, opts.Values)
	if err != nil {
		return nil, err
	}
	if err := s.checkRouteConflicts(ctx, entries); err != nil {
		return nil, err
	}

	// Effective per-component bindings: bundle defaults + overrides, with
	// targets pointing at replaced components rewritten to the external name.
	bindings := make(map[string]map[string]string, len(deployable))
	for _, comp := range deployable {
		bind := make(map[string]string)
		for k, v := range bundle.Bindings[comp] {
			bind[k] = v
		}
		for k, v := range opts.Bindings[comp] {
			bind[k] = v
		}
		for k, v := range bind {
			if ext, ok := replaced[v]; ok {
				bind[k] = ext
			}
		}
		bindings[comp] = bind
	}

	// Step 6: persist the installing product, its Deployments and component
	// state (replaced components are recorded running against the external).
	now := time.Now()
	storedName := scopedName(envName, productName)
	prod := store.InstalledProduct{
		Name:          storedName,
		BundleVersion: version,
		Topology:      opts.Topology,
		Status:        store.ProductStatusInstalling,
		Values:        toJSON(opts.Values),
		Bindings:      toJSON(opts.Bindings),
		Replacements:  toJSON(opts.Replacements),
		Placement:     toJSON(placement),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.store.CreateInstalledProduct(ctx, prod); err != nil {
		return nil, fmt.Errorf("product: create installed product %q: %w", productName, err)
	}
	depIDs := make(map[string]string, len(deployable))
	clusterPlans := make(map[string]clusterInstall, len(clusterMembers))
	for _, comp := range deployable {
		runtime, err := selectRuntime(pkgs[comp])
		if err != nil {
			return nil, s.failInstall(ctx, &prod, comp, err)
		}
		if members, ok := clusterMembers[comp]; ok {
			plan, err := s.createClusterDeployments(ctx, productName, comp, runtime, pkgIDs[comp], bindings[comp], opts.Values[comp], members, clusterInits[comp], pkgs[comp], now)
			if err != nil {
				return nil, s.failInstall(ctx, &prod, comp, err)
			}
			clusterPlans[comp] = plan
			depIDs[comp] = plan.masterID
			if err := s.upsertComponent(ctx, productName, comp, plan.masterID, store.ProductComponentStatusPending, ""); err != nil {
				return nil, err
			}
			continue
		}
		u, err := uuid.NewV7()
		if err != nil {
			return nil, fmt.Errorf("product: generate deployment id: %w", err)
		}
		depID := u.String()
		dep := store.DeploymentRecord{
			ID:        depID,
			Name:      scopedName(envName, productName+"-"+comp),
			PackageID: pkgIDs[comp],
			Runtime:   runtime,
			Targets: toJSON(struct {
				Nodes []string `json:"nodes"`
			}{Nodes: placement[comp]}),
			Values:      toJSON(opts.Values[comp]),
			Bind:        toJSON(bindings[comp]),
			Replicas:    len(placement[comp]),
			Environment: envName,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.deps.Create(ctx, dep); err != nil {
			return nil, s.failInstall(ctx, &prod, comp, err)
		}
		depIDs[comp] = depID
		if err := s.upsertComponent(ctx, storedName, comp, depID, store.ProductComponentStatusPending, ""); err != nil {
			return nil, err
		}
	}
	for _, comp := range sortedKeys(replaced) {
		if err := s.upsertComponent(ctx, storedName, comp, "", store.ProductComponentStatusRunning, extVersions[comp]); err != nil {
			return nil, err
		}
	}

	// Step 7: deploy in stage order; a failure marks the product failed and
	// keeps already-deployed components.
	for _, stage := range bundle.Stages {
		prod.CurrentStage = stage.Name
		prod.UpdatedAt = time.Now()
		if err := s.store.UpdateInstalledProduct(ctx, prod); err != nil {
			return nil, err
		}
		for _, comp := range stage.Components {
			if _, ok := replaced[comp]; ok {
				continue
			}
			depID := depIDs[comp]
			if err := s.upsertComponent(ctx, storedName, comp, depID, store.ProductComponentStatusDeploying, ""); err != nil {
				return nil, err
			}
			if plan, ok := clusterPlans[comp]; ok {
				if err := s.deployCluster(ctx, plan); err != nil {
					if upErr := s.upsertComponent(ctx, productName, comp, depID, store.ProductComponentStatusFailed, ""); upErr != nil {
						s.log.Error("product: record failed component", "product", productName, "component", comp, "err", upErr)
					}
					prod.Status = store.ProductStatusFailed
					prod.Error = fmt.Sprintf("stage %s component %s: %v", stage.Name, comp, err)
					prod.UpdatedAt = time.Now()
					if upErr := s.store.UpdateInstalledProduct(ctx, prod); upErr != nil {
						s.log.Error("product: record failed product", "product", productName, "err", upErr)
					}
					return nil, fmt.Errorf("product: install %s: stage %s component %s: %w", productName, stage.Name, comp, err)
				}
				if _, err := s.dispatchClusterInit(ctx, productName, comp); err != nil {
					return nil, err
				}
				if err := s.upsertComponent(ctx, productName, comp, depID, store.ProductComponentStatusRunning, bundle.Components[comp].Version); err != nil {
					return nil, err
				}
				continue
			}
			if err := s.deps.Deploy(ctx, depID); err != nil {
				if upErr := s.upsertComponent(ctx, storedName, comp, depID, store.ProductComponentStatusFailed, ""); upErr != nil {
					s.log.Error("product: record failed component", "product", productName, "component", comp, "err", upErr)
				}
				prod.Status = store.ProductStatusFailed
				prod.Error = fmt.Sprintf("stage %s component %s: %v", stage.Name, comp, err)
				prod.UpdatedAt = time.Now()
				if upErr := s.store.UpdateInstalledProduct(ctx, prod); upErr != nil {
					s.log.Error("product: record failed product", "product", productName, "err", upErr)
				}
				return nil, fmt.Errorf("product: install %s: stage %s component %s: %w", productName, stage.Name, comp, err)
			}
			if err := s.upsertComponent(ctx, storedName, comp, depID, store.ProductComponentStatusRunning, bundle.Components[comp].Version); err != nil {
				return nil, err
			}
		}
	}

	for comp := range clusterPlans {
		if err := s.refreshDependents(ctx, productName, comp); err != nil {
			return nil, err
		}
	}
	prod.Status = store.ProductStatusRunning
	prod.CurrentStage = ""
	prod.Error = ""
	prod.UpdatedAt = time.Now()
	if err := s.store.UpdateInstalledProduct(ctx, prod); err != nil {
		return nil, err
	}
	if err := s.store.RecordEnvironmentRelease(ctx, envName, productName, version); err != nil {
		return nil, err
	}
	final, err := s.store.GetInstalledProduct(ctx, storedName)
	if err != nil {
		return nil, err
	}
	return &final, nil
}

// Get returns the installed product and its component state.
func (s *Service) Get(ctx context.Context, name string) (*store.InstalledProduct, []store.ProductComponent, error) {
	p, err := s.store.GetInstalledProduct(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	comps, err := s.store.ListProductComponents(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	return &p, comps, nil
}

// List returns every installed product, newest first.
func (s *Service) List(ctx context.Context) ([]store.InstalledProduct, error) {
	return s.store.ListInstalledProducts(ctx)
}

// Delete removes a failed or installing product, cascade-deleting its
// component Deployments and component state. A running (or upgrading /
// awaiting_backup) product must be uninstalled first (uninstall is P6) and
// is rejected.
func (s *Service) Delete(ctx context.Context, name string) error {
	p, err := s.store.GetInstalledProduct(ctx, name)
	if err != nil {
		return err
	}
	if p.Status != store.ProductStatusFailed && p.Status != store.ProductStatusInstalling {
		return fmt.Errorf("product: cannot delete %q in status %q; only failed or installing products may be deleted", name, p.Status)
	}
	comps, err := s.store.ListProductComponents(ctx, name)
	if err != nil {
		return err
	}
	removed := map[string]bool{}
	memberDeps, err := s.clusterDeploymentIDs(ctx, name)
	if err != nil {
		return err
	}
	for _, id := range memberDeps {
		if id == "" || removed[id] {
			continue
		}
		if err := s.deps.Delete(ctx, id); err != nil {
			return fmt.Errorf("product: delete cluster deployment %q of %q: %w", id, name, err)
		}
		removed[id] = true
	}
	for _, c := range comps {
		if c.DeploymentID == "" || removed[c.DeploymentID] {
			continue
		}
		if err := s.deps.Delete(ctx, c.DeploymentID); err != nil {
			return fmt.Errorf("product: delete deployment of %q/%q: %w", name, c.Component, err)
		}
	}
	return s.store.DeleteInstalledProduct(ctx, name)
}

// failInstall marks the product failed during the creation phase (before
// stage rollout) and returns the error to propagate.
func (s *Service) failInstall(ctx context.Context, prod *store.InstalledProduct, comp string, cause error) error {
	prod.Status = store.ProductStatusFailed
	prod.Error = fmt.Sprintf("component %s: %v", comp, cause)
	prod.UpdatedAt = time.Now()
	if err := s.store.UpdateInstalledProduct(ctx, *prod); err != nil {
		s.log.Error("product: record failed product", "product", prod.Name, "err", err)
	}
	return fmt.Errorf("product: install %s: component %s: %w", prod.Name, comp, cause)
}

// upsertComponent writes one component's rollout state.
func (s *Service) upsertComponent(ctx context.Context, product, comp, depID, status, currentVersion string) error {
	return s.store.UpsertProductComponent(ctx, store.ProductComponent{
		ProductName:    product,
		Component:      comp,
		DeploymentID:   depID,
		CurrentVersion: currentVersion,
		Status:         status,
	})
}

// upsertComponentVersion writes one component's rollout state including the
// previous version (upgrade/rollback bookkeeping, upgrade.go).
func (s *Service) upsertComponentVersion(ctx context.Context, product, comp, depID, status, currentVersion, previousVersion string) error {
	return s.store.UpsertProductComponent(ctx, store.ProductComponent{
		ProductName:     product,
		Component:       comp,
		DeploymentID:    depID,
		CurrentVersion:  currentVersion,
		PreviousVersion: previousVersion,
		Status:          status,
	})
}

// collectRoutesAndValidateParams enforces required parameters (Required with
// no default and no generator must be supplied) and value schemas for each
// deployable component, and gathers the gateway routes they contribute
// (ports rendered with default parameters) for the conflict precheck.
func (s *Service) collectRoutesAndValidateParams(ctx context.Context, bundle *pkgformat.Bundle, deployable []string, pkgs map[string]*pkgformat.Package, values map[string]map[string]any) ([]pkgformat.RouteEntry, error) {
	var entries []pkgformat.RouteEntry
	for _, comp := range deployable {
		pkg := pkgs[comp]
		vals := values[comp]
		specs, err := pkgformat.ParseParamSpecs(pkg.Params)
		if err != nil {
			return nil, fmt.Errorf("product: component %q: %w", comp, err)
		}
		for _, name := range sortedKeys(specs) {
			spec := specs[name]
			if spec.Required && spec.Default == nil && spec.Generate == "" {
				if _, ok := vals[name]; !ok {
					return nil, fmt.Errorf("product: component %q: missing required parameter %q", comp, name)
				}
			}
		}
		if err := pkgformat.ValidateValues(pkg.Params, vals); err != nil {
			return nil, fmt.Errorf("product: component %q: %w", comp, err)
		}
		routes, err := packageRoutes(comp, pkg)
		if err != nil {
			return nil, err
		}
		entries = append(entries, routes...)
	}
	return entries, nil
}

// packageRoutes renders one component package's gateway route ports against
// its default parameters and returns the route entries it contributes to
// the conflict precheck (empty when the package declares no gateway).
func packageRoutes(comp string, pkg *pkgformat.Package) ([]pkgformat.RouteEntry, error) {
	if pkg.Gateway == nil {
		return nil, nil
	}
	vctx := render.NewValidateContext(pkg, "amd64")
	entries := make([]pkgformat.RouteEntry, 0, len(pkg.Gateway.Routes))
	for _, route := range pkg.Gateway.Routes {
		if _, err := render.Render(route.Port, vctx); err != nil {
			return nil, fmt.Errorf("product: component %q: render route port for %q: %w", comp, route.Path, err)
		}
		entries = append(entries, pkgformat.RouteEntry{Host: "", Path: route.Path, Source: comp})
	}
	return entries, nil
}

// checkIndependentRollback enforces independent_rollback => rollback: switch
// (spec 03 section 20.8) when loading a component package for install or
// upgrade. An omitted upgrade.rollback defaults to switch, matching the
// deployment engine's interpretation.
func checkIndependentRollback(comp string, independent bool, pkg *pkgformat.Package) error {
	strategy := pkg.Upgrade.Rollback
	if strategy == "" {
		strategy = "switch"
	}
	if independent && strategy != "switch" {
		return fmt.Errorf("product: component %q: independent_rollback requires rollback: switch, got %q (spec 03 section 20.8)", comp, pkg.Upgrade.Rollback)
	}
	return nil
}

// withCustomRoutes adds the registered custom gateway routes to the
// package-declared entries, forming the full route set of a precheck.
func (s *Service) withCustomRoutes(ctx context.Context, entries []pkgformat.RouteEntry) ([]pkgformat.RouteEntry, error) {
	custom, err := s.store.ListGatewayRoutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("product: list gateway routes: %w", err)
	}
	for _, r := range custom {
		entries = append(entries, pkgformat.RouteEntry{Host: r.Host, Path: r.Path, Source: r.Name})
	}
	return entries, nil
}

// checkRouteConflicts rejects identical-path conflicts over the package
// entries plus registered custom routes (D-32). Prefix nesting only warns
// and needs operator confirmation at the gateway layer (P6).
func (s *Service) checkRouteConflicts(ctx context.Context, entries []pkgformat.RouteEntry) error {
	all, err := s.withCustomRoutes(ctx, entries)
	if err != nil {
		return err
	}
	var blocking []string
	for _, c := range pkgformat.CheckRouteConflicts(all) {
		if c.Nested {
			s.log.Warn("product: nested gateway routes (operator confirmation required)", "a", c.A, "b", c.B)
			continue
		}
		blocking = append(blocking, fmt.Sprintf("%s and %s", c.A, c.B))
	}
	if len(blocking) > 0 {
		return fmt.Errorf("product: gateway route conflict: %v", blocking)
	}
	return nil
}

// allocatePlacement resolves each deployable component's target nodes: an
// explicit Placement entry wins (nodes must exist); otherwise the topology
// count is allocated round-robin over the registered nodes, with spread
// preferring distinct nodes. A single cursor is shared across components so
// spread distributes replicas across the node list.
func allocatePlacement(topo pkgformat.Topology, deployable []string, provided map[string][]string, nodeIDs []string, nodeSet map[string]bool, clusterNodes map[string][]string) (map[string][]string, error) {
	placement := make(map[string][]string, len(deployable))
	cursor := 0
	for _, comp := range deployable {
		if nodes, ok := clusterNodes[comp]; ok {
			placement[comp] = nodes
			continue
		}
		if nodes, ok := provided[comp]; ok && len(nodes) > 0 {
			for _, id := range nodes {
				if !nodeSet[id] {
					return nil, fmt.Errorf("product: placement of %q references unknown node %q", comp, id)
				}
			}
			placement[comp] = nodes
			continue
		}
		place := topo.Place[comp]
		count := place.Count
		if count < 1 {
			count = 1
		}
		assigned := make([]string, 0, count)
		seen := make(map[string]bool, count)
		for len(assigned) < count {
			id := nodeIDs[cursor%len(nodeIDs)]
			cursor++
			if place.Spread && seen[id] && len(seen) < len(nodeIDs) {
				continue
			}
			seen[id] = true
			assigned = append(assigned, id)
		}
		placement[comp] = assigned
	}
	return placement, nil
}

// AnyHooks reports whether any component package in the named bundle
// declares a non-empty hooks map. A missing bundle is store.ErrNotFound.
// Hook scripts are not executed.
func (s *Service) AnyHooks(ctx context.Context, bundleName, version string) (bool, error) {
	rec, err := s.store.GetProductBundle(ctx, bundleName, version)
	if err != nil {
		return false, err
	}
	bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
	if err != nil {
		return false, fmt.Errorf("product: parse bundle %s/%s: %w", bundleName, version, err)
	}
	all, err := s.store.ListPackages(ctx)
	if err != nil {
		return false, fmt.Errorf("product: list packages: %w", err)
	}
	for _, comp := range sortedKeys(bundle.Components) {
		bc := bundle.Components[comp]
		_, pkg, _, err := loadComponentPackage(all, bc.Package, bc.Version)
		if err != nil {
			// A component replaced by an external service has no library
			// package. Install reports that case itself; it is not a hook.
			if strings.Contains(err.Error(), "not found in library") {
				continue
			}
			return false, fmt.Errorf("product: component %q: %w", comp, err)
		}
		if len(pkg.Hooks) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// loadComponentPackage finds the highest-revision library package matching
// name/version, parses its manifest and also returns the raw manifest bytes
// (upgrade.go parses upgrade.before from them, a field pkgformat does not
// model).
func loadComponentPackage(all []store.PackageRecord, name, version string) (string, *pkgformat.Package, []byte, error) {
	var best *store.PackageRecord
	for i := range all {
		if all[i].Name == name && all[i].Version == version {
			if best == nil || all[i].Revision > best.Revision {
				best = &all[i]
			}
		}
	}
	if best == nil {
		return "", nil, nil, fmt.Errorf("package %s %s not found in library", name, version)
	}
	pkg, err := pkgformat.ParsePackage(best.Manifest)
	if err != nil {
		return "", nil, nil, fmt.Errorf("parse manifest of %s: %w", best.ID, err)
	}
	return best.ID, pkg, best.Manifest, nil
}

// selectRuntime prefers systemd and falls back to compose.
func selectRuntime(pkg *pkgformat.Package) (string, error) {
	if _, ok := pkg.Runtimes["systemd"]; ok {
		return "systemd", nil
	}
	if _, ok := pkg.Runtimes["compose"]; ok {
		return "compose", nil
	}
	return "", fmt.Errorf("package %s declares neither systemd nor compose runtime", pkg.Metadata.Name)
}

// toJSON marshals v, normalizing a nil/empty result to "{}" so JSON sections
// round-trip as objects rather than null.
func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "{}"
	}
	return string(b)
}

// sortedKeys returns the keys of m in sorted order for deterministic
// iteration and error reporting.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
