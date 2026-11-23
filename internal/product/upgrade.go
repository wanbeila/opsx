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

// Upgrade orchestration: staged product upgrades with the cross-service
// rollback boundary (spec 03 section 18.1, decision D-31), resuming from
// the failed stage and per-component rollback gating.
//
// Boundary semantics: a failure in a stage at or before the boundary stage
// (or anywhere when no boundary is declared) rolls every upgraded component
// back in reverse upgrade order, each per its own rollback strategy; a
// failure past the boundary only rolls back independent_rollback components
// automatically — the rest keep the new version and must be repaired and
// resumed or restored from backup. The failed component itself is settled
// by deployment.Upgrade's internal strategy (switch auto-rolls the node
// back, restore_required/none keep the attempted release); the product
// layer records the node's actual state.
//
// Version bookkeeping: InstalledProduct.BundleVersion only advances to the
// target version when every stage succeeded. A failed upgrade keeps the old
// bundle version; the target version of an in-flight upgrade is recovered
// from the component state (upgraded components remember previous_version)
// matched against the registered bundles, which is how Resume finds the
// version to continue without an extra schema column.

package product

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/env"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Upgrade rolls the installed product out to the registered bundle version
// newVersion, stage by stage through deployment.Upgrade. Preflight (bundle
// registered, upgrade.from satisfied by the installed version — any one
// constraint of the OR list suffices, component packages in the library,
// independent_rollback => switch, replacement validity, gateway route
// conflicts against the new route set plus registered custom routes) runs
// before any state changes. Only running or failed products may be upgraded
// (a failed product whose upgrade rolled back fully is retried this way).
// On success the product is running on newVersion; on a stage failure the
// boundary rollback applies and the product is persisted failed.
func (s *Service) Upgrade(ctx context.Context, productName, newVersion string) error {
	ctx = s.bindProductEnvironment(ctx, productName)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return err
	}
	envName, err := s.environmentOf(ctx, productName)
	if err != nil {
		return err
	}
	if err := env.CheckPromotion(ctx, s.store, envName, logicalProduct(envName, productName), newVersion); err != nil {
		return err
	}
	if p.Status != store.ProductStatusRunning && p.Status != store.ProductStatusFailed {
		return fmt.Errorf("product: cannot upgrade %q in status %q; only running or failed products may be upgraded", productName, p.Status)
	}
	run, err := s.prepareUpgrade(ctx, &p, newVersion)
	if err != nil {
		return err
	}
	if err := s.checkRouteConflicts(ctx, run.routeEntries); err != nil {
		return err
	}
	return s.runUpgradeStages(ctx, run, 0)
}

// Resume continues a failed upgrade from the failed stage
// (InstalledProduct.CurrentStage); succeeded stages are not replayed. The
// target version is recovered from the upgraded components' state. Only
// failed products may be resumed; awaiting_backup belongs to the backup
// confirmation flow (Task 7, D-35) and is rejected here. A failed product
// without any upgraded component (install failure or fully rolled-back
// upgrade) has no recoverable target: re-run Upgrade instead.
func (s *Service) Resume(ctx context.Context, productName string) error {
	ctx = s.bindProductEnvironment(ctx, productName)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return err
	}
	if p.Status == store.ProductStatusAwaitingBackup {
		return fmt.Errorf("product: %q 等待备份确认，须先确认备份再继续（D-35）", productName)
	}
	if p.Status != store.ProductStatusFailed {
		return fmt.Errorf("product: cannot resume %q in status %q; only failed products may be resumed", productName, p.Status)
	}
	comps, err := s.store.ListProductComponents(ctx, productName)
	if err != nil {
		return err
	}
	target, err := s.resumeTargetVersion(ctx, &p, comps)
	if err != nil {
		return err
	}
	run, err := s.prepareUpgrade(ctx, &p, target)
	if err != nil {
		return err
	}
	if err := s.checkRouteConflicts(ctx, run.routeEntries); err != nil {
		return err
	}
	startIdx := 0
	for i, stage := range run.bundle.Stages {
		if stage.Name == p.CurrentStage {
			startIdx = i
			break
		}
	}
	return s.runUpgradeStages(ctx, run, startIdx)
}

// RollbackComponent rolls one component back to its previous version.
// Gating (D-31): past the rollback boundary only independent_rollback
// components may be rolled back — the rest would pair old data formats with
// new libraries; before the boundary (or with no boundary declared) a
// failed product may roll back any upgraded component, and a running
// product is past every boundary. Components without a remembered previous
// version (never upgraded, already rolled back, externally replaced) are
// rejected.
func (s *Service) RollbackComponent(ctx context.Context, productName, component string) error {
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return err
	}
	if p.Status != store.ProductStatusRunning && p.Status != store.ProductStatusFailed {
		return fmt.Errorf("product: cannot roll back components of %q in status %q", productName, p.Status)
	}
	c, err := s.store.GetProductComponent(ctx, productName, component)
	if err != nil {
		return err
	}
	if c.DeploymentID == "" {
		return fmt.Errorf("product: component %q of %q is externally replaced; nothing to roll back", component, productName)
	}
	if c.PreviousVersion == "" {
		return fmt.Errorf("product: component %q of %q has no previous version to roll back to", component, productName)
	}
	bundle, stageIdx, err := s.rollbackBundle(ctx, &p)
	if err != nil {
		return err
	}
	bc, ok := bundle.Components[component]
	if !ok {
		return fmt.Errorf("product: component %q is not part of bundle %s/%s", component, p.Name, bundle.Metadata.Version)
	}
	if boundaryIdx := boundaryStageIndex(bundle); boundaryIdx >= 0 && stageIdx > boundaryIdx && !bc.IndependentRollback {
		return fmt.Errorf("product: component %q of %q 越过回滚边界，只能修复后继续或恢复备份", component, productName)
	}
	if err := s.deps.Rollback(ctx, c.DeploymentID); err != nil {
		return fmt.Errorf("product: rollback component %q of %q: %w", component, productName, err)
	}
	return s.upsertComponentVersion(ctx, productName, component, c.DeploymentID, store.ProductComponentStatusRolledBack, c.PreviousVersion, "")
}

// upgradeRun carries the validated inputs of one upgrade execution shared
// by Upgrade and Resume.
type upgradeRun struct {
	prod         *store.InstalledProduct
	target       string // target bundle version
	bundle       *pkgformat.Bundle
	pkgs         map[string]*pkgformat.Package
	pkgIDs       map[string]string
	replaced     map[string]string
	compState    map[string]store.ProductComponent
	boundaryIdx  int                    // -1 when no boundary is declared
	befores      map[string][]string    // component -> package upgrade.before actions
	routeEntries []pkgformat.RouteEntry // post-upgrade package routes for the conflict precheck
}

// prepareUpgrade validates the target bundle against the installed product
// without changing any state: from constraint (OR list), component set
// equality (P3 does not add/remove components during an upgrade), external
// replacements and library packages with the independent_rollback => switch
// recheck (spec 03 section 20.8). It also collects each package's
// upgrade.before actions (D-35) and the post-upgrade gateway route entries;
// the route conflict check itself runs in the callers (Upgrade/Resume/
// ConfirmBackup reject conflicts, Plan reports them).
func (s *Service) prepareUpgrade(ctx context.Context, p *store.InstalledProduct, targetVersion string) (*upgradeRun, error) {
	bundleID, err := s.BundleName(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	rec, err := s.store.GetProductBundle(ctx, bundleID, targetVersion)
	if err != nil {
		return nil, fmt.Errorf("product: get bundle %s/%s: %w", bundleID, targetVersion, err)
	}
	bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
	if err != nil {
		return nil, fmt.Errorf("product: parse bundle %s/%s: %w", bundleID, targetVersion, err)
	}

	// upgrade.from is an OR list: any one constraint satisfied by the
	// installed version passes; an empty list declares no constraint.
	if len(bundle.Upgrade.From) > 0 {
		ok := false
		for _, constraint := range bundle.Upgrade.From {
			if pkgformat.CheckVersion(constraint, p.BundleVersion) == nil {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("product: upgrade %s from %s to %s: installed version does not satisfy upgrade.from %v", p.Name, p.BundleVersion, targetVersion, bundle.Upgrade.From)
		}
	}

	comps, err := s.store.ListProductComponents(ctx, p.Name)
	if err != nil {
		return nil, err
	}
	compState := make(map[string]store.ProductComponent, len(comps))
	for _, c := range comps {
		compState[c.Component] = c
	}
	if len(compState) != len(bundle.Components) {
		return nil, fmt.Errorf("product: upgrade %s to %s: component set differs from the installed product; adding/removing components is not supported", p.Name, targetVersion)
	}
	for comp := range bundle.Components {
		if _, ok := compState[comp]; !ok {
			return nil, fmt.Errorf("product: upgrade %s to %s: component %q is not installed", p.Name, targetVersion, comp)
		}
	}

	replaced := make(map[string]string)
	if err := json.Unmarshal([]byte(p.Replacements), &replaced); err != nil {
		return nil, fmt.Errorf("product: parse replacements of %q: %w", p.Name, err)
	}
	for _, comp := range sortedKeys(replaced) {
		bc := bundle.Components[comp]
		if !bc.ReplaceableByExternal {
			return nil, fmt.Errorf("product: upgraded component %q is not replaceable_by_external but replaces external service %q", comp, replaced[comp])
		}
		es, err := s.store.GetExternalService(ctx, replaced[comp])
		if err != nil {
			return nil, fmt.Errorf("product: replacement of %q: external service %q: %w", comp, replaced[comp], err)
		}
		if es.Retired {
			return nil, fmt.Errorf("product: external service %q is retired", replaced[comp])
		}
	}

	allPkgs, err := s.store.ListPackages(ctx)
	if err != nil {
		return nil, fmt.Errorf("product: list packages: %w", err)
	}
	pkgs := make(map[string]*pkgformat.Package, len(bundle.Components))
	pkgIDs := make(map[string]string, len(bundle.Components))
	befores := make(map[string][]string, len(bundle.Components))
	for _, comp := range sortedKeys(bundle.Components) {
		if _, ok := replaced[comp]; ok {
			continue
		}
		bc := bundle.Components[comp]
		id, pkg, manifest, err := loadComponentPackage(allPkgs, bc.Package, bc.Version)
		if err != nil {
			return nil, fmt.Errorf("product: component %q: %w", comp, err)
		}
		if err := checkIndependentRollback(comp, bc.IndependentRollback, pkg); err != nil {
			return nil, err
		}
		before, err := parseUpgradeBefore(manifest)
		if err != nil {
			return nil, fmt.Errorf("product: component %q: %w", comp, err)
		}
		pkgs[comp] = pkg
		pkgIDs[comp] = id
		befores[comp] = before
	}

	// Post-upgrade route set: the new packages' routes; the callers add
	// the registered custom routes and run the conflict precheck (D-32).
	var entries []pkgformat.RouteEntry
	for _, comp := range sortedKeys(pkgs) {
		routes, err := packageRoutes(comp, pkgs[comp])
		if err != nil {
			return nil, err
		}
		entries = append(entries, routes...)
	}

	return &upgradeRun{
		prod:         p,
		target:       targetVersion,
		bundle:       bundle,
		pkgs:         pkgs,
		pkgIDs:       pkgIDs,
		replaced:     replaced,
		compState:    compState,
		boundaryIdx:  boundaryStageIndex(bundle),
		befores:      befores,
		routeEntries: entries,
	}, nil
}

// runUpgradeStages executes the target bundle's stages from startIdx,
// upgrading each component synchronously through deployment.Upgrade.
// Components already running the target version (unchanged version, or a
// resumed stage's earlier successes) are skipped without dispatching a
// task. A stage whose components need external backup confirmation pauses
// the product in awaiting_backup and returns nil (D-35, backup.go); a
// component failure triggers the boundary rollback and persists the
// product failed; full success advances BundleVersion to the target.
func (s *Service) runUpgradeStages(ctx context.Context, run *upgradeRun, startIdx int) error {
	p := run.prod
	p.Status = store.ProductStatusUpgrading
	p.Error = ""
	for i := startIdx; i < len(run.bundle.Stages); i++ {
		stage := run.bundle.Stages[i]
		p.CurrentStage = stage.Name
		p.UpdatedAt = time.Now()
		if err := s.store.UpdateInstalledProduct(ctx, *p); err != nil {
			return err
		}
		// D-35: pause before executing any component of a stage whose
		// external databases still need backup confirmation.
		paused, err := s.pauseForBackups(ctx, run, i)
		if err != nil {
			return err
		}
		if paused {
			return nil
		}
		for _, comp := range stage.Components {
			if _, ok := run.replaced[comp]; ok {
				continue
			}
			cs := run.compState[comp]
			target := run.bundle.Components[comp].Version
			if cs.Status == store.ProductComponentStatusRunning && cs.CurrentVersion == target {
				continue
			}
			if err := s.upsertComponentVersion(ctx, p.Name, comp, cs.DeploymentID, store.ProductComponentStatusDeploying, cs.CurrentVersion, cs.PreviousVersion); err != nil {
				return err
			}
			members, err := s.listStoredMembers(ctx, p.Name, comp)
			if err != nil {
				return err
			}
			if len(members) > 0 {
				err = s.upgradeMembers(ctx, p.Name, comp, members, run.pkgIDs[comp])
			} else {
				err = s.deps.Upgrade(ctx, cs.DeploymentID, run.pkgIDs[comp])
			}
			if err != nil {
				s.recordFailedUpgradeComponent(ctx, run, comp)
				rbErrs := s.rollbackBoundary(ctx, run, i)
				p.Status = store.ProductStatusFailed
				p.Error = fmt.Sprintf("stage %s component %s: %v", stage.Name, comp, err)
				if len(rbErrs) > 0 {
					p.Error += fmt.Sprintf("; boundary rollback: %v", rbErrs)
				}
				p.UpdatedAt = time.Now()
				if upErr := s.store.UpdateInstalledProduct(ctx, *p); upErr != nil {
					s.log.Error("product: record failed product", "product", p.Name, "err", upErr)
				}
				return fmt.Errorf("product: upgrade %s to %s: stage %s component %s: %w", p.Name, run.target, stage.Name, comp, err)
			}
			if err := s.upsertComponentVersion(ctx, p.Name, comp, cs.DeploymentID, store.ProductComponentStatusRunning, target, cs.CurrentVersion); err != nil {
				return err
			}
			run.compState[comp] = store.ProductComponent{
				ProductName:     p.Name,
				Component:       comp,
				DeploymentID:    cs.DeploymentID,
				CurrentVersion:  target,
				PreviousVersion: cs.CurrentVersion,
				Status:          store.ProductComponentStatusRunning,
			}
		}
	}
	p.Status = store.ProductStatusRunning
	p.BundleVersion = run.target
	p.CurrentStage = ""
	p.Error = ""
	p.UpdatedAt = time.Now()
	if err := s.store.UpdateInstalledProduct(ctx, *p); err != nil {
		return err
	}
	envName, err := s.environmentOf(ctx, p.Name)
	if err != nil {
		return err
	}
	return s.store.RecordEnvironmentRelease(ctx, envName, logicalProduct(envName, p.Name), run.target)
}

// recordFailedUpgradeComponent settles the failed component's state from
// its deployment's actual node state: deployment.Upgrade may already have
// auto-rolled the node back (switch) or left it on the attempted release
// (restore_required/none). The first node's state represents the component
// (P3 single-release bookkeeping).
func (s *Service) recordFailedUpgradeComponent(ctx context.Context, run *upgradeRun, comp string) {
	cs := run.compState[comp]
	status, current, previous := store.ProductComponentStatusFailed, run.bundle.Components[comp].Version, cs.CurrentVersion
	nodes, err := s.store.ListDeploymentNodes(ctx, cs.DeploymentID)
	if err == nil && len(nodes) > 0 {
		n := nodes[0]
		current, previous = n.CurrentVersion, n.PreviousVersion
		if n.Status == store.DeploymentNodeStatusRolledBack {
			status, previous = store.ProductComponentStatusRolledBack, ""
		}
	}
	if err := s.upsertComponentVersion(ctx, run.prod.Name, comp, cs.DeploymentID, status, current, previous); err != nil {
		s.log.Error("product: record failed component", "product", run.prod.Name, "component", comp, "err", err)
	}
	run.compState[comp] = store.ProductComponent{
		ProductName:     run.prod.Name,
		Component:       comp,
		DeploymentID:    cs.DeploymentID,
		CurrentVersion:  current,
		PreviousVersion: previous,
		Status:          status,
	}
}

// rollbackBoundary applies D-31 after a component upgrade failed in stage
// failedIdx. Upgraded components (running the target version with a
// remembered previous version, from this run and any earlier resumed run)
// are collected in stage order and rolled back in REVERSE order: before or
// at the boundary (or with no boundary declared) every upgraded component
// per its own strategy — restore_required/none keep the new version for
// manual restore; past the boundary only independent_rollback components
// are rolled back, the rest keep the new version. Rollback failures mark
// the component failed (previous kept for a manual RollbackComponent retry)
// and are returned for the product error message.
func (s *Service) rollbackBoundary(ctx context.Context, run *upgradeRun, failedIdx int) []error {
	var upgraded []string
	for i := 0; i <= failedIdx && i < len(run.bundle.Stages); i++ {
		for _, comp := range run.bundle.Stages[i].Components {
			cs := run.compState[comp]
			if cs.Status == store.ProductComponentStatusRunning &&
				cs.CurrentVersion == run.bundle.Components[comp].Version && cs.PreviousVersion != "" {
				upgraded = append(upgraded, comp)
			}
		}
	}
	before := run.boundaryIdx < 0 || failedIdx <= run.boundaryIdx
	var errs []error
	for i := len(upgraded) - 1; i >= 0; i-- {
		comp := upgraded[i]
		if !before && !run.bundle.Components[comp].IndependentRollback {
			continue // past the boundary: non-independent stays on the new version
		}
		cs := run.compState[comp]
		strategy := run.pkgs[comp].Upgrade.Rollback
		if before && (strategy == "restore_required" || strategy == "none") {
			s.log.Warn("product: boundary rollback requires manual restore, keeping new version",
				"product", run.prod.Name, "component", comp, "rollback", strategy)
			if err := s.upsertComponentVersion(ctx, run.prod.Name, comp, cs.DeploymentID, store.ProductComponentStatusFailed, cs.CurrentVersion, cs.PreviousVersion); err != nil {
				s.log.Error("product: record component", "product", run.prod.Name, "component", comp, "err", err)
			}
			run.compState[comp] = store.ProductComponent{
				ProductName: run.prod.Name, Component: comp, DeploymentID: cs.DeploymentID,
				CurrentVersion: cs.CurrentVersion, PreviousVersion: cs.PreviousVersion,
				Status: store.ProductComponentStatusFailed,
			}
			continue
		}
		if err := s.rollbackUpgraded(ctx, run, comp); err != nil {
			errs = append(errs, fmt.Errorf("component %s: %w", comp, err))
			if upErr := s.upsertComponentVersion(ctx, run.prod.Name, comp, cs.DeploymentID, store.ProductComponentStatusFailed, cs.CurrentVersion, cs.PreviousVersion); upErr != nil {
				s.log.Error("product: record component", "product", run.prod.Name, "component", comp, "err", upErr)
			}
			run.compState[comp] = store.ProductComponent{
				ProductName: run.prod.Name, Component: comp, DeploymentID: cs.DeploymentID,
				CurrentVersion: cs.CurrentVersion, PreviousVersion: cs.PreviousVersion,
				Status: store.ProductComponentStatusFailed,
			}
			continue
		}
		if err := s.upsertComponentVersion(ctx, run.prod.Name, comp, cs.DeploymentID, store.ProductComponentStatusRolledBack, cs.PreviousVersion, ""); err != nil {
			s.log.Error("product: record rolled back component", "product", run.prod.Name, "component", comp, "err", err)
		}
		run.compState[comp] = store.ProductComponent{
			ProductName: run.prod.Name, Component: comp, DeploymentID: cs.DeploymentID,
			CurrentVersion: cs.PreviousVersion, Status: store.ProductComponentStatusRolledBack,
		}
	}
	return errs
}

// rollbackUpgraded rolls one component back to its previous release. A
// cluster is every stored member in reverse upgrade order, not only the
// primary deployment recorded on the component.
func (s *Service) rollbackUpgraded(ctx context.Context, run *upgradeRun, comp string) error {
	cs := run.compState[comp]
	members, err := s.listStoredMembers(ctx, run.prod.Name, comp)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return s.deps.Rollback(ctx, cs.DeploymentID)
	}
	plain := make([]Member, len(members))
	byKey := make(map[string]storedMember, len(members))
	for i, m := range members {
		plain[i] = m.Member
		byKey[memberKey(m.Member)] = m
	}
	ordered := upgradeOrder(plain)
	var errs []error
	for i := len(ordered) - 1; i >= 0; i-- {
		id := byKey[memberKey(ordered[i])].DeploymentID
		if rbErr := s.deps.Rollback(ctx, id); rbErr != nil {
			errs = append(errs, rbErr)
		}
	}
	return errors.Join(errs...)
}

// resumeTargetVersion recovers the in-flight upgrade's target version from
// the component state: every component with a remembered previous version
// was upgraded (or attempted) and its current version must match the target
// bundle's component version. Exactly one registered bundle must match.
func (s *Service) resumeTargetVersion(ctx context.Context, p *store.InstalledProduct, comps []store.ProductComponent) (string, error) {
	var signals []store.ProductComponent
	for _, c := range comps {
		if c.DeploymentID != "" && c.PreviousVersion != "" {
			signals = append(signals, c)
		}
	}
	if len(signals) == 0 {
		return "", fmt.Errorf("product: %q has no upgrade in progress (no upgraded components); re-run Upgrade to retry", p.Name)
	}
	bundleID, err := s.BundleName(ctx, p.Name)
	if err != nil {
		return "", err
	}
	bundles, err := s.store.ListProductBundles(ctx)
	if err != nil {
		return "", err
	}
	var candidates []string
	for _, rec := range bundles {
		if rec.Name != bundleID || rec.Version == p.BundleVersion {
			continue
		}
		bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
		if err != nil {
			s.log.Warn("product: skip unparseable registered bundle", "bundle", rec.Name, "version", rec.Version, "err", err)
			continue
		}
		match := true
		for _, c := range signals {
			bc, ok := bundle.Components[c.Component]
			if !ok || bc.Version != c.CurrentVersion {
				match = false
				break
			}
		}
		if match {
			candidates = append(candidates, rec.Version)
		}
	}
	switch len(candidates) {
	case 0:
		return "", fmt.Errorf("product: cannot determine the upgrade target version of %q from component state; re-run Upgrade with an explicit version", p.Name)
	case 1:
		return candidates[0], nil
	default:
		return "", fmt.Errorf("product: ambiguous upgrade target versions %v of %q; re-run Upgrade with an explicit version", candidates, p.Name)
	}
}

// rollbackBundle resolves the bundle governing a RollbackComponent call and
// how far the rollout got: a running product completed every stage of its
// current bundle; a failed product is governed by the in-flight target
// bundle (when recoverable) stopped at CurrentStage. The returned index is
// compared against the boundary index (index > boundary means past it).
func (s *Service) rollbackBundle(ctx context.Context, p *store.InstalledProduct) (*pkgformat.Bundle, int, error) {
	version := p.BundleVersion
	if p.Status == store.ProductStatusFailed {
		comps, err := s.store.ListProductComponents(ctx, p.Name)
		if err != nil {
			return nil, 0, err
		}
		if target, err := s.resumeTargetVersion(ctx, p, comps); err == nil {
			version = target
		}
	}
	bundleID, err := s.BundleName(ctx, p.Name)
	if err != nil {
		return nil, 0, err
	}
	rec, err := s.store.GetProductBundle(ctx, bundleID, version)
	if err != nil {
		return nil, 0, fmt.Errorf("product: get bundle %s/%s: %w", bundleID, version, err)
	}
	bundle, err := pkgformat.ParseBundle([]byte(rec.Manifest))
	if err != nil {
		return nil, 0, fmt.Errorf("product: parse bundle %s/%s: %w", bundleID, version, err)
	}
	stageIdx := len(bundle.Stages) // running: every stage completed
	if p.Status == store.ProductStatusFailed {
		for i, stage := range bundle.Stages {
			if stage.Name == p.CurrentStage {
				stageIdx = i
				break
			}
		}
	}
	return bundle, stageIdx, nil
}

// boundaryStageIndex returns the index of the bundle's rollback boundary
// stage, or -1 when no boundary is declared (everything is before it).
func boundaryStageIndex(bundle *pkgformat.Bundle) int {
	name := bundle.BoundaryStage()
	if name == "" {
		return -1
	}
	for i, stage := range bundle.Stages {
		if stage.Name == name {
			return i
		}
	}
	return -1
}
