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

// Pre-upgrade backup confirmation for components bound to external services
// (spec 03 section 18.2, decision D-35): the platform cannot back up an
// external database itself, so an upgrade pauses in awaiting_backup until
// customer personnel confirm each required backup with a backup identifier.
// The service layer validates and advances state; the audit record
// (action=product.confirm_backup with operator/backup_id/component) is
// written by the API layer (Task 9), and the confirmation permission gate
// (deployment.confirm_backup, admin-only in P3) is enforced there as well.

package product

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// BackupRequest names one external database a component needs backed up
// before its upgrade may run. Database is the external service's
// outputs.database, falling back to the component name when absent.
type BackupRequest struct {
	Component       string
	ExternalService string
	Database        string
}

// PendingBackups lists the external backups still awaiting confirmation,
// ordered by component name. Only an awaiting_backup product has pending
// backups; any other status is rejected.
func (s *Service) PendingBackups(ctx context.Context, productName string) ([]BackupRequest, error) {
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return nil, err
	}
	if p.Status != store.ProductStatusAwaitingBackup {
		return nil, fmt.Errorf("product: %q is not awaiting backup confirmation (status %q)", productName, p.Status)
	}
	comps, err := s.store.ListProductComponents(ctx, productName)
	if err != nil {
		return nil, err
	}
	var reqs []BackupRequest
	for _, c := range comps {
		if c.Status != store.ProductComponentStatusAwaitingBackup {
			continue
		}
		compReqs, err := s.componentBackupRequests(ctx, c.Component, c.DeploymentID)
		if err != nil {
			return nil, err
		}
		reqs = append(reqs, compReqs...)
	}
	return reqs, nil
}

// ConfirmBackup records one component's backup confirmation and, once every
// awaiting component is confirmed, continues the upgrade from the paused
// stage (CurrentStage). backupID and operator must be non-empty; the
// component must be awaiting_backup. The confirmed component moves to
// deploying and is upgraded with its stage; the audit trail is written by
// the API layer, the service only logs the confirmation.
func (s *Service) ConfirmBackup(ctx context.Context, productName, component, backupID, operator string) error {
	ctx = s.bindProductEnvironment(ctx, productName)
	if err := s.enforceChange(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(backupID) == "" {
		return fmt.Errorf("product: confirm backup of %q/%q: 备份标识不能为空", productName, component)
	}
	if strings.TrimSpace(operator) == "" {
		return fmt.Errorf("product: confirm backup of %q/%q: 操作人不能为空", productName, component)
	}
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return err
	}
	if p.Status != store.ProductStatusAwaitingBackup {
		return fmt.Errorf("product: cannot confirm backup of %q in status %q; only awaiting_backup products may be confirmed", productName, p.Status)
	}
	c, err := s.store.GetProductComponent(ctx, productName, component)
	if err != nil {
		return err
	}
	if c.Status != store.ProductComponentStatusAwaitingBackup {
		return fmt.Errorf("product: component %q of %q is not awaiting backup confirmation (status %q)", component, productName, c.Status)
	}
	s.log.Info("product: backup confirmed", "product", productName, "component", component,
		"backup_id", backupID, "operator", operator)
	if err := s.upsertComponentVersion(ctx, productName, component, c.DeploymentID, store.ProductComponentStatusDeploying, c.CurrentVersion, c.PreviousVersion); err != nil {
		return err
	}
	comps, err := s.store.ListProductComponents(ctx, productName)
	if err != nil {
		return err
	}
	for _, cc := range comps {
		if cc.Status == store.ProductComponentStatusAwaitingBackup {
			return nil // other components of the stage still need confirmation
		}
	}
	target, err := s.awaitingBackupTargetVersion(ctx, &p, comps)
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

// pauseForBackups implements the D-35 hook at the start of a stage: every
// component about to be upgraded whose package declares upgrade.before
// backup and whose bindings reach an external service is marked
// awaiting_backup, then the product pauses in that stage. Components
// already deploying were confirmed and proceed; unchanged components
// (running the target version) and external replacements are not upgraded
// and need no backup. Returns true when the upgrade must stop (a pause is
// not a failure).
func (s *Service) pauseForBackups(ctx context.Context, run *upgradeRun, stageIdx int) (bool, error) {
	stage := run.bundle.Stages[stageIdx]
	var pending []string
	for _, comp := range stage.Components {
		if _, ok := run.replaced[comp]; ok {
			continue
		}
		cs := run.compState[comp]
		if cs.Status == store.ProductComponentStatusDeploying {
			continue // backup already confirmed for this run
		}
		target := run.bundle.Components[comp].Version
		if cs.Status == store.ProductComponentStatusRunning && cs.CurrentVersion == target {
			continue // unchanged version, not upgraded
		}
		if !slices.Contains(run.befores[comp], "backup") {
			continue
		}
		reqs, err := s.componentBackupRequests(ctx, comp, cs.DeploymentID)
		if err != nil {
			return false, err
		}
		if len(reqs) > 0 {
			pending = append(pending, comp)
		}
	}
	if len(pending) == 0 {
		return false, nil
	}
	for _, comp := range pending {
		cs := run.compState[comp]
		if err := s.upsertComponentVersion(ctx, run.prod.Name, comp, cs.DeploymentID, store.ProductComponentStatusAwaitingBackup, cs.CurrentVersion, cs.PreviousVersion); err != nil {
			return false, err
		}
		cs.Status = store.ProductComponentStatusAwaitingBackup
		run.compState[comp] = cs
	}
	p := run.prod
	p.Status = store.ProductStatusAwaitingBackup
	p.CurrentStage = stage.Name
	p.Error = ""
	p.UpdatedAt = time.Now()
	if err := s.store.UpdateInstalledProduct(ctx, *p); err != nil {
		return false, err
	}
	s.log.Info("product: upgrade paused awaiting backup confirmation (D-35)",
		"product", p.Name, "stage", stage.Name, "components", pending)
	return true, nil
}

// componentBackupRequests resolves one component's effective bindings (the
// deployment record's bind, already rewritten for external replacements at
// install) to the external services it reaches. A target that is not a
// registered external service is an internal component and needs no
// external backup. Duplicate targets are listed once.
func (s *Service) componentBackupRequests(ctx context.Context, comp, depID string) ([]BackupRequest, error) {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return nil, fmt.Errorf("product: backup precheck of %q: %w", comp, err)
	}
	var bind map[string]string
	if err := json.Unmarshal([]byte(rec.Bind), &bind); err != nil {
		return nil, fmt.Errorf("product: parse bind of %q: %w", comp, err)
	}
	var reqs []BackupRequest
	seen := make(map[string]bool)
	for _, key := range sortedKeys(bind) {
		target := strings.TrimSpace(bind[key])
		if target == "" || seen[target] {
			continue
		}
		es, err := s.store.GetExternalService(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			continue // an internal component target
		}
		if err != nil {
			return nil, fmt.Errorf("product: backup precheck of %q: external service %q: %w", comp, target, err)
		}
		seen[target] = true
		reqs = append(reqs, BackupRequest{
			Component:       comp,
			ExternalService: target,
			Database:        externalDatabase(es.Outputs, comp),
		})
	}
	return reqs, nil
}

// externalDatabase extracts the database name from an external service's
// outputs JSON, falling back to the component name when absent or empty.
func externalDatabase(outputs, component string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(outputs), &m); err == nil {
		if db, ok := m["database"].(string); ok && db != "" {
			return db
		}
	}
	return component
}

// parseUpgradeBefore extracts upgrade.before from a package manifest.
// pkgformat.Package does not model the field (the format layer is frozen
// for P3), so the raw manifest is parsed minimally here; StringList accepts
// both a scalar and a list, matching the provides convention.
func parseUpgradeBefore(manifest []byte) ([]string, error) {
	var m struct {
		Upgrade struct {
			Before pkgformat.StringList `yaml:"before"`
		} `yaml:"upgrade"`
	}
	if err := yaml.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("parse upgrade.before: %w", err)
	}
	return m.Upgrade.Before, nil
}

// awaitingBackupTargetVersion recovers the paused upgrade's target version.
// Unlike a failed upgrade, a pause may happen before any component was
// upgraded (no previous_version signals), so candidates are additionally
// filtered by component-set equality, the paused stage name and the
// upgrade.from constraint; upgraded components (when present) must match
// the candidate's versions. Exactly one registered bundle must match.
func (s *Service) awaitingBackupTargetVersion(ctx context.Context, p *store.InstalledProduct, comps []store.ProductComponent) (string, error) {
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
		if len(bundle.Components) != len(comps) {
			continue
		}
		stageFound := false
		for _, stage := range bundle.Stages {
			if stage.Name == p.CurrentStage {
				stageFound = true
				break
			}
		}
		if !stageFound {
			continue
		}
		if len(bundle.Upgrade.From) > 0 {
			ok := false
			for _, constraint := range bundle.Upgrade.From {
				if pkgformat.CheckVersion(constraint, p.BundleVersion) == nil {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		match := true
		for _, c := range comps {
			bc, ok := bundle.Components[c.Component]
			if !ok {
				match = false
				break
			}
			if c.DeploymentID != "" && c.PreviousVersion != "" && bc.Version != c.CurrentVersion {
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
		return "", fmt.Errorf("product: cannot determine the upgrade target version of %q from the paused state; re-register the target bundle", p.Name)
	case 1:
		return candidates[0], nil
	default:
		return "", fmt.Errorf("product: ambiguous upgrade target versions %v of %q; only one registered bundle may match the paused upgrade", candidates, p.Name)
	}
}
