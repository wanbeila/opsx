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

// Upgrade planning: a zero-side-effect preview of an upgrade, rendered as
// a stage timeline with the rollback boundary marked (spec 03 section
// 18.1), per-component version changes, newly required parameters and the
// external backups the upgrade will pause for (D-35). Gateway route
// conflicts are reported in the plan rather than failing it, so the
// operator sees why an upgrade would be blocked before running it.

package product

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
)

// PlanStage is one stage of the upgrade timeline. BoundaryAfter marks the
// stage after which the cross-service rollback boundary sits (D-31): past
// it only independent_rollback components may be rolled back individually.
type PlanStage struct {
	Name          string
	Components    []PlanComponent
	BoundaryAfter bool
}

// PlanComponent previews one component's upgrade. NewRequiredParams lists
// the new package's required parameters that have neither a default nor a
// generator nor a current value; Backups lists the external backups the
// upgrade will pause for (empty when none).
type PlanComponent struct {
	Component           string
	FromVersion         string
	ToVersion           string
	IndependentRollback bool
	Rollback            string
	NewRequiredParams   []string
	Backups             []BackupRequest
}

// UpgradePlan is the full preview of upgrading Product from FromVersion to
// ToVersion. RouteConflicts holds the gateway route conflicts of the
// post-upgrade route set (identical paths block the upgrade, nesting only
// warns); it is informational here.
type UpgradePlan struct {
	Product        string
	FromVersion    string
	ToVersion      string
	Stages         []PlanStage
	RouteConflicts []pkgformat.RouteConflict
}

// Plan previews the upgrade to the registered bundle newVersion without
// changing any state. It runs the same preflight as Upgrade (upgrade.from,
// component packages in the library, independent_rollback => switch,
// replacement validity, component-set equality) and fails on the same
// errors — except gateway route conflicts, which are collected into the
// plan for display instead of blocking it.
func (s *Service) Plan(ctx context.Context, productName, newVersion string) (*UpgradePlan, error) {
	p, err := s.store.GetInstalledProduct(ctx, productName)
	if err != nil {
		return nil, err
	}
	run, err := s.prepareUpgrade(ctx, &p, newVersion)
	if err != nil {
		return nil, err
	}
	entries, err := s.withCustomRoutes(ctx, run.routeEntries)
	if err != nil {
		return nil, err
	}
	var values map[string]map[string]any
	if err := json.Unmarshal([]byte(p.Values), &values); err != nil {
		return nil, fmt.Errorf("product: parse values of %q: %w", productName, err)
	}
	plan := &UpgradePlan{
		Product:        p.Name,
		FromVersion:    p.BundleVersion,
		ToVersion:      newVersion,
		RouteConflicts: pkgformat.CheckRouteConflicts(entries),
	}
	boundary := run.bundle.BoundaryStage()
	for _, stage := range run.bundle.Stages {
		ps := PlanStage{Name: stage.Name, BoundaryAfter: stage.Name == boundary}
		for _, comp := range stage.Components {
			bc := run.bundle.Components[comp]
			cs := run.compState[comp]
			pc := PlanComponent{
				Component:           comp,
				FromVersion:         cs.CurrentVersion,
				ToVersion:           bc.Version,
				IndependentRollback: bc.IndependentRollback,
			}
			if _, replaced := run.replaced[comp]; replaced {
				// External replacements are not upgraded: no version
				// change, no package-driven rollback/params/backups.
				pc.ToVersion = cs.CurrentVersion
			} else {
				pkg := run.pkgs[comp]
				pc.Rollback = pkg.Upgrade.Rollback
				if pc.Rollback == "" {
					pc.Rollback = "switch" // omitted strategy defaults to switch
				}
				specs, err := pkgformat.ParseParamSpecs(pkg.Params)
				if err != nil {
					return nil, fmt.Errorf("product: component %q: %w", comp, err)
				}
				for _, name := range sortedKeys(specs) {
					spec := specs[name]
					if !spec.Required || spec.Default != nil || spec.Generate != "" {
						continue
					}
					if _, ok := values[comp][name]; !ok {
						pc.NewRequiredParams = append(pc.NewRequiredParams, name)
					}
				}
				if slices.Contains(run.befores[comp], "backup") {
					reqs, err := s.componentBackupRequests(ctx, comp, cs.DeploymentID)
					if err != nil {
						return nil, err
					}
					pc.Backups = reqs
				}
			}
			ps.Components = append(ps.Components, pc)
		}
		plan.Stages = append(plan.Stages, ps)
	}
	return plan, nil
}
