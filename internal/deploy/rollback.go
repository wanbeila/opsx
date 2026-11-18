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

package deploy

import (
	"fmt"
	"path"
	"strings"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
)

// BuildRollbackSteps builds the task step sequence switching one node
// back to a previous release directory (spec 03 section 15, switch
// strategy):
//
//  1. release.switch — current → previousRelease (atomic symlink swap)
//  2. systemd.restart of the main unit (systemd runtime) or compose.up
//     (compose runtime); both reference the current symlink, so the old
//     release's unit/compose file takes effect again without rewrites
//  3. health.wait from pkg.Health["readiness"], skipped when absent
//
// No artifacts are fetched and no files are written: the previous release
// directory already holds them and shared/ is untouched. The runtime is
// inferred from pkg.Runtimes — systemd when declared, else compose;
// orchestration callers pass a package view restricted to the deployment
// runtime so the choice is unambiguous. Unit naming follows
// BuildSystemdSteps (unit.name or opsx-<package name>) and the compose
// file destination follows BuildComposeSteps' convention. lock is
// accepted for signature symmetry with the deploy builders but unused:
// rollback never fetches artifacts. Templates are rendered exactly once
// (same builder discipline, validating them even though no file is
// written) and idempotency keys use the canonical formula.
func BuildRollbackSteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, opts BuildOptions, previousRelease string) ([]*agentv1.Step, error) {
	if pkg == nil {
		return nil, fmt.Errorf("deploy: nil package")
	}
	if strings.TrimSpace(previousRelease) == "" {
		return nil, fmt.Errorf("deploy: previous release directory is required")
	}
	systemdNode, hasSystemd := pkg.Runtimes["systemd"]
	composeNode, hasCompose := pkg.Runtimes["compose"]
	if !hasSystemd && !hasCompose {
		return nil, fmt.Errorf("deploy: package %s has no systemd or compose runtime to roll back", pkg.ID())
	}

	layout := NewLayout(pkg, opts.Instance)
	ctx := render.NewValidateContext(pkg, opts.Arch)
	for k, v := range opts.Params {
		ctx.Params[k] = v
	}
	ctx.Instance = render.InstanceInfo{Name: layout.Instance, Release: layout.Release, Shared: layout.Shared, Current: layout.Current}

	if _, err := renderTemplates(templates, ctx); err != nil {
		return nil, err
	}
	sb := &stepSet{}

	// 1. Point current back at the previous release.
	if err := sb.add("release.switch", "release.switch", map[string]any{
		"release": previousRelease, "current": layout.Current,
	}); err != nil {
		return nil, err
	}

	// 2. Restart the service through the current symlink.
	if hasSystemd {
		var rt systemdRuntime
		if err := systemdNode.Decode(&rt); err != nil {
			return nil, fmt.Errorf("deploy: parse runtimes.systemd: %w", err)
		}
		unitName := rt.Unit.Name
		if unitName == "" {
			unitName = unitPrefix + pkg.Metadata.Name
		}
		if err := checkUnitName(unitName); err != nil {
			return nil, err
		}
		if err := sb.add("systemd.restart:"+unitName+".service", "systemd.restart", map[string]any{
			"unit": unitName + ".service",
		}); err != nil {
			return nil, err
		}
	} else {
		rt, err := pkgformat.ParseCompose(composeNode)
		if err != nil {
			return nil, fmt.Errorf("deploy: parse runtimes.compose: %w", err)
		}
		composeDest, err := rollbackComposeDest(rt)
		if err != nil {
			return nil, err
		}
		if err := sb.add("compose.up", "compose.up", map[string]any{
			"project": layout.Instance, "file": path.Join(layout.Current, composeDest),
		}); err != nil {
			return nil, err
		}
	}

	// 3. Readiness probe, when declared.
	if rn, ok := pkg.Health["readiness"]; ok {
		args, err := readinessArgs(&rn, ctx)
		if err != nil {
			return nil, err
		}
		if err := sb.add("health.wait", "health.wait", args); err != nil {
			return nil, err
		}
	}
	return sb.steps, nil
}

// rollbackComposeDest resolves the compose file destination with the same
// convention as BuildComposeSteps: exactly one file whose base name is a
// recognized compose file name, and it must not live in shared/.
func rollbackComposeDest(rt *pkgformat.ComposeRuntime) (string, error) {
	composeDest := ""
	for _, f := range rt.Files {
		if !composeFileNames[path.Base(f.Dest)] {
			continue
		}
		if composeDest != "" {
			return "", fmt.Errorf("deploy: compose runtime declares more than one compose file (%q and %q)", composeDest, f.Dest)
		}
		if strings.HasPrefix(f.Dest, "shared/") {
			return "", fmt.Errorf("deploy: compose file %q must not live in the shared directory", f.Dest)
		}
		composeDest = f.Dest
	}
	if composeDest == "" {
		return "", fmt.Errorf("deploy: compose runtime declares no compose file (docker-compose.yml)")
	}
	return composeDest, nil
}
