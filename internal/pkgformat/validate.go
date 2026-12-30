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

package pkgformat

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// sha256Hex matches the canonical lowercase hex encoding of a SHA-256
// digest, as produced by hex.EncodeToString and used for artifact names.
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate performs structural checks on a parsed package and its artifact
// lock: apiVersion group/version, kind, metadata, platforms, scope, at least
// one runtime, health.readiness, rollback strategy, parameter extension
// rules (spec 03 section 20.3/20.4: scope:site requires siteKey, immutable
// forbids rotate), requires.provides presence and lock entry integrity.
// It does not render templates (internal/render does that). A nil lock is
// treated as having no artifact entries.
func Validate(p *Package, l *Lock) error {
	if p == nil {
		return errors.New("pkgformat: nil package")
	}
	group, version, ok := strings.Cut(p.APIVersion, "/")
	if !ok || group != APIGroup {
		return fmt.Errorf("pkgformat: apiVersion %q: group must be %s", p.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return fmt.Errorf("pkgformat: apiVersion %q: version must be %s", p.APIVersion, APIVersion)
	}
	if p.Kind != "Package" {
		return fmt.Errorf("pkgformat: kind must be Package, got %q", p.Kind)
	}
	if p.Metadata.Name == "" {
		return errors.New("pkgformat: metadata.name is required")
	}
	if p.Metadata.Version == "" {
		return errors.New("pkgformat: metadata.version is required")
	}
	if p.Metadata.Revision < 1 {
		return fmt.Errorf("pkgformat: metadata.revision must be >= 1, got %d", p.Metadata.Revision)
	}
	if len(p.Platforms) == 0 {
		return errors.New("pkgformat: platforms must not be empty")
	}
	for _, platform := range p.Platforms {
		osName, arch, ok := strings.Cut(platform, "/")
		if !ok || osName == "" || arch == "" || strings.Contains(arch, "/") {
			return fmt.Errorf("pkgformat: platform %q must have form os/arch", platform)
		}
	}
	switch p.Scope {
	case "", "instance", "node":
	default:
		return fmt.Errorf("pkgformat: scope must be instance or node, got %q", p.Scope)
	}
	if len(p.Runtimes) == 0 {
		return errors.New("pkgformat: at least one runtime is required")
	}
	if _, ok := p.Health["readiness"]; !ok {
		return errors.New("pkgformat: health.readiness is required")
	}
	switch p.Upgrade.Rollback {
	case "", "switch", "restore_required", "none":
	default:
		return fmt.Errorf("pkgformat: upgrade.rollback must be switch, restore_required or none, got %q", p.Upgrade.Rollback)
	}
	if _, err := AppFileRoots(p.Hooks); err != nil {
		return err
	}
	specs, err := ParseParamSpecs(p.Params)
	if err != nil {
		return err
	}
	for name, spec := range specs {
		if spec.Scope == "site" && spec.SiteKey == "" {
			return fmt.Errorf("pkgformat: param %q: scope: site requires siteKey", name)
		}
		if spec.Immutable && spec.Rotate != "" {
			return fmt.Errorf("pkgformat: param %q: immutable parameters must not declare rotate", name)
		}
	}
	for name, req := range p.Requires {
		if req.Provides == "" {
			return fmt.Errorf("pkgformat: requires.%s: provides is required", name)
		}
	}
	if l != nil {
		for name, entry := range l.Artifacts {
			if !sha256Hex.MatchString(entry.SHA256) {
				return fmt.Errorf("pkgformat: artifact %q: sha256 must be 64 lowercase hex chars, got %q", name, entry.SHA256)
			}
			if entry.Size <= 0 {
				return fmt.Errorf("pkgformat: artifact %q: size must be > 0, got %d", name, entry.Size)
			}
		}
	}
	return nil
}
