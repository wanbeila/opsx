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

// Package pkgformat parses and structurally validates opsx installation
// package manifests (package.yaml) and artifact locks (artifacts.lock).
// It covers the M2 subset of docs/specs/03-package-format.md; fields outside
// the modeled subset are tolerated so the format can evolve. Template
// rendering validation is deliberately out of scope (see internal/render).
package pkgformat

import (
	"fmt"

	"go.yaml.in/yaml/v3"
)

const (
	// APIGroup is the fixed apiVersion group name (spec D-56).
	APIGroup = "opsx.suaniao.tech"
	// APIVersion is the only apiVersion version accepted in M2.
	APIVersion = "v1alpha1"
)

// Package is the modeled subset of a package.yaml manifest. Unmodeled
// fields are ignored on parse. Jobs is kept raw and interpreted by
// ParseJobs. Hooks is read only so a non-empty map can require
// two-person approval; the scripts are not run.
type Package struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name     string            `yaml:"name"`
		Version  string            `yaml:"version"`
		Revision int               `yaml:"revision"`
		Title    map[string]string `yaml:"title"`
	} `yaml:"metadata"`
	Platforms []string               `yaml:"platforms"`
	Scope     string                 `yaml:"scope"`     // instance (default) or node
	Role      string                 `yaml:"role"`      // gateway marks the site gateway package (spec 12)
	Gateway   *GatewaySpec           `yaml:"gateway"`   // routes contributed to the site gateway (spec 12)
	Provides  StringList             `yaml:"provides"`  // capability names; empty defaults to the package name at consumption
	Requires  map[string]RequireSpec `yaml:"requires"`  // dependencies bound at deploy time (spec 9.1)
	Uses      []string               `yaml:"uses"`      // referenced config groups (spec 8)
	Params    yaml.Node              `yaml:"params"`    // JSON Schema subset; extension keywords parsed by ParseParamSpecs
	Outputs   map[string]string      `yaml:"outputs"`   // template values exposed to dependents (spec 4)
	Cluster   yaml.Node              `yaml:"cluster"`   // role counts, init builtin, mode and failover (spec 13)
	Runtimes  map[string]yaml.Node   `yaml:"runtimes"`  // systemd/compose/static; at least one required
	Resources yaml.Node              `yaml:"resources"` // memory/cpu request+limit (spec 7.3); stored, not validated in M2
	Preflight []yaml.Node            `yaml:"preflight"`
	Health    map[string]yaml.Node   `yaml:"health"`
	Metrics   []MetricTarget         `yaml:"metrics"` // scrape targets (spec 03); nil when the key is absent
	Upgrade   struct {
		From     string `yaml:"from"`
		Rollback string `yaml:"rollback"`
	} `yaml:"upgrade"`
	Hooks map[string]yaml.Node `yaml:"hooks"`
	Jobs  yaml.Node            `yaml:"jobs"` // scheduled jobs; parsed by ParseJobs
}

// MetricTarget is one scrape target declared by a package. Port is kept
// as a string because manifests use either a template or a bare integer
// (spec 03 section 17). Path is empty when omitted; the caller supplies
// the default /metrics.
type MetricTarget struct {
	Port      string `yaml:"port"`
	Path      string `yaml:"path"`
	Companion string `yaml:"companion"`
}

// UnmarshalYAML accepts a string or integer port. A bare integer such as
// 9187 is the form used by companion exporter examples.
func (m *MetricTarget) UnmarshalYAML(node *yaml.Node) error {
	var raw struct {
		Port      yaml.Node `yaml:"port"`
		Path      string    `yaml:"path"`
		Companion string    `yaml:"companion"`
	}
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("pkgformat: metrics target: %w", err)
	}
	switch raw.Port.Kind {
	case 0:
	case yaml.ScalarNode:
		m.Port = raw.Port.Value
	default:
		return fmt.Errorf("pkgformat: metrics.port must be a string or integer")
	}
	m.Path = raw.Path
	m.Companion = raw.Companion
	return nil
}

// ID returns the package identity name-version-revision, for example
// "docker-engine-29.9.3-1".
func (p *Package) ID() string {
	return fmt.Sprintf("%s-%s-%d", p.Metadata.Name, p.Metadata.Version, p.Metadata.Revision)
}

// HookBuiltin returns the builtin name of one hook. A missing hook
// returns an empty name and a nil error.
func HookBuiltin(hooks map[string]yaml.Node, name string) (string, error) {
	node, ok := hooks[name]
	if !ok || node.Kind == 0 {
		return "", nil
	}
	var body struct {
		Builtin string `yaml:"builtin"`
	}
	if err := node.Decode(&body); err != nil {
		return "", fmt.Errorf("pkgformat: hook %s: %w", name, err)
	}
	return body.Builtin, nil
}

// ParsePackage decodes a package.yaml manifest. Unknown fields are
// tolerated; structural checks are performed separately by Validate.
func ParsePackage(b []byte) (*Package, error) {
	var p Package
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("pkgformat: parse package.yaml: %w", err)
	}
	return &p, nil
}
