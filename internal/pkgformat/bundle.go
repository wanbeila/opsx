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
	"strings"

	"go.yaml.in/yaml/v3"
)

// BundleComponent is one component of a product version: the package it
// installs and the rollback/replacement flags declared by the publisher
// (spec 03 section 18).
type BundleComponent struct {
	Package               string `yaml:"package"`
	Version               string `yaml:"version"`
	ReplaceableByExternal bool   `yaml:"replaceable_by_external"`
	IndependentRollback   bool   `yaml:"independent_rollback"`
}

// BundleStage is one ordered deployment stage; stages must cover every
// component exactly once (spec 03 section 18).
type BundleStage struct {
	Name       string   `yaml:"name"`
	Components []string `yaml:"components"`
}

// BundleUpgrade declares which installed versions may upgrade to this
// bundle (from, CheckVersion constraints) and the cross-service rollback
// boundary (rollback_boundary: "after_stage <name>", decision D-31).
type BundleUpgrade struct {
	From             []string `yaml:"from"`
	RollbackBoundary string   `yaml:"rollback_boundary"`
}

// TopologyPlace is the placement of one component in a scale template
// (decision D-36): count replicas optionally spread across nodes, or a
// cluster shape kept as a raw yaml.Node. Install places supported cluster
// shapes and rejects Redis Cluster sharding and PostgreSQL automatic failover.
type TopologyPlace struct {
	Count   int       `yaml:"count"`
	Spread  bool      `yaml:"spread"`
	Cluster yaml.Node `yaml:"cluster"`
}

// Topology is a named scale template: the node count it needs and the
// per-component placement.
type Topology struct {
	Nodes int                      `yaml:"nodes"`
	Place map[string]TopologyPlace `yaml:"place"`
}

// Bundle is a product version manifest (kind: Bundle, spec 03 section 18):
// a set of package components deployed in stages, with default bindings,
// upgrade constraints and scale templates. Unmodeled fields are ignored on
// parse.
type Bundle struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
	} `yaml:"metadata"`
	Components   map[string]BundleComponent   `yaml:"components"`
	ConfigGroups []string                     `yaml:"config_groups"`
	Bindings     map[string]map[string]string `yaml:"bindings"`
	Stages       []BundleStage                `yaml:"stages"`
	Upgrade      BundleUpgrade                `yaml:"upgrade"`
	Topologies   map[string]Topology          `yaml:"topologies"`
}

// ParseBundle decodes and structurally validates a Bundle manifest:
// components are non-empty with package/version required; stages cover
// every component exactly once; bindings reference known components on
// both sides; rollback_boundary names an existing stage; topology places
// reference known components with count >= 1 (cluster shapes excepted) and
// nodes >= 1; every upgrade.from entry is a parseable version constraint.
func ParseBundle(b []byte) (*Bundle, error) {
	bundle := Bundle{}
	if err := yaml.Unmarshal(b, &bundle); err != nil {
		return nil, fmt.Errorf("pkgformat: parse bundle: %w", err)
	}
	group, version, ok := strings.Cut(bundle.APIVersion, "/")
	if !ok || group != APIGroup {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: group must be %s", bundle.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: version must be %s", bundle.APIVersion, APIVersion)
	}
	if bundle.Kind != "Bundle" {
		return nil, fmt.Errorf("pkgformat: kind must be Bundle, got %q", bundle.Kind)
	}
	if bundle.Metadata.Name == "" {
		return nil, errors.New("pkgformat: metadata.name is required")
	}
	if bundle.Metadata.Version == "" {
		return nil, errors.New("pkgformat: metadata.version is required")
	}
	if len(bundle.Components) == 0 {
		return nil, errors.New("pkgformat: components must not be empty")
	}
	for name, comp := range bundle.Components {
		if comp.Package == "" {
			return nil, fmt.Errorf("pkgformat: components.%s.package is required", name)
		}
		if comp.Version == "" {
			return nil, fmt.Errorf("pkgformat: components.%s.version is required", name)
		}
	}

	// Stages must cover every component exactly once; stage names are
	// unique so rollback_boundary can reference them unambiguously.
	stageNames := make(map[string]bool, len(bundle.Stages))
	covered := make(map[string]int, len(bundle.Components))
	for i, stage := range bundle.Stages {
		if stage.Name == "" {
			return nil, fmt.Errorf("pkgformat: stages[%d].name is required", i)
		}
		if stageNames[stage.Name] {
			return nil, fmt.Errorf("pkgformat: duplicate stage name %q", stage.Name)
		}
		stageNames[stage.Name] = true
		for _, comp := range stage.Components {
			if _, ok := bundle.Components[comp]; !ok {
				return nil, fmt.Errorf("pkgformat: stages[%d] references unknown component %q", i, comp)
			}
			covered[comp]++
		}
	}
	for name := range bundle.Components {
		if covered[name] != 1 {
			return nil, fmt.Errorf("pkgformat: stages must cover component %q exactly once, got %d", name, covered[name])
		}
	}

	for source, targets := range bundle.Bindings {
		if _, ok := bundle.Components[source]; !ok {
			return nil, fmt.Errorf("pkgformat: bindings key %q is not a known component", source)
		}
		for key, target := range targets {
			if _, ok := bundle.Components[target]; !ok {
				return nil, fmt.Errorf("pkgformat: bindings[%s][%s] target %q is not a known component", source, key, target)
			}
		}
	}

	if boundary := bundle.Upgrade.RollbackBoundary; boundary != "" {
		name, ok := strings.CutPrefix(boundary, "after_stage ")
		if !ok || !stageNames[name] {
			return nil, fmt.Errorf("pkgformat: upgrade.rollback_boundary %q: must be \"after_stage <name>\" referencing an existing stage", boundary)
		}
	}
	for _, from := range bundle.Upgrade.From {
		for _, term := range strings.Fields(from) {
			if _, _, err := parseVersionTerm(term); err != nil {
				return nil, fmt.Errorf("pkgformat: upgrade.from %q: %w", from, err)
			}
		}
	}

	for name, topo := range bundle.Topologies {
		if topo.Nodes < 1 {
			return nil, fmt.Errorf("pkgformat: topologies.%s.nodes must be >= 1, got %d", name, topo.Nodes)
		}
		for comp, place := range topo.Place {
			if _, ok := bundle.Components[comp]; !ok {
				return nil, fmt.Errorf("pkgformat: topologies.%s.place references unknown component %q", name, comp)
			}
			if place.Cluster.Kind != 0 {
				// Cluster shape: preserved for the install layer to reject.
				continue
			}
			if place.Count < 1 {
				return nil, fmt.Errorf("pkgformat: topologies.%s.place.%s.count must be >= 1, got %d", name, comp, place.Count)
			}
		}
	}
	return &bundle, nil
}

// BoundaryStage returns the stage name referenced by upgrade.rollback_boundary
// ("after_stage <name>" yields "<name>"), or "" when no boundary is declared.
func (b *Bundle) BoundaryStage() string {
	name, _ := strings.CutPrefix(b.Upgrade.RollbackBoundary, "after_stage ")
	return name
}
