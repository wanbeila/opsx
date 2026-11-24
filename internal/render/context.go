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

package render

import (
	"fmt"
	"sort"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"go.yaml.in/yaml/v3"
)

// NodeInfo describes the node a package would be installed on.
type NodeInfo struct {
	IP       string
	Hostname string
	Arch     string
	OS       string
}

// InstanceInfo describes the target instance's identity and directories
// (see docs/specs/01-architecture.md section 4). Current is the symlink
// services reference; release.switch points it at Release.
type InstanceInfo struct {
	Name    string
	Release string
	Shared  string
	Current string
}

// SiteInfo describes the site the node belongs to.
type SiteInfo struct {
	Name   string
	Domain string
}

// ClusterMember is one member of a cluster role. Templates address it as
// .Members.<role>[i]; Node is a map so .Node.ip is the member address.
type ClusterMember struct {
	Node  map[string]string
	Role  string
	Index int
}

// ValidateContext is the template context used to validate package
// templates at import time: real param defaults plus deterministic
// placeholder values for everything else.
type ValidateContext struct {
	Params   map[string]any
	Config   map[string]any
	Deps     map[string]any
	Needs    map[string]any
	Members  map[string][]ClusterMember
	Node     NodeInfo
	Instance InstanceInfo
	Site     SiteInfo
	Version  string
	Arch     string
}

// NewValidateContext builds a validation context for p targeting arch.
// Params are the declared defaults extracted from p.Params (JSON Schema
// properties.*.default); params without a default are absent, so templates
// referencing them fail validation. Node/Instance/Site and the remaining
// maps are placeholders.
func NewValidateContext(p *pkgformat.Package, arch string) ValidateContext {
	return ValidateContext{
		Params:  paramDefaults(&p.Params),
		Config:  map[string]any{},
		Deps:    map[string]any{},
		Needs:   map[string]any{},
		Members: map[string][]ClusterMember{},
		Node: NodeInfo{
			IP:       "127.0.0.1",
			Hostname: "opsx-validate",
			Arch:     arch,
			OS:       "linux",
		},
		Instance: InstanceInfo{
			Name:    "validate",
			Release: fmt.Sprintf("/opt/opsx/apps/validate/releases/%s-%d", p.Metadata.Version, p.Metadata.Revision),
			Shared:  "/opt/opsx/apps/validate/shared",
			Current: "/opt/opsx/apps/validate/current",
		},
		Site: SiteInfo{
			Name:   "validate",
			Domain: "validate.local",
		},
		Version: p.Metadata.Version,
		Arch:    arch,
	}
}

// ValidateTemplates renders every template in templates (keyed by name,
// e.g. "templates/daemon.json.tmpl") against a validation context built
// from p. Templates are checked in sorted name order; the first failure
// is returned wrapped with the template name.
func ValidateTemplates(p *pkgformat.Package, templates map[string]string) error {
	_, err := RenderValidateTemplates(p, templates)
	return err
}

// RenderValidateTemplates renders every template the same way as
// ValidateTemplates: sorted name order, NewValidateContext(p, "amd64").
// On success it returns the rendered text keyed by template name. On
// failure it returns a nil map and an error wrapped as
// render: template %q: %w. ValidateTemplates returns that same error.
func RenderValidateTemplates(p *pkgformat.Package, templates map[string]string) (map[string]string, error) {
	ctx := NewValidateContext(p, "amd64")
	names := make([]string, 0, len(templates))
	for name := range templates {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]string, len(names))
	for _, name := range names {
		rendered, err := Render(templates[name], ctx)
		if err != nil {
			return nil, fmt.Errorf("render: template %q: %w", name, err)
		}
		out[name] = rendered
	}
	return out, nil
}

// paramDefaults extracts properties.*.default from a params JSON Schema
// node. Undeclared, non-mapping or malformed schemas yield an empty map;
// individual properties without a usable default are skipped.
func paramDefaults(n *yaml.Node) map[string]any {
	out := map[string]any{}
	if n == nil {
		return out
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return out
		}
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return out
	}
	props := mappingValue(n, "properties")
	if props == nil || props.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(props.Content); i += 2 {
		key, val := props.Content[i], props.Content[i+1]
		if key.Kind != yaml.ScalarNode || val.Kind != yaml.MappingNode {
			continue
		}
		def := mappingValue(val, "default")
		if def == nil {
			continue
		}
		var v any
		if err := def.Decode(&v); err != nil {
			continue
		}
		out[key.Value] = v
	}
	return out
}

// mappingValue returns the value node for key in a mapping node, or nil.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
