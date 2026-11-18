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
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// ParamSpec describes one package parameter: the JSON Schema subset type
// and default plus the opsx extension keywords of docs/specs/03-package-format.md
// section 5 (secret/scope/siteKey/generate/immutable/rotate/backup).
// Required is derived from the schema's top-level required list.
type ParamSpec struct {
	Name      string
	Type      string // string/integer/number/boolean/array/object/file; "" when unconstrained
	Secret    bool   // write-only: never returned by the API, masked in logs
	Scope     string // "" (instance, default) or "site"
	SiteKey   string // global name shared across packages when Scope is "site"
	Generate  string // random32/random64/hex64/pkcs12/tls-cert/...; open vocabulary
	Immutable bool   // once generated, never modified or regenerated
	Rotate    string // "" or "dual" (keep the previous value on rotation)
	Backup    string // "" or "required" (must be covered by site backup)
	Default   any    // schema default, nil when absent
	Required  bool   // listed in the schema's top-level required list
}

// RequireSpec declares one dependency on another instance or external
// service (spec 03 section 9.1). At deploy time the dependency name is
// bound to a target whose provides matches and whose version satisfies
// the constraint; optional dependencies may stay unbound.
type RequireSpec struct {
	Provides string `yaml:"provides"`
	Version  string `yaml:"version"`
	Optional bool   `yaml:"optional"`
}

// StringList is a list of strings that also accepts a single scalar
// string in YAML, so manifests may write either "provides: docker" or
// "provides: [docker, container-runtime]". JSON consumers always see an
// array.
type StringList []string

// UnmarshalYAML implements the yaml.Unmarshaler interface, accepting a
// single string, a list of strings, or null (empty list).
func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			*s = nil
			return nil
		}
		var v string
		if err := n.Decode(&v); err != nil {
			return fmt.Errorf("pkgformat: provides: %w", err)
		}
		*s = StringList{v}
		return nil
	case yaml.SequenceNode:
		var v []string
		if err := n.Decode(&v); err != nil {
			return fmt.Errorf("pkgformat: provides: %w", err)
		}
		*s = StringList(v)
		return nil
	default:
		return fmt.Errorf("pkgformat: provides must be a string or a list of strings, got %s node", yamlKindName(n.Kind))
	}
}

// paramTypes is the closed type vocabulary of the JSON Schema subset
// (spec 03 section 5), including the file extension type.
var paramTypes = []string{"string", "integer", "number", "boolean", "array", "object", "file"}

// ParseParamSpecs extracts the parameter specs from a params JSON Schema
// node (properties.* plus the top-level required list). A zero, null or
// property-less schema yields an empty map. Keyword shapes and the
// closed vocabularies (type/scope/rotate/backup) are checked here; the
// cross-field rules of spec 03 section 20 are enforced by Validate.
func ParseParamSpecs(n yaml.Node) (map[string]ParamSpec, error) {
	node := &n
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return map[string]ParamSpec{}, nil
		}
		node = node.Content[0]
	}
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node.Kind == 0 || (node.Kind == yaml.ScalarNode && node.Tag == "!!null") {
		return map[string]ParamSpec{}, nil
	}
	var schema map[string]any
	if err := node.Decode(&schema); err != nil {
		return nil, fmt.Errorf("pkgformat: params schema: %w", err)
	}
	if schema == nil {
		return map[string]ParamSpec{}, nil
	}

	var props map[string]any
	if raw, ok := schema["properties"]; ok && raw != nil {
		props, ok = raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("pkgformat: params.properties must be a mapping")
		}
	}
	specs := make(map[string]ParamSpec, len(props))
	for name, raw := range props {
		prop, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("pkgformat: params.properties.%s must be a mapping", name)
		}
		spec, err := parseParamSpec(name, prop)
		if err != nil {
			return nil, err
		}
		specs[name] = spec
	}

	if raw, ok := schema["required"]; ok && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("pkgformat: params.required must be a list of parameter names")
		}
		for _, item := range list {
			name, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("pkgformat: params.required entries must be parameter names, got %v", item)
			}
			spec, ok := specs[name]
			if !ok {
				return nil, fmt.Errorf("pkgformat: params.required references undeclared parameter %q", name)
			}
			spec.Required = true
			specs[name] = spec
		}
	}
	return specs, nil
}

// parseParamSpec extracts one properties.* entry. Unmodeled schema
// keywords (pattern, enum, minimum, items, description, ...) are ignored
// here; value validation against them lives in ValidateValues.
func parseParamSpec(name string, prop map[string]any) (ParamSpec, error) {
	spec := ParamSpec{Name: name, Default: prop["default"]}

	if raw, ok := prop["type"]; ok {
		typ, ok := raw.(string)
		if !ok {
			return ParamSpec{}, fmt.Errorf("pkgformat: params.properties.%s.type must be a string", name)
		}
		if !slices.Contains(paramTypes, typ) {
			return ParamSpec{}, fmt.Errorf("pkgformat: params.properties.%s: unknown type %q", name, typ)
		}
		spec.Type = typ
	}
	for _, kw := range []struct {
		key string
		dst *bool
	}{
		{"secret", &spec.Secret},
		{"immutable", &spec.Immutable},
	} {
		if raw, ok := prop[kw.key]; ok {
			b, ok := raw.(bool)
			if !ok {
				return ParamSpec{}, fmt.Errorf("pkgformat: params.properties.%s.%s must be a boolean", name, kw.key)
			}
			*kw.dst = b
		}
	}

	// str extracts an optional string keyword, optionally restricted to
	// a closed vocabulary.
	str := func(key string, dst *string, allowed ...string) error {
		raw, ok := prop[key]
		if !ok {
			return nil
		}
		s, ok := raw.(string)
		if !ok {
			return fmt.Errorf("pkgformat: params.properties.%s.%s must be a string", name, key)
		}
		if len(allowed) > 0 && !slices.Contains(allowed, s) {
			return fmt.Errorf("pkgformat: params.properties.%s.%s must be one of %v, got %q", name, key, allowed, s)
		}
		*dst = s
		return nil
	}
	if err := str("siteKey", &spec.SiteKey); err != nil {
		return ParamSpec{}, err
	}
	// generate is an open vocabulary (spec 03 section 5: "等"); unknown
	// generators are rejected at generation time, not at parse time.
	if err := str("generate", &spec.Generate); err != nil {
		return ParamSpec{}, err
	}
	if err := str("rotate", &spec.Rotate, "", "dual"); err != nil {
		return ParamSpec{}, err
	}
	if err := str("backup", &spec.Backup, "", "required"); err != nil {
		return ParamSpec{}, err
	}
	if raw, ok := prop["scope"]; ok {
		s, ok := raw.(string)
		if !ok {
			return ParamSpec{}, fmt.Errorf("pkgformat: params.properties.%s.scope must be a string", name)
		}
		switch s {
		case "", "instance":
			spec.Scope = ""
		case "site":
			spec.Scope = "site"
		default:
			return ParamSpec{}, fmt.Errorf("pkgformat: params.properties.%s.scope must be instance or site, got %q", name, s)
		}
	}
	return spec, nil
}
