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
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// PreflightItem is one typed preflight check. Args holds the normalized
// JSON arguments consumed by the agent Probe executor; template strings
// inside values are preserved verbatim (rendering happens later, in the
// preflight runner).
type PreflightItem struct {
	Type string          // port_free|disk_free|kernel|cgroup|conflicts|clock|http
	Args json.RawMessage // normalized JSON arguments
}

// ParsePreflight normalizes the preflight forms of
// docs/specs/03-package-format.md section 17.4 into typed items:
//
//   - port_free: "8080" or 8080        → {"port":8080}
//   - kernel: ">=4.18"                 → {"constraint":">=4.18"}
//   - cgroup: v2_or_v1                 → {"mode":"v2_or_v1"}
//   - conflicts: [a, b]                → {"packages":["a","b"]}
//   - disk_free: {path: ..., min: ...} → mapping as-is
//   - http: {url: ...}                 → mapping as-is
//   - clock: {}                        → {}
//
// Scalar values that are not literal numbers (for example template
// strings such as "{{ .Params.http_port }}") are kept as strings.
// Unknown types and malformed entries are rejected.
func ParsePreflight(nodes []yaml.Node) ([]PreflightItem, error) {
	items := make([]PreflightItem, 0, len(nodes))
	for i := range nodes {
		item, err := parsePreflightItem(&nodes[i])
		if err != nil {
			return nil, fmt.Errorf("pkgformat: preflight[%d]: %w", i, err)
		}
		items = append(items, item)
	}
	return items, nil
}

// parsePreflightItem normalizes one single-key mapping entry.
func parsePreflightItem(n *yaml.Node) (PreflightItem, error) {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode || len(n.Content) != 2 {
		return PreflightItem{}, fmt.Errorf("each preflight item must be a single-key mapping, got %s node", yamlKindName(n.Kind))
	}
	typ := n.Content[0].Value
	val := n.Content[1]

	var args any
	switch typ {
	case "port_free":
		port, err := normalizePort(val)
		if err != nil {
			return PreflightItem{}, err
		}
		args = map[string]any{"port": port}
	case "kernel":
		s, err := preflightScalarString(val)
		if err != nil {
			return PreflightItem{}, err
		}
		args = map[string]any{"constraint": s}
	case "cgroup":
		s, err := preflightScalarString(val)
		if err != nil {
			return PreflightItem{}, err
		}
		args = map[string]any{"mode": s}
	case "conflicts":
		if val.Kind != yaml.SequenceNode {
			return PreflightItem{}, fmt.Errorf("conflicts must be a list of package names, got %s node", yamlKindName(val.Kind))
		}
		pkgs := make([]string, 0, len(val.Content))
		if err := val.Decode(&pkgs); err != nil {
			return PreflightItem{}, fmt.Errorf("conflicts: %w", err)
		}
		if pkgs == nil {
			pkgs = []string{}
		}
		args = map[string]any{"packages": pkgs}
	case "disk_free", "http":
		if val.Kind != yaml.MappingNode {
			return PreflightItem{}, fmt.Errorf("%s must be a mapping, got %s node", typ, yamlKindName(val.Kind))
		}
		var m map[string]any
		if err := val.Decode(&m); err != nil {
			return PreflightItem{}, fmt.Errorf("%s: %w", typ, err)
		}
		if m == nil {
			m = map[string]any{}
		}
		args = m
	case "clock":
		// clock takes no arguments; accept {} and the empty form "- clock:".
		emptyMapping := val.Kind == yaml.MappingNode && len(val.Content) == 0
		emptyScalar := val.Kind == yaml.ScalarNode && (val.Tag == "!!null" || val.Value == "")
		if !emptyMapping && !emptyScalar {
			return PreflightItem{}, fmt.Errorf("clock takes no arguments")
		}
		args = map[string]any{}
	case "docker_ready", "policy_manage":
		emptyScalar := val.Kind == yaml.ScalarNode && (val.Tag == "!!null" || val.Value == "")
		if emptyScalar {
			args = map[string]any{}
		} else if val.Kind == yaml.MappingNode {
			var m map[string]any
			if err := val.Decode(&m); err != nil {
				return PreflightItem{}, fmt.Errorf("%s: %w", typ, err)
			}
			if m == nil {
				m = map[string]any{}
			}
			args = m
		} else {
			return PreflightItem{}, fmt.Errorf("%s must be a mapping or empty, got %s node", typ, yamlKindName(val.Kind))
		}
	default:
		return PreflightItem{}, fmt.Errorf("unknown preflight type %q", typ)
	}

	b, err := json.Marshal(args)
	if err != nil {
		return PreflightItem{}, fmt.Errorf("%s: marshal args: %w", typ, err)
	}
	return PreflightItem{Type: typ, Args: b}, nil
}

// NormalizeRenderedPreflightArgs coerces rendered JSON preflight arguments to
// the exact JSON types and formats expected by agent probes (including older
// agents already deployed on remote nodes):
//   - port_free: stringified integers ({"port":"8080"}) -> int ({"port":8080})
//   - disk_free: human size aliases (1G/500M/2GB/1GiB) -> Ki/Mi/Gi/Ti
func NormalizeRenderedPreflightArgs(typ string, raw []byte) ([]byte, error) {
	switch typ {
	case "port_free":
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return raw, nil
		}
		if s, ok := obj["port"].(string); ok {
			if port, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				obj["port"] = port
				return json.Marshal(obj)
			}
		}
	case "disk_free":
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return raw, nil
		}
		if s, ok := obj["min"].(string); ok {
			if canon, changed := canonicalDiskSize(s); changed {
				obj["min"] = canon
				return json.Marshal(obj)
			}
		}
	}
	return raw, nil
}

// canonicalDiskSize rewrites common unit aliases (e.g. 1G, 500M, 2GB, 1GiB)
// into the Ki/Mi/Gi/Ti forms accepted by all agent versions.
func canonicalDiskSize(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return raw, false
	}
	upper := strings.ToUpper(s)
	for _, u := range []struct {
		suffix string
		canon  string
	}{
		{"TIB", "Ti"},
		{"GIB", "Gi"},
		{"MIB", "Mi"},
		{"KIB", "Ki"},
		{"TI", "Ti"},
		{"GI", "Gi"},
		{"MI", "Mi"},
		{"KI", "Ki"},
		{"TB", "Ti"},
		{"GB", "Gi"},
		{"MB", "Mi"},
		{"KB", "Ki"},
		{"T", "Ti"},
		{"G", "Gi"},
		{"M", "Mi"},
		{"K", "Ki"},
		{"B", ""},
	} {
		if strings.HasSuffix(upper, u.suffix) {
			numPart := strings.TrimSpace(s[:len(s)-len(u.suffix)])
			if _, err := strconv.ParseFloat(numPart, 64); err != nil {
				return raw, false
			}
			out := numPart + u.canon
			return out, out != raw
		}
	}
	return raw, false
}

// normalizePort turns a port_free value into a JSON number when it is a
// literal integer, and keeps any other scalar (template strings) verbatim.
func normalizePort(val *yaml.Node) (any, error) {
	if val.Kind != yaml.ScalarNode || val.Tag == "!!null" {
		return nil, fmt.Errorf("port_free must be a port number or template string, got %s node", yamlKindName(val.Kind))
	}
	if port, err := strconv.Atoi(val.Value); err == nil {
		return port, nil
	}
	return val.Value, nil
}

// preflightScalarString extracts a non-null scalar as a string, preserving
// template strings verbatim.
func preflightScalarString(val *yaml.Node) (string, error) {
	if val.Kind != yaml.ScalarNode || val.Tag == "!!null" {
		return "", fmt.Errorf("expected a scalar string, got %s node", yamlKindName(val.Kind))
	}
	return val.Value, nil
}

// yamlKindName renders a yaml node kind for error messages.
func yamlKindName(kind yaml.Kind) string {
	switch kind {
	case yaml.DocumentNode:
		return "document"
	case yaml.SequenceNode:
		return "sequence"
	case yaml.MappingNode:
		return "mapping"
	case yaml.ScalarNode:
		return "scalar"
	case yaml.AliasNode:
		return "alias"
	default:
		return "unknown"
	}
}
