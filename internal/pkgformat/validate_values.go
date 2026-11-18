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
	"math"
	"reflect"
	"regexp"
	"sort"

	"go.yaml.in/yaml/v3"
)

// ValidateValues checks user-supplied parameter values against the JSON
// Schema subset described in docs/specs/03-package-format.md section 5. It
// supports type (string/integer/number/boolean/array/object, plus the file
// extension which behaves like string), required, enum, pattern,
// minimum/maximum, properties (recursive) and items. Keys present in values
// but not declared in properties are rejected to prevent injection. All
// violations are collected and returned together via errors.Join.
//
// An empty schema (zero-value node or empty document) means the package
// declares no parameters: values must then be empty, otherwise it is
// rejected. Secret parameter values are type-checked like any other value.
func ValidateValues(schema yaml.Node, values map[string]any) error {
	n := vvResolve(&schema)
	if n == nil || n.Kind == 0 {
		if len(values) != 0 {
			return fmt.Errorf("pkgformat: params schema is empty, but %d value(s) were provided", len(values))
		}
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("pkgformat: params schema must be a mapping, got %s node", yamlKindName(n.Kind))
	}
	return vvObject("params", n, values)
}

// vvResolve unwraps document and alias nodes, returning the underlying
// schema node. It returns nil for an empty document.
func vvResolve(n *yaml.Node) *yaml.Node {
	for n != nil {
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) == 0 {
				return nil
			}
			n = n.Content[0]
		case yaml.AliasNode:
			n = n.Alias
		default:
			return n
		}
	}
	return nil
}

// vvObject validates an object value against an object schema: it rejects
// undeclared keys, validates each declared key recursively and enforces the
// required list.
func vvObject(path string, n *yaml.Node, values map[string]any) error {
	var errs []error

	declared := map[string]*yaml.Node{}
	if props := vvKey(n, "properties"); props != nil && props.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(props.Content); i += 2 {
			key, sub := props.Content[i], props.Content[i+1]
			if key.Kind == yaml.ScalarNode {
				declared[key.Value] = sub
			}
		}
	}

	for _, key := range vvSortedKeys(values) {
		sub, ok := declared[key]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: unknown parameter %q", path, key))
			continue
		}
		if err := vvValue(path+"."+key, sub, values[key]); err != nil {
			errs = append(errs, err)
		}
	}

	if req := vvKey(n, "required"); req != nil && req.Kind == yaml.SequenceNode {
		for _, r := range req.Content {
			if r.Kind != yaml.ScalarNode {
				continue
			}
			if _, ok := values[r.Value]; !ok {
				errs = append(errs, fmt.Errorf("%s: missing required parameter %q", path, r.Value))
			}
		}
	}

	return errors.Join(errs...)
}

// vvValue validates a single value against its schema node, collecting every
// violation (type, pattern, bounds, enum, nested structure).
func vvValue(path string, n *yaml.Node, v any) error {
	n = vvResolve(n)
	if n == nil || n.Kind == 0 {
		return nil // no constraints declared for this value
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: schema must be a mapping, got %s node", path, yamlKindName(n.Kind))
	}

	var errs []error
	typ := ""
	if t := vvKey(n, "type"); t != nil && t.Kind == yaml.ScalarNode {
		typ = t.Value
	}

	switch typ {
	case "string", "file":
		s, ok := v.(string)
		if !ok {
			errs = append(errs, vvTypeError(path, typ, v))
		} else if p := vvKey(n, "pattern"); p != nil && p.Kind == yaml.ScalarNode {
			re, err := regexp.Compile(p.Value)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: invalid pattern %q: %v", path, p.Value, err))
			} else if !re.MatchString(s) {
				errs = append(errs, fmt.Errorf("%s: value %q does not match pattern %q", path, s, p.Value))
			}
		}
	case "integer", "number":
		f, ok := vvFloat(v)
		if !ok {
			errs = append(errs, vvTypeError(path, typ, v))
		} else {
			if typ == "integer" && math.Trunc(f) != f {
				errs = append(errs, fmt.Errorf("%s: value %v is not an integer", path, v))
			}
			if b := vvKey(n, "minimum"); b != nil {
				if bf, ok := vvNodeFloat(b); ok && f < bf {
					errs = append(errs, fmt.Errorf("%s: value %v is below minimum %v", path, v, bf))
				}
			}
			if b := vvKey(n, "maximum"); b != nil {
				if bf, ok := vvNodeFloat(b); ok && f > bf {
					errs = append(errs, fmt.Errorf("%s: value %v is above maximum %v", path, v, bf))
				}
			}
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			errs = append(errs, vvTypeError(path, typ, v))
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			errs = append(errs, vvTypeError(path, typ, v))
		} else if items := vvKey(n, "items"); items != nil {
			for i, el := range arr {
				if err := vvValue(fmt.Sprintf("%s[%d]", path, i), items, el); err != nil {
					errs = append(errs, err)
				}
			}
		}
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			errs = append(errs, vvTypeError(path, typ, v))
		} else if err := vvObject(path, n, m); err != nil {
			errs = append(errs, err)
		}
	case "":
		// No explicit type: still recurse into structured schemas when the
		// value shape matches, so properties/items are not silently skipped.
		if m, ok := v.(map[string]any); ok && vvKey(n, "properties") != nil {
			if err := vvObject(path, n, m); err != nil {
				errs = append(errs, err)
			}
		} else if arr, ok := v.([]any); ok {
			if items := vvKey(n, "items"); items != nil {
				for i, el := range arr {
					if err := vvValue(fmt.Sprintf("%s[%d]", path, i), items, el); err != nil {
						errs = append(errs, err)
					}
				}
			}
		}
	default:
		errs = append(errs, fmt.Errorf("%s: unsupported schema type %q", path, typ))
	}

	if enum := vvKey(n, "enum"); enum != nil && enum.Kind == yaml.SequenceNode {
		if !vvEnumContains(enum, v) {
			errs = append(errs, fmt.Errorf("%s: value %v is not in enum", path, v))
		}
	}

	return errors.Join(errs...)
}

// vvTypeError reports a value whose Go type does not match the schema type.
func vvTypeError(path, typ string, v any) error {
	return fmt.Errorf("%s: expected type %s, got %T (%v)", path, typ, v, v)
}

// vvKey returns the value node for key in a mapping node, or nil.
func vvKey(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// vvSortedKeys returns the map keys in sorted order for deterministic errors.
func vvSortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vvFloat converts numeric Go values to float64. Strings and booleans are
// never numeric, so integer/number checks reject them.
func vvFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

// vvNodeFloat decodes a scalar schema node (a minimum/maximum bound) to a
// float64.
func vvNodeFloat(n *yaml.Node) (float64, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0, false
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return 0, false
	}
	return vvFloat(v)
}

// vvEnumContains reports whether v equals any entry of the enum sequence.
func vvEnumContains(enum *yaml.Node, v any) bool {
	for _, item := range enum.Content {
		var ev any
		if err := item.Decode(&ev); err != nil {
			continue
		}
		if vvEqual(ev, v) {
			return true
		}
	}
	return false
}

// vvEqual compares two values, treating numeric types interchangeably so an
// int value matches a float64 enum entry (and vice versa).
func vvEqual(a, b any) bool {
	if af, ok := vvFloat(a); ok {
		bf, ok := vvFloat(b)
		return ok && af == bf
	}
	return reflect.DeepEqual(a, b)
}
