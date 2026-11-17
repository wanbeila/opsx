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

// Package render provides the whitelist-function template renderer used
// for package file templates. Only the 21 functions in FuncMap are
// available; any other function (env, expandenv, ...) fails at parse time,
// so untrusted package templates cannot reach the host environment.
package render

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"text/template"

	"go.yaml.in/yaml/v3"
)

// FuncMap returns the whitelist of template functions available to package
// templates. Semantics follow the same-named Helm sprig functions, but are
// implemented here without a sprig dependency. A fresh map is returned on
// every call so callers cannot mutate shared state.
func FuncMap() template.FuncMap {
	return template.FuncMap{
		// default d v: return d when v is empty (nil/""/0/false/empty collection).
		"default": func(d, v any) any {
			if isEmpty(v) {
				return d
			}
			return v
		},
		// required msg v: fail with msg when v is empty.
		"required": func(msg string, v any) (any, error) {
			if isEmpty(v) {
				return nil, errors.New(msg)
			}
			return v, nil
		},
		"quote":  func(v any) string { return strconv.Quote(strval(v)) },
		"squote": func(v any) string { return "'" + strval(v) + "'" },
		"b64enc": func(v any) string { return base64.StdEncoding.EncodeToString([]byte(strval(v))) },
		"b64dec": func(v any) (string, error) {
			b, err := base64.StdEncoding.DecodeString(strval(v))
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
		"toYaml":  toYaml,
		"toJson":  toJson,
		"indent":  indent,
		"nindent": func(n int, s string) string { return "\n" + indent(n, s) },
		"join":    join,
		"upper":   func(v any) string { return strings.ToUpper(strval(v)) },
		"lower":   func(v any) string { return strings.ToLower(strval(v)) },
		"trim":    func(v any) string { return strings.TrimSpace(strval(v)) },
		"replace": func(old, new, s string) string { return strings.ReplaceAll(s, old, new) },
		// contains substr s / hasPrefix prefix s: argument order matches sprig.
		"contains":  func(substr, s string) bool { return strings.Contains(s, substr) },
		"hasPrefix": func(prefix, s string) bool { return strings.HasPrefix(s, prefix) },
		"hasKey":    func(m map[string]any, k string) bool { _, ok := m[k]; return ok },
		"list":      func(v ...any) []any { return v },
		"dict":      dict,
		"hostport":  hostport,
	}
}

// Render executes tmpl against ctx using the whitelist FuncMap. Missing
// map keys are errors (Option "missingkey=error"); parse and execution
// errors are wrapped and returned.
func Render(tmpl string, ctx any) (string, error) {
	t, err := template.New("render").Funcs(FuncMap()).Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("render: parse: %w", err)
	}
	var buf strings.Builder
	if err := t.Execute(&buf, ctx); err != nil {
		return "", fmt.Errorf("render: execute: %w", err)
	}
	return buf.String(), nil
}

// toYaml marshals v to YAML with the trailing newline trimmed.
func toYaml(v any) (string, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

// toJson marshals v to compact JSON.
func toJson(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// indent prefixes every line of s with n spaces.
func indent(n int, s string) string {
	if n < 0 {
		n = 0
	}
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

// join concatenates the elements of a list with sep.
func join(sep string, v any) (string, error) {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || (rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array) {
		return "", fmt.Errorf("join: expected a list, got %T", v)
	}
	parts := make([]string, rv.Len())
	for i := range parts {
		parts[i] = strval(rv.Index(i).Interface())
	}
	return strings.Join(parts, sep), nil
}

// dict builds a map from alternating key/value arguments. Keys are
// stringified; a dangling final key gets an empty-string value (sprig
// behavior).
func dict(kv ...any) map[string]any {
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		key := strval(kv[i])
		if i+1 >= len(kv) {
			m[key] = ""
			continue
		}
		m[key] = kv[i+1]
	}
	return m
}

// hostport joins host and port into a dial address, bracketing IPv6
// literals (any host containing ":"). port may be an int or a string.
func hostport(host string, port any) string {
	p := strval(port)
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + p
	}
	return host + ":" + p
}

// isEmpty reports whether v is the zero value of its kind, following
// sprig's "empty" semantics: nil, "", 0, false and empty collections are
// empty; structs are never empty.
func isEmpty(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Array, reflect.Slice, reflect.Map, reflect.String:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	case reflect.Complex64, reflect.Complex128:
		return rv.Complex() == 0
	case reflect.Ptr, reflect.Interface, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return rv.IsNil()
	default:
		return false
	}
}

// strval converts v to its string representation (sprig semantics).
func strval(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	case error:
		return v.Error()
	case fmt.Stringer:
		return v.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}
