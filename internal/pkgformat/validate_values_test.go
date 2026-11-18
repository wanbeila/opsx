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
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// vvTestSchema parses a JSON Schema subset document into a yaml.Node for
// ValidateValues tests.
func vvTestSchema(t *testing.T, s string) yaml.Node {
	t.Helper()
	var n yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(s), &n))
	return n
}

func TestValidateValuesTypes(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  s: { type: string }
  i: { type: integer }
  n: { type: number }
  b: { type: boolean }
  f: { type: file }
`)

	t.Run("valid", func(t *testing.T) {
		require.NoError(t, ValidateValues(schema, map[string]any{
			"s": "hello", "i": 3, "n": 1.5, "b": true, "f": "file-content",
		}))
	})

	t.Run("integer rejects fraction and string", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"i": 1.5}))
		require.Error(t, ValidateValues(schema, map[string]any{"i": "1"}))
	})

	t.Run("integer accepts whole float", func(t *testing.T) {
		// JSON Schema treats 1.0 as an integer.
		require.NoError(t, ValidateValues(schema, map[string]any{"i": 1.0}))
	})

	t.Run("boolean rejects string", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"b": "true"}))
		require.Error(t, ValidateValues(schema, map[string]any{"b": 1}))
	})

	t.Run("string rejects non-string", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"s": 123}))
	})

	t.Run("number rejects string", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"n": "1.5"}))
		require.NoError(t, ValidateValues(schema, map[string]any{"n": 2}))
	})

	t.Run("file behaves like string", func(t *testing.T) {
		require.NoError(t, ValidateValues(schema, map[string]any{"f": "abc"}))
		require.Error(t, ValidateValues(schema, map[string]any{"f": 123}))
	})
}

func TestValidateValuesMinMax(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  port: { type: integer, minimum: 1, maximum: 65535 }
  ratio: { type: number, minimum: 0, maximum: 1 }
`)
	require.NoError(t, ValidateValues(schema, map[string]any{"port": 8080, "ratio": 0.5}))
	require.NoError(t, ValidateValues(schema, map[string]any{"port": 1}))
	require.NoError(t, ValidateValues(schema, map[string]any{"port": 65535}))
	require.Error(t, ValidateValues(schema, map[string]any{"port": 0}))
	require.Error(t, ValidateValues(schema, map[string]any{"port": 65536}))
	require.Error(t, ValidateValues(schema, map[string]any{"ratio": 1.5}))
	require.Error(t, ValidateValues(schema, map[string]any{"ratio": -0.1}))
}

func TestValidateValuesRequired(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  a: { type: string }
  b: { type: string }
required: [a]
`)
	require.NoError(t, ValidateValues(schema, map[string]any{"a": "x"}))
	require.NoError(t, ValidateValues(schema, map[string]any{"a": "x", "b": "y"}))
	require.Error(t, ValidateValues(schema, map[string]any{"b": "y"}))
	require.Error(t, ValidateValues(schema, map[string]any{}))
	require.Error(t, ValidateValues(schema, nil))
}

func TestValidateValuesPatternEnum(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  jvm_heap: { type: string, pattern: "^[0-9]+[mg]$" }
  mode: { type: string, enum: [fast, safe] }
  level: { type: integer, enum: [1, 2, 3] }
`)
	require.NoError(t, ValidateValues(schema, map[string]any{"jvm_heap": "512m", "mode": "fast", "level": 2}))
	require.NoError(t, ValidateValues(schema, map[string]any{"jvm_heap": "1g"}))
	require.Error(t, ValidateValues(schema, map[string]any{"jvm_heap": "512"}))
	require.Error(t, ValidateValues(schema, map[string]any{"jvm_heap": "abc"}))
	require.Error(t, ValidateValues(schema, map[string]any{"jvm_heap": "512M"}))
	require.Error(t, ValidateValues(schema, map[string]any{"mode": "slow"}))
	require.Error(t, ValidateValues(schema, map[string]any{"level": 4}))
	// Numeric enum comparison tolerates int/float representation differences.
	require.NoError(t, ValidateValues(schema, map[string]any{"level": 2.0}))
}

func TestValidateValuesUnknownKey(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  a: { type: string }
`)
	require.NoError(t, ValidateValues(schema, map[string]any{"a": "x"}))
	err := ValidateValues(schema, map[string]any{"a": "x", "evil": "y"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "evil")
}

func TestValidateValuesNested(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  tls:
    type: object
    properties:
      cert: { type: string }
      port: { type: integer, minimum: 1 }
    required: [cert]
  mirrors:
    type: array
    items: { type: string }
`)

	t.Run("valid", func(t *testing.T) {
		require.NoError(t, ValidateValues(schema, map[string]any{
			"tls":     map[string]any{"cert": "PEM", "port": 443},
			"mirrors": []any{"a", "b"},
		}))
	})

	t.Run("nested required missing", func(t *testing.T) {
		err := ValidateValues(schema, map[string]any{
			"tls": map[string]any{"port": 443},
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "cert")
	})

	t.Run("nested bound violated", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{
			"tls": map[string]any{"cert": "PEM", "port": 0},
		}))
	})

	t.Run("nested unknown key", func(t *testing.T) {
		err := ValidateValues(schema, map[string]any{
			"tls": map[string]any{"cert": "PEM", "extra": 1},
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "extra")
	})

	t.Run("array item type", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{
			"mirrors": []any{"a", 1},
		}))
		require.NoError(t, ValidateValues(schema, map[string]any{"mirrors": []any{}}))
	})

	t.Run("array expects slice", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"mirrors": "not-array"}))
	})

	t.Run("object expects map", func(t *testing.T) {
		require.Error(t, ValidateValues(schema, map[string]any{"tls": "not-object"}))
	})
}

func TestValidateValuesEmptySchema(t *testing.T) {
	// A package without params declares an empty schema: values must be empty.
	require.NoError(t, ValidateValues(yaml.Node{}, nil))
	require.NoError(t, ValidateValues(yaml.Node{}, map[string]any{}))
	require.Error(t, ValidateValues(yaml.Node{}, map[string]any{"a": 1}))

	// An object schema without properties declares no keys: any key is unknown.
	schema := vvTestSchema(t, `type: object`)
	require.NoError(t, ValidateValues(schema, map[string]any{}))
	require.Error(t, ValidateValues(schema, map[string]any{"a": 1}))
}

func TestValidateValuesCollectsAllErrors(t *testing.T) {
	schema := vvTestSchema(t, `
type: object
properties:
  a: { type: integer }
  b: { type: string }
required: [c]
`)
	err := ValidateValues(schema, map[string]any{
		"a":     "not-int", // wrong type
		"b":     42,        // wrong type
		"ghost": true,      // unknown key
		// required "c" missing
	})
	require.Error(t, err)
	msg := err.Error()
	require.Contains(t, msg, "a")
	require.Contains(t, msg, "b")
	require.Contains(t, msg, "ghost")
	require.Contains(t, msg, "c")
}
