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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
)

func TestRenderWhitelistFuncs(t *testing.T) {
	require.Len(t, FuncMap(), 21, "whitelist must contain exactly 21 functions")

	ctx := map[string]any{
		"Empty": "",
		"Zero":  0,
		"False": false,
		"Nil":   nil,
		"List":  []any{},
		"Set":   "value",
		"S":     "abc",
		"M":     map[string]any{"a": 1, "b": "x"},
	}
	tests := []struct {
		name string
		tmpl string
		want string
	}{
		{"default empty string", `{{ default "fallback" .Empty }}`, "fallback"},
		{"default zero", `{{ default 8080 .Zero }}`, "8080"},
		{"default false", `{{ default "yes" .False }}`, "yes"},
		{"default nil", `{{ default "d" .Nil }}`, "d"},
		{"default empty list", `{{ default "none" .List }}`, "none"},
		{"default keeps value", `{{ default "fallback" .Set }}`, "value"},
		{"required present", `{{ required "must be set" .Set }}`, "value"},
		{"quote", `{{ quote .S }}`, `"abc"`},
		{"quote escapes", `{{ quote "a\"b" }}`, `"a\"b"`},
		{"squote", `{{ squote .S }}`, `'abc'`},
		{"b64enc", `{{ b64enc .S }}`, "YWJj"},
		{"b64dec", `{{ b64dec "YWJj" }}`, "abc"},
		{"toYaml", `{{ toYaml .M }}`, "a: 1\nb: x"},
		{"toJson", `{{ toJson .M }}`, `{"a":1,"b":"x"}`},
		{"indent", `{{ indent 2 "a\nb" }}`, "  a\n  b"},
		{"nindent", `{{ nindent 2 "a\nb" }}`, "\n  a\n  b"},
		{"join", `{{ join "," (list "a" "b" "c") }}`, "a,b,c"},
		{"join ints", `{{ join "-" (list 1 2 3) }}`, "1-2-3"},
		{"upper", `{{ upper .S }}`, "ABC"},
		{"lower", `{{ lower "ABC" }}`, "abc"},
		{"trim", `{{ trim "  abc  " }}`, "abc"},
		{"replace", `{{ replace "a" "b" "banana" }}`, "bbnbnb"},
		{"contains", `{{ contains "an" "banana" }}`, "true"},
		{"contains false", `{{ contains "zz" "banana" }}`, "false"},
		{"hasPrefix", `{{ hasPrefix "ba" "banana" }}`, "true"},
		{"hasKey true", `{{ hasKey .M "a" }}`, "true"},
		{"hasKey false", `{{ hasKey .M "z" }}`, "false"},
		{"list len", `{{ len (list 1 2 3) }}`, "3"},
		{"dict index", `{{ index (dict "k" "v") "k" }}`, "v"},
		{"hostport", `{{ hostport "127.0.0.1" 8080 }}`, "127.0.0.1:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Render(tt.tmpl, ctx)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}

	t.Run("required empty errors with message", func(t *testing.T) {
		_, err := Render(`{{ required "data_root must be set" .Empty }}`, ctx)
		require.Error(t, err)
		require.Contains(t, err.Error(), "data_root must be set")
	})

	t.Run("b64dec invalid errors", func(t *testing.T) {
		_, err := Render(`{{ b64dec "!!!" }}`, ctx)
		require.Error(t, err)
	})

	t.Run("join non-list errors", func(t *testing.T) {
		_, err := Render(`{{ join "," "abc" }}`, ctx)
		require.Error(t, err)
	})
}

func TestHostportIPv6(t *testing.T) {
	got, err := Render(`{{ hostport "::1" 8080 }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "[::1]:8080", got)

	got, err = Render(`{{ hostport "2001:db8::1" "443" }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "[2001:db8::1]:443", got)

	got, err = Render(`{{ hostport "example.com" 80 }}`, nil)
	require.NoError(t, err)
	require.Equal(t, "example.com:80", got)
}

func TestRenderRejectsNonWhitelistedFunc(t *testing.T) {
	for _, tmpl := range []string{
		`{{ env "HOME" }}`,
		`{{ expandenv "$HOME" }}`,
		`{{ getHostByName "example.com" }}`,
	} {
		_, err := Render(tmpl, nil)
		require.Error(t, err, tmpl)
	}
}

func TestRenderMissingKeyErrors(t *testing.T) {
	ctx := map[string]any{"a": 1}
	_, err := Render(`{{ .b }}`, ctx)
	require.Error(t, err)

	_, err = Render(`{{ .Params.nope }}`, map[string]any{"Params": map[string]any{}})
	require.Error(t, err)

	// Present keys still render fine with missingkey=error.
	got, err := Render(`{{ .a }}`, ctx)
	require.NoError(t, err)
	require.Equal(t, "1", got)
}

const validatePkgYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.2.3, revision: 2 }
platforms: [linux/amd64, linux/arm64]
params:
  type: object
  properties:
    data_root:    { type: string, default: /data/demo }
    log_max_file: { type: integer, default: 3 }
    mirrors:      { type: array, items: { type: string }, default: [] }
    no_default:   { type: string }
`

func TestValidateTemplatesWithDefaults(t *testing.T) {
	p, err := pkgformat.ParsePackage([]byte(validatePkgYAML))
	require.NoError(t, err)

	ctx := NewValidateContext(p, "arm64")
	require.Equal(t, "/data/demo", ctx.Params["data_root"])
	require.Equal(t, 3, ctx.Params["log_max_file"])
	require.Empty(t, ctx.Params["mirrors"])
	require.NotContains(t, ctx.Params, "no_default")
	require.Equal(t, "1.2.3", ctx.Version)
	require.Equal(t, "arm64", ctx.Arch)
	require.Equal(t, "arm64", ctx.Node.Arch)
	require.Equal(t, "/opt/opsx/apps/validate/releases/1.2.3-2", ctx.Instance.Release)
	require.Equal(t, "/opt/opsx/apps/validate/current", ctx.Instance.Current)

	templates := map[string]string{
		"templates/env.tmpl": `DATA_ROOT={{ .Params.data_root }}
LOG_MAX_FILE={{ .Params.log_max_file }}
MIRRORS={{ toJson .Params.mirrors }}
VERSION={{ .Version }} ARCH={{ .Arch }}
RELEASE={{ .Instance.Release }} SHARED={{ .Instance.Shared }} CURRENT={{ .Instance.Current }}
NODE={{ hostport .Node.IP 9100 }}`,
		"templates/required.tmpl": `{{ required "data_root must be set" .Params.data_root }}`,
		"templates/default.tmpl":  `{{ default "fallback" .Params.data_root }}`,
	}
	require.NoError(t, ValidateTemplates(p, templates))

	t.Run("missing param key fails with template name", func(t *testing.T) {
		err := ValidateTemplates(p, map[string]string{
			"templates/bad.tmpl": `{{ .Params.does_not_exist }}`,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "templates/bad.tmpl")
	})

	t.Run("param without default fails", func(t *testing.T) {
		err := ValidateTemplates(p, map[string]string{
			"templates/nodefault.tmpl": `{{ .Params.no_default }}`,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "templates/nodefault.tmpl")
	})

	t.Run("non-whitelisted func fails with template name", func(t *testing.T) {
		err := ValidateTemplates(p, map[string]string{
			"templates/env.tmpl": `{{ env "HOME" }}`,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "templates/env.tmpl")
	})

	t.Run("package without params", func(t *testing.T) {
		bare, err := pkgformat.ParsePackage([]byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: bare, version: 0.1.0, revision: 1 }
`))
		require.NoError(t, err)
		bctx := NewValidateContext(bare, "amd64")
		require.NotNil(t, bctx.Params)
		require.Empty(t, bctx.Params)
		require.NoError(t, ValidateTemplates(bare, map[string]string{
			"templates/v.tmpl": `{{ .Version }}-{{ .Arch }}`,
		}))
	})
}

func TestRenderValidateTemplatesReturnsOutputs(t *testing.T) {
	p, err := pkgformat.ParsePackage([]byte(validatePkgYAML))
	require.NoError(t, err)

	templates := map[string]string{
		"templates/env.tmpl": `DATA_ROOT={{ .Params.data_root }}
LOG_MAX_FILE={{ .Params.log_max_file }}
MIRRORS={{ toJson .Params.mirrors }}
VERSION={{ .Version }} ARCH={{ .Arch }}
RELEASE={{ .Instance.Release }} SHARED={{ .Instance.Shared }} CURRENT={{ .Instance.Current }}
NODE={{ hostport .Node.IP 9100 }}`,
		"templates/required.tmpl": `{{ required "data_root must be set" .Params.data_root }}`,
		"templates/default.tmpl":  `{{ default "fallback" .Params.data_root }}`,
	}
	got, err := RenderValidateTemplates(p, templates)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"templates/env.tmpl": `DATA_ROOT=/data/demo
LOG_MAX_FILE=3
MIRRORS=[]
VERSION=1.2.3 ARCH=amd64
RELEASE=/opt/opsx/apps/validate/releases/1.2.3-2 SHARED=/opt/opsx/apps/validate/shared CURRENT=/opt/opsx/apps/validate/current
NODE=127.0.0.1:9100`,
		"templates/required.tmpl": "/data/demo",
		"templates/default.tmpl":  "/data/demo",
	}, got)
	require.NoError(t, ValidateTemplates(p, templates))

	t.Run("missing default", func(t *testing.T) {
		templates := map[string]string{
			"templates/a-missing.tmpl": `{{ .Params.no_default }}`,
			"templates/z-ok.tmpl":      `{{ .Params.data_root }}`,
		}
		got, err := RenderValidateTemplates(p, templates)
		require.Nil(t, got)
		require.Error(t, err)
		require.ErrorContains(t, err, `render: template "templates/a-missing.tmpl"`)
		require.NotContains(t, err.Error(), "templates/z-ok.tmpl")
		vErr := ValidateTemplates(p, templates)
		require.EqualError(t, vErr, err.Error())
	})

	t.Run("disallowed function", func(t *testing.T) {
		templates := map[string]string{
			"templates/env.tmpl": `{{ env "HOME" }}`,
		}
		got, err := RenderValidateTemplates(p, templates)
		require.Nil(t, got)
		require.Error(t, err)
		require.ErrorContains(t, err, `render: template "templates/env.tmpl"`)
		require.ErrorContains(t, err, "env")
		vErr := ValidateTemplates(p, templates)
		require.EqualError(t, vErr, err.Error())
	})
}
