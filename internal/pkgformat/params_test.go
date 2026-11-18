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
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// specSystemServerParamsYAML is the params block of the system-server
// package example from docs/specs/03-package-format.md section 17.1,
// embedded verbatim. It carries the four site-scoped secrets of section 6.
const specSystemServerParamsYAML = `type: object
properties:
  http_port: { type: integer, default: 48085 }
  mgmt_port: { type: integer, default: 48086 }
  jvm_heap:  { type: string, default: 768m, pattern: "^[0-9]+[mg]$" }
  workflow_enable: { type: boolean, default: true }
  jwt_keystore:
    type: file
    secret: true
    scope: site
    siteKey: agora-jwt-keystore
    generate: pkcs12
    immutable: true
    backup: required
  jwt_keystore_password:
    type: string
    secret: true
    scope: site
    siteKey: agora-jwt-keystore-password
    generate: random32
    immutable: true
    backup: required
  manifest_hmac:
    type: string
    secret: true
    scope: site
    siteKey: agora-meta-manifest-hmac
    generate: hex64
    rotate: dual
    backup: required
  mybatis_encryptor_pwd:
    type: string
    secret: true
    scope: site
    siteKey: agora-mybatis-encryptor
    generate: random32
    immutable: true
    backup: required
`

// specPostgresParamsYAML is the params block of the postgres package
// example from docs/specs/03-package-format.md section 17.2, embedded
// verbatim. It exercises the top-level required list and an
// instance-scoped secret (no scope keyword).
const specPostgresParamsYAML = `type: object
required: [superuser_password]
properties:
  superuser_password: { type: string, secret: true, generate: random32 }
  port:     { type: integer, default: 5432 }
  data_dir: { type: string, default: /data/postgres }
`

func parseParamsNode(t *testing.T, schema string) yaml.Node {
	t.Helper()
	var n yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(schema), &n))
	return n
}

func TestParseParamSpecs(t *testing.T) {
	specs, err := ParseParamSpecs(parseParamsNode(t, specSystemServerParamsYAML))
	require.NoError(t, err)
	require.Len(t, specs, 8)

	// Plain parameters: type + default only, instance scope, not required.
	require.Equal(t, ParamSpec{Name: "http_port", Type: "integer", Default: 48085}, specs["http_port"])
	require.Equal(t, ParamSpec{Name: "mgmt_port", Type: "integer", Default: 48086}, specs["mgmt_port"])
	require.Equal(t, ParamSpec{Name: "jvm_heap", Type: "string", Default: "768m"}, specs["jvm_heap"])
	require.Equal(t, ParamSpec{Name: "workflow_enable", Type: "boolean", Default: true}, specs["workflow_enable"])

	// The four site secrets of spec section 6, asserted verbatim.
	require.Equal(t, ParamSpec{
		Name:      "jwt_keystore",
		Type:      "file",
		Secret:    true,
		Scope:     "site",
		SiteKey:   "agora-jwt-keystore",
		Generate:  "pkcs12",
		Immutable: true,
		Backup:    "required",
	}, specs["jwt_keystore"])
	require.Equal(t, ParamSpec{
		Name:      "jwt_keystore_password",
		Type:      "string",
		Secret:    true,
		Scope:     "site",
		SiteKey:   "agora-jwt-keystore-password",
		Generate:  "random32",
		Immutable: true,
		Backup:    "required",
	}, specs["jwt_keystore_password"])
	require.Equal(t, ParamSpec{
		Name:     "manifest_hmac",
		Type:     "string",
		Secret:   true,
		Scope:    "site",
		SiteKey:  "agora-meta-manifest-hmac",
		Generate: "hex64",
		Rotate:   "dual",
		Backup:   "required",
	}, specs["manifest_hmac"])
	require.Equal(t, ParamSpec{
		Name:      "mybatis_encryptor_pwd",
		Type:      "string",
		Secret:    true,
		Scope:     "site",
		SiteKey:   "agora-mybatis-encryptor",
		Generate:  "random32",
		Immutable: true,
		Backup:    "required",
	}, specs["mybatis_encryptor_pwd"])
}

func TestParseParamSpecsRequired(t *testing.T) {
	specs, err := ParseParamSpecs(parseParamsNode(t, specPostgresParamsYAML))
	require.NoError(t, err)
	require.Len(t, specs, 3)

	// Required is derived from the schema's top-level required list;
	// superuser_password is an instance-scoped secret (Scope stays "").
	require.Equal(t, ParamSpec{
		Name:     "superuser_password",
		Type:     "string",
		Secret:   true,
		Generate: "random32",
		Required: true,
	}, specs["superuser_password"])
	require.Equal(t, ParamSpec{Name: "port", Type: "integer", Default: 5432}, specs["port"])
	require.Equal(t, ParamSpec{Name: "data_dir", Type: "string", Default: "/data/postgres"}, specs["data_dir"])
}

func TestParseParamSpecsEmptyAndDefaults(t *testing.T) {
	// A package without params carries a zero yaml.Node.
	specs, err := ParseParamSpecs(yaml.Node{})
	require.NoError(t, err)
	require.Empty(t, specs)

	// Explicit null and a schema without properties are also empty.
	specs, err = ParseParamSpecs(parseParamsNode(t, "null"))
	require.NoError(t, err)
	require.Empty(t, specs)
	specs, err = ParseParamSpecs(parseParamsNode(t, "type: object"))
	require.NoError(t, err)
	require.Empty(t, specs)

	// scope: instance normalizes to the empty (instance) scope; an
	// absent default stays nil; generate is an open vocabulary.
	specs, err = ParseParamSpecs(parseParamsNode(t, `type: object
properties:
  p: { type: string, scope: instance, generate: custom-gen }
`))
	require.NoError(t, err)
	require.Equal(t, ParamSpec{Name: "p", Type: "string", Generate: "custom-gen"}, specs["p"])
}

func TestParseParamSpecsRejectsBadShapes(t *testing.T) {
	cases := []struct {
		name   string
		schema string
	}{
		{"params not a mapping", "- a\n- b"},
		{"properties not a mapping", "type: object\nproperties: [a]"},
		{"property not a mapping", "type: object\nproperties:\n  p: 3"},
		{"unknown type", "type: object\nproperties:\n  p: { type: uuid }"},
		{"type not a string", "type: object\nproperties:\n  p: { type: 3 }"},
		{"secret not a bool", "type: object\nproperties:\n  p: { type: string, secret: yes }"},
		{"immutable not a bool", "type: object\nproperties:\n  p: { type: string, immutable: 1 }"},
		{"unknown scope", "type: object\nproperties:\n  p: { type: string, scope: cluster }"},
		{"unknown rotate", "type: object\nproperties:\n  p: { type: string, rotate: single }"},
		{"unknown backup", "type: object\nproperties:\n  p: { type: string, backup: optional }"},
		{"siteKey not a string", "type: object\nproperties:\n  p: { type: string, siteKey: [a] }"},
		{"generate not a string", "type: object\nproperties:\n  p: { type: string, generate: 3 }"},
		{"required not a list", "type: object\nrequired: p\nproperties:\n  p: { type: string }"},
		{"required entry not a string", "type: object\nrequired: [3]\nproperties:\n  p: { type: string }"},
		{"required undeclared param", "type: object\nrequired: [ghost]\nproperties:\n  p: { type: string }"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseParamSpecs(parseParamsNode(t, tc.schema))
			require.Error(t, err)
		})
	}
}

func TestProvidesStringOrList(t *testing.T) {
	const base = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
`
	cases := []struct {
		name string
		yaml string
		want StringList
	}{
		{"single string", base + "provides: docker\n", StringList{"docker"}},
		{"list", base + "provides: [docker, container-runtime]\n", StringList{"docker", "container-runtime"}},
		{"absent", base, nil},
		{"null", base + "provides:\n", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePackage([]byte(tc.yaml))
			require.NoError(t, err)
			require.Equal(t, tc.want, p.Provides)
		})
	}

	// A mapping is neither a string nor a list of strings.
	_, err := ParsePackage([]byte(base + "provides: { a: b }\n"))
	require.Error(t, err)

	// JSON consumers (CLI --json, API) keep seeing a plain array.
	blob, err := json.Marshal(StringList{"docker", "container-runtime"})
	require.NoError(t, err)
	require.JSONEq(t, `["docker","container-runtime"]`, string(blob))
}

// specSystemServerDepsYAML combines the requires/uses declarations of
// spec section 17.1 with the outputs of section 17.2, verbatim.
const specSystemServerDepsYAML = `requires:
  db:        { provides: postgres, version: ">=15" }
  shared_db: { provides: postgres, version: ">=15" }
  cache:     { provides: redis }
  file_api:  { provides: agora-file-server, optional: true }
uses: [agora_web]
outputs:
  host: "{{ .Node.ip }}"
  port: "{{ .Params.port }}"
`

func TestParseRequiresUsesOutputs(t *testing.T) {
	p, err := ParsePackage([]byte(specSystemServerDepsYAML))
	require.NoError(t, err)
	require.Equal(t, map[string]RequireSpec{
		"db":        {Provides: "postgres", Version: ">=15"},
		"shared_db": {Provides: "postgres", Version: ">=15"},
		"cache":     {Provides: "redis"},
		"file_api":  {Provides: "agora-file-server", Optional: true},
	}, p.Requires)
	require.Equal(t, []string{"agora_web"}, p.Uses)
	require.Equal(t, map[string]string{
		"host": "{{ .Node.ip }}",
		"port": "{{ .Params.port }}",
	}, p.Outputs)
}

// paramsTestPackageYAML is a minimal structurally valid package used to
// exercise the section 20 validation rules on params and requires.
const paramsTestPackageYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  static: {}
health:
  readiness: { exec: { command: ["true"] } }
`

func packageWithParams(t *testing.T, paramsYAML string) *Package {
	t.Helper()
	p, err := ParsePackage([]byte(paramsTestPackageYAML + "params:\n" + paramsYAML))
	require.NoError(t, err)
	return p
}

func TestValidateSiteKeyRequired(t *testing.T) {
	// scope: site without siteKey is rejected (spec 03 section 20.3).
	p := packageWithParams(t, `  type: object
  properties:
    key:
      type: string
      secret: true
      scope: site
      generate: random32
`)
	err := Validate(p, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "siteKey")

	// With a siteKey the same parameter passes.
	p = packageWithParams(t, `  type: object
  properties:
    key:
      type: string
      secret: true
      scope: site
      siteKey: demo-key
      generate: random32
`)
	require.NoError(t, Validate(p, nil))

	// Instance-scoped parameters need no siteKey.
	p = packageWithParams(t, `  type: object
  properties:
    key: { type: string, secret: true, generate: random32 }
`)
	require.NoError(t, Validate(p, nil))
}

func TestImmutableForbidsRotate(t *testing.T) {
	// immutable: true must not carry rotate (spec 03 section 20.4).
	p := packageWithParams(t, `  type: object
  properties:
    key:
      type: string
      secret: true
      scope: site
      siteKey: demo-key
      generate: random32
      immutable: true
      rotate: dual
`)
	err := Validate(p, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "immutable")

	// immutable alone and rotate alone are both fine.
	p = packageWithParams(t, `  type: object
  properties:
    key:
      type: string
      secret: true
      scope: site
      siteKey: demo-key
      generate: random32
      immutable: true
`)
	require.NoError(t, Validate(p, nil))
	p = packageWithParams(t, `  type: object
  properties:
    key:
      type: string
      secret: true
      scope: site
      siteKey: demo-key
      generate: hex64
      rotate: dual
`)
	require.NoError(t, Validate(p, nil))
}

func TestValidateRequiresProvides(t *testing.T) {
	// A requires entry without provides is rejected.
	p, err := ParsePackage([]byte(paramsTestPackageYAML + "requires:\n  db: { version: \">=15\" }\n"))
	require.NoError(t, err)
	err = Validate(p, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "provides")

	// With provides declared the same dependency passes.
	p, err = ParsePackage([]byte(paramsTestPackageYAML + "requires:\n  db: { provides: postgres, version: \">=15\" }\n"))
	require.NoError(t, err)
	require.NoError(t, Validate(p, nil))
}
