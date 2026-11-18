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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// specConfigGroupYAML is the ConfigGroup example from
// docs/specs/03-package-format.md section 8, embedded verbatim.
const specConfigGroupYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: ConfigGroup
metadata: { name: agora_web }
schema:
  type: object
  properties:
    cookie_domain:        { type: string }
    cookie_secure:        { type: boolean, default: true }
    cors_allowed_origins: { type: string }
values:
  cookie_domain: agora.example.gov.cn
  cors_allowed_origins: https://agora.example.gov.cn
`

// specExternalServiceYAML is the ExternalService example from
// docs/specs/03-package-format.md section 9.3, embedded verbatim.
const specExternalServiceYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: customer-pg }
provides: postgres
version: "16.4"
outputs:
  host: 10.20.0.15
  port: 5432
  database: agora
  username: agora_app
  password: { secretRef: customer-pg-password }
health:
  tcp: { host: 10.20.0.15, port: 5432 }
`

func TestParseConfigGroup(t *testing.T) {
	cg, err := ParseConfigGroup([]byte(specConfigGroupYAML))
	require.NoError(t, err)
	require.Equal(t, "opsx.suaniao.tech/v1alpha1", cg.APIVersion)
	require.Equal(t, "ConfigGroup", cg.Kind)
	require.Equal(t, "agora_web", cg.Metadata.Name)

	// Schema is preserved as a raw yaml.Node for later subset validation.
	require.Equal(t, yaml.MappingNode, cg.Schema.Kind)
	var schema map[string]any
	require.NoError(t, cg.Schema.Decode(&schema))
	require.Equal(t, "object", schema["type"])
	props, ok := schema["properties"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, map[string]any{"type": "string"}, props["cookie_domain"])
	require.Equal(t, map[string]any{"type": "boolean", "default": true}, props["cookie_secure"])

	require.Equal(t, map[string]any{
		"cookie_domain":        "agora.example.gov.cn",
		"cors_allowed_origins": "https://agora.example.gov.cn",
	}, cg.Values)
}

func TestConfigGroupNameRejectsDash(t *testing.T) {
	for _, name := range []string{"agora-web", "agora.web", "agora web", "agora/web", "", "配置组"} {
		t.Run(name, func(t *testing.T) {
			yamlText := "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: ConfigGroup\nmetadata: { name: " + name + " }\n"
			_, err := ParseConfigGroup([]byte(yamlText))
			require.Error(t, err, "name %q must be rejected", name)
		})
	}
	for _, name := range []string{"agora_web", "A1", "abc123_", "_"} {
		t.Run(name, func(t *testing.T) {
			yamlText := "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: ConfigGroup\nmetadata: { name: " + name + " }\n"
			cg, err := ParseConfigGroup([]byte(yamlText))
			require.NoError(t, err, "name %q must be accepted", name)
			require.Equal(t, name, cg.Metadata.Name)
		})
	}
}

func TestParseConfigGroupRejectsBadKindOrAPIVersion(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"wrong kind", "kind: ConfigGroup", "kind: Deployment"},
		{"wrong group", "opsx.suaniao.tech/v1alpha1", "example.com/v1alpha1"},
		{"wrong version", "opsx.suaniao.tech/v1alpha1", "opsx.suaniao.tech/v1"},
		{"missing apiVersion", "apiVersion: opsx.suaniao.tech/v1alpha1\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfigGroup([]byte(strings.Replace(specConfigGroupYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
		})
	}
}

func TestParseExternalService(t *testing.T) {
	es, err := ParseExternalService([]byte(specExternalServiceYAML))
	require.NoError(t, err)
	require.Equal(t, "opsx.suaniao.tech/v1alpha1", es.APIVersion)
	require.Equal(t, "ExternalService", es.Kind)
	require.Equal(t, "customer-pg", es.Metadata.Name)
	require.Equal(t, "postgres", es.Provides)
	require.Equal(t, "16.4", es.Version)

	require.Equal(t, ExternalOutput{Literal: "10.20.0.15"}, es.Outputs["host"])
	require.Equal(t, ExternalOutput{Literal: 5432}, es.Outputs["port"])
	require.Equal(t, ExternalOutput{Literal: "agora"}, es.Outputs["database"])
	require.Equal(t, ExternalOutput{Literal: "agora_app"}, es.Outputs["username"])
	require.Equal(t, ExternalOutput{SecretRef: "customer-pg-password"}, es.Outputs["password"])

	require.NotNil(t, es.Health.TCP)
	require.Equal(t, "10.20.0.15", es.Health.TCP.Host)
	require.Equal(t, 5432, es.Health.TCP.Port)
	require.Nil(t, es.Health.HTTP)
}

func TestParseExternalServiceRejectsNoProvides(t *testing.T) {
	yamlText := strings.Replace(specExternalServiceYAML, "provides: postgres\n", "", 1)
	_, err := ParseExternalService([]byte(yamlText))
	require.Error(t, err)
	require.Contains(t, err.Error(), "provides")
}

func TestParseExternalServiceRejectsNoHostOutput(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"host missing", "  host: 10.20.0.15\n", ""},
		{"outputs missing", "outputs:\n  host: 10.20.0.15\n  port: 5432\n  database: agora\n  username: agora_app\n  password: { secretRef: customer-pg-password }\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseExternalService([]byte(strings.Replace(specExternalServiceYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "host")
		})
	}
}

func TestParseExternalServiceRejectsBadKindOrAPIVersion(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"wrong kind", "kind: ExternalService", "kind: ConfigGroup"},
		{"wrong group", "opsx.suaniao.tech/v1alpha1", "example.com/v1alpha1"},
		{"wrong version", "opsx.suaniao.tech/v1alpha1", "opsx.suaniao.tech/v1"},
		{"missing name", "metadata: { name: customer-pg }", "metadata: { }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseExternalService([]byte(strings.Replace(specExternalServiceYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
		})
	}
}

func TestParseExternalServiceRejectsMappingWithoutSecretRef(t *testing.T) {
	yamlText := strings.Replace(specExternalServiceYAML,
		"password: { secretRef: customer-pg-password }", "password: { other: value }", 1)
	_, err := ParseExternalService([]byte(yamlText))
	require.Error(t, err)
	require.Contains(t, err.Error(), "secretRef")
}

func TestParseExternalServiceHealthVariants(t *testing.T) {
	t.Run("http", func(t *testing.T) {
		yamlText := strings.Replace(specExternalServiceYAML,
			"health:\n  tcp: { host: 10.20.0.15, port: 5432 }",
			"health:\n  http: { url: http://10.20.0.15:8080/health }", 1)
		es, err := ParseExternalService([]byte(yamlText))
		require.NoError(t, err)
		require.Nil(t, es.Health.TCP)
		require.NotNil(t, es.Health.HTTP)
		require.Equal(t, "http://10.20.0.15:8080/health", es.Health.HTTP.URL)
	})
	t.Run("absent allowed at parse layer", func(t *testing.T) {
		yamlText := strings.Replace(specExternalServiceYAML,
			"health:\n  tcp: { host: 10.20.0.15, port: 5432 }\n", "", 1)
		es, err := ParseExternalService([]byte(yamlText))
		require.NoError(t, err)
		require.Nil(t, es.Health.TCP)
		require.Nil(t, es.Health.HTTP)
	})
	t.Run("tcp port out of range", func(t *testing.T) {
		yamlText := strings.Replace(specExternalServiceYAML,
			"tcp: { host: 10.20.0.15, port: 5432 }", "tcp: { host: 10.20.0.15, port: 0 }", 1)
		_, err := ParseExternalService([]byte(yamlText))
		require.Error(t, err)
	})
	t.Run("tcp host missing", func(t *testing.T) {
		yamlText := strings.Replace(specExternalServiceYAML,
			"tcp: { host: 10.20.0.15, port: 5432 }", "tcp: { port: 5432 }", 1)
		_, err := ParseExternalService([]byte(yamlText))
		require.Error(t, err)
	})
	t.Run("http url missing", func(t *testing.T) {
		yamlText := strings.Replace(specExternalServiceYAML,
			"health:\n  tcp: { host: 10.20.0.15, port: 5432 }", "health:\n  http: { }", 1)
		_, err := ParseExternalService([]byte(yamlText))
		require.Error(t, err)
	})
}
