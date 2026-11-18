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

// specComposeRuntimeYAML is the runtimes.compose example from
// docs/specs/03-package-format.md section 7.2, embedded verbatim.
const specComposeRuntimeYAML = `runtimes:
  compose:
    images:
      - ref: hbt/system-server:{{ .Version }}
        artifact: images/system-server-{{ .Version }}-{{ .Arch }}.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
`

func TestParseCompose(t *testing.T) {
	p, err := ParsePackage([]byte(specComposeRuntimeYAML))
	require.NoError(t, err)
	node, ok := p.Runtimes["compose"]
	require.True(t, ok)

	rt, err := ParseCompose(node)
	require.NoError(t, err)
	require.Len(t, rt.Images, 1)
	require.Equal(t, "hbt/system-server:{{ .Version }}", rt.Images[0].Ref)
	require.Equal(t, "images/system-server-{{ .Version }}-{{ .Arch }}.tar", rt.Images[0].Artifact)
	require.Len(t, rt.Files, 1)
	require.Equal(t, FileSpec{
		Template: "templates/docker-compose.yml.tmpl",
		Dest:     "docker-compose.yml",
	}, rt.Files[0])
}

func TestParseComposeMultipleEntries(t *testing.T) {
	// Multiple images/files decode in order; fields outside the modeled
	// subset are tolerated so the format can evolve.
	src := `images:
  - ref: hbt/system-server:{{ .Version }}
    artifact: images/system-server-{{ .Version }}-{{ .Arch }}.tar
  - ref: hbt/sidecar:{{ .Version }}
    artifact: images/sidecar-{{ .Version }}-{{ .Arch }}.tar
files:
  - template: templates/docker-compose.yml.tmpl
    dest: docker-compose.yml
  - template: templates/env.tmpl
    dest: shared/.env
future_field: { nested: [1, 2] }
`
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &node))
	rt, err := ParseCompose(node)
	require.NoError(t, err)
	require.Len(t, rt.Images, 2)
	require.Equal(t, "hbt/sidecar:{{ .Version }}", rt.Images[1].Ref)
	require.Equal(t, "images/sidecar-{{ .Version }}-{{ .Arch }}.tar", rt.Images[1].Artifact)
	require.Len(t, rt.Files, 2)
	require.Equal(t, "shared/.env", rt.Files[1].Dest)
}

func TestParseComposeRejectsInvalid(t *testing.T) {
	// An empty node (runtime not declared) is an error, not an empty runtime.
	_, err := ParseCompose(yaml.Node{})
	require.Error(t, err)

	// images must be a list, not a scalar.
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("images: 42"), &node))
	_, err = ParseCompose(node)
	require.Error(t, err)
}

// specDeploymentYAML is the Deployment example from
// docs/specs/03-package-format.md section 19, embedded verbatim.
const specDeploymentYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Deployment
metadata: { name: system-server }
package: { name: system-server, version: 1.4.0 }
runtime: systemd
targets: { group: app }                # 也可以用机器列表或标签
replicas: 2
bind:
  db: customer-pg                      # 绑定到外部服务
  shared_db: customer-pg
  cache: redis
values:
  jvm_heap: 768m
rollout:
  batch: 1
  max_failures: 0
`

// minimalDeploymentYAML is a valid compose Deployment without rollout,
// used to exercise defaults and structural rejections.
const minimalDeploymentYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Deployment
metadata: { name: redis }
package: { name: redis, version: 7.2.5 }
runtime: compose
targets: { nodes: [node-1, node-2] }
`

func TestParseDeployment(t *testing.T) {
	d, err := ParseDeployment([]byte(specDeploymentYAML))
	require.NoError(t, err)
	require.Equal(t, "opsx.suaniao.tech/v1alpha1", d.APIVersion)
	require.Equal(t, "Deployment", d.Kind)
	require.Equal(t, "system-server", d.Metadata.Name)
	require.Equal(t, "system-server", d.Package.Name)
	require.Equal(t, "1.4.0", d.Package.Version)
	require.Equal(t, "systemd", d.Runtime)
	require.Equal(t, "app", d.Targets.Group)
	require.Empty(t, d.Targets.Nodes)
	require.Equal(t, 2, d.Replicas)
	require.Equal(t, map[string]string{
		"db":        "customer-pg",
		"shared_db": "customer-pg",
		"cache":     "redis",
	}, d.Bind)
	require.Equal(t, "768m", d.Values["jvm_heap"])
	require.Equal(t, 1, d.Rollout.Batch)
	require.Equal(t, 0, d.Rollout.MaxFailures)
}

func TestParseDeploymentRolloutDefaults(t *testing.T) {
	// rollout omitted entirely: batch defaults to 1, max_failures to 0.
	d, err := ParseDeployment([]byte(minimalDeploymentYAML))
	require.NoError(t, err)
	require.Equal(t, 1, d.Rollout.Batch)
	require.Equal(t, 0, d.Rollout.MaxFailures)
	require.Equal(t, "compose", d.Runtime)
	require.Empty(t, d.Targets.Group)
	require.Equal(t, []string{"node-1", "node-2"}, d.Targets.Nodes)

	// Partial rollout keeps the default for the omitted field.
	d, err = ParseDeployment([]byte(minimalDeploymentYAML + "rollout: { batch: 3 }\n"))
	require.NoError(t, err)
	require.Equal(t, 3, d.Rollout.Batch)
	require.Equal(t, 0, d.Rollout.MaxFailures)

	// Explicit values override both defaults.
	d, err = ParseDeployment([]byte(minimalDeploymentYAML + "rollout: { batch: 2, max_failures: 1 }\n"))
	require.NoError(t, err)
	require.Equal(t, 2, d.Rollout.Batch)
	require.Equal(t, 1, d.Rollout.MaxFailures)
}

func TestParseDeploymentRejectsBadRuntime(t *testing.T) {
	for _, runtime := range []string{`""`, "docker", "kubernetes", "static", "Systemd"} {
		src := strings.Replace(specDeploymentYAML, "runtime: systemd", "runtime: "+runtime, 1)
		_, err := ParseDeployment([]byte(src))
		require.Error(t, err, "runtime %s must be rejected", runtime)
		require.Contains(t, err.Error(), "runtime")
	}
	// A missing runtime declaration is rejected too.
	src := strings.Replace(specDeploymentYAML, "runtime: systemd\n", "", 1)
	_, err := ParseDeployment([]byte(src))
	require.Error(t, err)
}

func TestParseDeploymentRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"bad apiVersion group", strings.Replace(minimalDeploymentYAML, "opsx.suaniao.tech/v1alpha1", "example.com/v1alpha1", 1)},
		{"bad apiVersion version", strings.Replace(minimalDeploymentYAML, "opsx.suaniao.tech/v1alpha1", "opsx.suaniao.tech/v1beta1", 1)},
		{"bad kind", strings.Replace(minimalDeploymentYAML, "kind: Deployment", "kind: Package", 1)},
		{"missing metadata.name", strings.Replace(minimalDeploymentYAML, "metadata: { name: redis }", "metadata: {}", 1)},
		{"missing package.name", strings.Replace(minimalDeploymentYAML, "package: { name: redis, version: 7.2.5 }", "package: { version: 7.2.5 }", 1)},
		{"missing package.version", strings.Replace(minimalDeploymentYAML, "package: { name: redis, version: 7.2.5 }", "package: { name: redis }", 1)},
		{"missing targets", strings.Replace(minimalDeploymentYAML, "targets: { nodes: [node-1, node-2] }\n", "", 1)},
		{"empty targets", strings.Replace(minimalDeploymentYAML, "targets: { nodes: [node-1, node-2] }", "targets: {}", 1)},
		{"zero batch", minimalDeploymentYAML + "rollout: { batch: 0 }\n"},
		{"negative batch", minimalDeploymentYAML + "rollout: { batch: -1 }\n"},
		{"negative max_failures", minimalDeploymentYAML + "rollout: { max_failures: -1 }\n"},
		{"negative replicas", minimalDeploymentYAML + "replicas: -1\n"},
		{"invalid yaml", "apiVersion: [unclosed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDeployment([]byte(tc.src))
			require.Error(t, err)
		})
	}
}

func TestParseDeploymentToleratesUnknownFields(t *testing.T) {
	src := minimalDeploymentYAML + "future_field: { nested: [1, 2] }\n"
	d, err := ParseDeployment([]byte(src))
	require.NoError(t, err)
	require.Equal(t, "redis", d.Metadata.Name)
}
