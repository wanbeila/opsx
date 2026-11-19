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

// specBundleYAML is the Bundle example from
// docs/specs/03-package-format.md section 18, embedded verbatim.
const specBundleYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0

components:
  postgres:      { package: postgres,      version: 17.5.0, replaceable_by_external: true }
  redis:         { package: redis,         version: 6.2.14, replaceable_by_external: true }
  system-server: { package: system-server, version: 1.4.0 }
  system-web:    { package: system-web,    version: 2.3.0, independent_rollback: true }
  edge:          { package: agora-edge,    version: 2.3.0, independent_rollback: true }

config_groups: [agora_web]

bindings:                              # 组件之间的默认绑定
  system-server:
    db: postgres
    shared_db: postgres
    cache: redis

stages:                                # 按阶段顺序部署
  - name: middleware
    components: [postgres, redis]
  - name: backend
    components: [system-server]
  - name: frontend
    components: [system-web, edge]

upgrade:
  from: [">=2.1.0 <2.3.0"]
  rollback_boundary: after_stage backend   # 越过这个阶段后，只有 independent_rollback 的组件能单独回滚

topologies:                            # 部署规模模板（D-36）
  single:                              # 1 台，用于演示和测试，没有高可用
    nodes: 1
    place:
      postgres:      { count: 1 }
      redis:         { count: 1 }
      system-server: { count: 1 }
      edge:          { count: 1 }
  small:                               # 3 台服务器
    nodes: 3
    place:
      postgres:      { count: 1 }
      redis:         { count: 1 }
      system-server: { count: 2, spread: true }
      edge:          { count: 1 }      # 入口高可用见第 12 节
  medium:                              # 6 台
    nodes: 6
    place:
      postgres:      { cluster: { master: 1, replica: 1 }, spread: true }
      redis:         { cluster: { master: 1, replica: 1, sentinel: 3 }, spread: true }
      system-server: { count: 3, spread: true }
      edge:          { count: 2, spread: true }   # 需要客户负载均衡或 keepalived，见第 12 节
`

func parseSpecBundle(t *testing.T) *Bundle {
	t.Helper()
	b, err := ParseBundle([]byte(specBundleYAML))
	require.NoError(t, err)
	return b
}

func TestParseBundle(t *testing.T) {
	b := parseSpecBundle(t)

	require.Equal(t, "opsx.suaniao.tech/v1alpha1", b.APIVersion)
	require.Equal(t, "Bundle", b.Kind)
	require.Equal(t, "agora", b.Metadata.Name)
	require.Equal(t, "2.3.0", b.Metadata.Version)

	require.Len(t, b.Components, 5)
	require.Equal(t, BundleComponent{Package: "postgres", Version: "17.5.0", ReplaceableByExternal: true}, b.Components["postgres"])
	require.Equal(t, BundleComponent{Package: "redis", Version: "6.2.14", ReplaceableByExternal: true}, b.Components["redis"])
	require.Equal(t, BundleComponent{Package: "system-server", Version: "1.4.0"}, b.Components["system-server"])
	require.Equal(t, BundleComponent{Package: "system-web", Version: "2.3.0", IndependentRollback: true}, b.Components["system-web"])
	require.Equal(t, BundleComponent{Package: "agora-edge", Version: "2.3.0", IndependentRollback: true}, b.Components["edge"])

	require.Equal(t, []string{"agora_web"}, b.ConfigGroups)
	require.Equal(t, map[string]map[string]string{
		"system-server": {"db": "postgres", "shared_db": "postgres", "cache": "redis"},
	}, b.Bindings)

	require.Equal(t, []BundleStage{
		{Name: "middleware", Components: []string{"postgres", "redis"}},
		{Name: "backend", Components: []string{"system-server"}},
		{Name: "frontend", Components: []string{"system-web", "edge"}},
	}, b.Stages)

	require.Equal(t, []string{">=2.1.0 <2.3.0"}, b.Upgrade.From)
	require.Equal(t, "after_stage backend", b.Upgrade.RollbackBoundary)
	require.Equal(t, "backend", b.BoundaryStage())

	require.Len(t, b.Topologies, 3)
	require.Equal(t, 1, b.Topologies["single"].Nodes)
	require.Equal(t, 3, b.Topologies["small"].Nodes)
	require.Equal(t, 6, b.Topologies["medium"].Nodes)
	require.Equal(t, TopologyPlace{Count: 1}, b.Topologies["single"].Place["postgres"])
	require.Equal(t, TopologyPlace{Count: 2, Spread: true}, b.Topologies["small"].Place["system-server"])
	require.Equal(t, TopologyPlace{Count: 3, Spread: true}, b.Topologies["medium"].Place["system-server"])
}

func TestParseBundleRejectsBadHeaderOrMetadata(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"wrong kind", "kind: Bundle", "kind: Deployment"},
		{"wrong group", "opsx.suaniao.tech/v1alpha1", "example.com/v1alpha1"},
		{"wrong version", "opsx.suaniao.tech/v1alpha1", "opsx.suaniao.tech/v1"},
		{"missing apiVersion", "apiVersion: opsx.suaniao.tech/v1alpha1\n", ""},
		{"missing name", "metadata:\n  name: agora\n", "metadata:\n"},
		{"missing version", "  name: agora\n  version: 2.3.0\n", "  name: agora\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
		})
	}
}

func TestParseBundleRejectsInvalidComponents(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{
			"empty components",
			"components:\n" +
				"  postgres:      { package: postgres,      version: 17.5.0, replaceable_by_external: true }\n" +
				"  redis:         { package: redis,         version: 6.2.14, replaceable_by_external: true }\n" +
				"  system-server: { package: system-server, version: 1.4.0 }\n" +
				"  system-web:    { package: system-web,    version: 2.3.0, independent_rollback: true }\n" +
				"  edge:          { package: agora-edge,    version: 2.3.0, independent_rollback: true }\n",
			"components: {}\n",
		},
		{
			"missing package",
			"  redis:         { package: redis,         version: 6.2.14, replaceable_by_external: true }",
			"  redis:         { version: 6.2.14, replaceable_by_external: true }",
		},
		{
			"missing version",
			"  system-server: { package: system-server, version: 1.4.0 }",
			"  system-server: { package: system-server }",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "components")
		})
	}
}

func TestBundleStagesMustCoverOnce(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{
			"duplicate component",
			"  - name: backend\n    components: [system-server]",
			"  - name: backend\n    components: [system-server, postgres]",
		},
		{
			"missing component",
			"components: [system-web, edge]",
			"components: [system-web]",
		},
		{
			"unknown component",
			"components: [system-web, edge]",
			"components: [system-web, ghost]",
		},
		{
			"empty stages",
			"stages:                                # 按阶段顺序部署\n" +
				"  - name: middleware\n    components: [postgres, redis]\n" +
				"  - name: backend\n    components: [system-server]\n" +
				"  - name: frontend\n    components: [system-web, edge]\n",
			"stages: []\n",
		},
		{
			"duplicate stage name",
			"  - name: frontend",
			"  - name: backend",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "stage")
		})
	}
}

func TestBundleBindingUnknownComponent(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"unknown source", "  system-server:\n    db: postgres", "  ghost:\n    db: postgres"},
		{"unknown target", "    db: postgres", "    db: ghost"},
		{"empty target", "    db: postgres", "    db: \"\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "bindings")
		})
	}
}

func TestBundleBoundaryUnknownStage(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"unknown stage", "rollback_boundary: after_stage backend", "rollback_boundary: after_stage ghost"},
		{"missing prefix", "rollback_boundary: after_stage backend", "rollback_boundary: backend"},
		{"missing stage name", "rollback_boundary: after_stage backend", "rollback_boundary: after_stage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "rollback_boundary")
		})
	}
	t.Run("absent boundary", func(t *testing.T) {
		yamlText := strings.Replace(specBundleYAML, "rollback_boundary: after_stage backend", "rollback_boundary: \"\"", 1)
		b, err := ParseBundle([]byte(yamlText))
		require.NoError(t, err)
		require.Empty(t, b.BoundaryStage())
	})
	t.Run("empty upgrade section", func(t *testing.T) {
		yamlText := strings.Replace(specBundleYAML,
			"upgrade:\n"+
				"  from: [\">=2.1.0 <2.3.0\"]\n"+
				"  rollback_boundary: after_stage backend   # 越过这个阶段后，只有 independent_rollback 的组件能单独回滚\n",
			"upgrade: {}\n", 1)
		b, err := ParseBundle([]byte(yamlText))
		require.NoError(t, err)
		require.Empty(t, b.Upgrade.From)
		require.Empty(t, b.BoundaryStage())
	})
}

func TestBundleTopologyClusterParsed(t *testing.T) {
	b := parseSpecBundle(t)

	// Cluster placements are preserved as raw yaml.Node and must not fail
	// parsing; the install layer rejects them (cluster topology is P6).
	medium := b.Topologies["medium"]
	pg := medium.Place["postgres"]
	require.Equal(t, yaml.MappingNode, pg.Cluster.Kind)
	require.True(t, pg.Spread)
	var pgCluster map[string]int
	require.NoError(t, pg.Cluster.Decode(&pgCluster))
	require.Equal(t, map[string]int{"master": 1, "replica": 1}, pgCluster)

	redis := medium.Place["redis"]
	require.Equal(t, yaml.MappingNode, redis.Cluster.Kind)
	var redisCluster map[string]int
	require.NoError(t, redis.Cluster.Decode(&redisCluster))
	require.Equal(t, map[string]int{"master": 1, "replica": 1, "sentinel": 3}, redisCluster)

	// Non-cluster placements keep a zero Cluster node.
	require.Zero(t, b.Topologies["single"].Place["postgres"].Cluster.Kind)
	require.Zero(t, b.Topologies["small"].Place["system-server"].Cluster.Kind)
}

func TestBundleTopologyRejectsInvalid(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"zero nodes", "    nodes: 1\n", "    nodes: 0\n"},
		{"zero count", "      postgres:      { count: 1 }", "      postgres:      { count: 0 }"},
		{"unknown place component", "      redis:         { count: 1 }", "      ghost:         { count: 1 }"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "topologies")
		})
	}
}

func TestBundleUpgradeFromBadConstraint(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"no operator", `from: [">=2.1.0 <2.3.0"]`, `from: ["2.1.0"]`},
		{"non numeric version", `from: [">=2.1.0 <2.3.0"]`, `from: [">=abc"]`},
		{"dangling operator", `from: [">=2.1.0 <2.3.0"]`, `from: [">=2.1.0 <"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBundle([]byte(strings.Replace(specBundleYAML, tc.from, tc.to, 1)))
			require.Error(t, err)
			require.Contains(t, err.Error(), "upgrade.from")
		})
	}
	t.Run("multiple valid constraints", func(t *testing.T) {
		yamlText := strings.Replace(specBundleYAML, `from: [">=2.1.0 <2.3.0"]`, `from: [">=2.1.0 <2.3.0", "=2.2.5"]`, 1)
		b, err := ParseBundle([]byte(yamlText))
		require.NoError(t, err)
		require.Equal(t, []string{">=2.1.0 <2.3.0", "=2.2.5"}, b.Upgrade.From)
	})
	t.Run("empty from list", func(t *testing.T) {
		yamlText := strings.Replace(specBundleYAML, `from: [">=2.1.0 <2.3.0"]`, `from: []`, 1)
		b, err := ParseBundle([]byte(yamlText))
		require.NoError(t, err)
		require.Empty(t, b.Upgrade.From)
	})
}
