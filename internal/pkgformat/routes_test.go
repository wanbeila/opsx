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
)

// specGatewayRoutesYAML embeds the gateway block from
// docs/specs/03-package-format.md section 12 verbatim in a minimal package.
const specGatewayRoutesYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: system-server, version: 2.3.0, revision: 1 }
platforms: [linux/amd64, linux/arm64]

params:
  type: object
  properties:
    http_port: { type: integer, default: 8080 }

runtimes:
  systemd:
    unit:
      name: opsx-system-server
      exec: "{{ .Instance.Release }}/bin/system-server"

health:
  readiness: { http: { url: "http://127.0.0.1:{{ .Params.http_port }}/healthz" }, period: 5s, failures: 6 }

gateway:
  routes:
    - path: /system-api/                     # 示意路径
      port: "{{ .Params.http_port }}"
    - path: /system-api/ws/
      port: "{{ .Params.http_port }}"
      snippet: templates/edge-ws.conf.tmpl   # 需要特殊配置时提供 location 片段

upgrade:
  rollback: switch
`

func TestParseGatewayRoutes(t *testing.T) {
	p, err := ParsePackage([]byte(specGatewayRoutesYAML))
	require.NoError(t, err)
	require.NoError(t, Validate(p, nil))

	require.NotNil(t, p.Gateway)
	require.Len(t, p.Gateway.Routes, 2)

	first := p.Gateway.Routes[0]
	require.Equal(t, "/system-api/", first.Path)
	require.Equal(t, "{{ .Params.http_port }}", first.Port)
	require.Empty(t, first.Snippet)

	second := p.Gateway.Routes[1]
	require.Equal(t, "/system-api/ws/", second.Path)
	require.Equal(t, "{{ .Params.http_port }}", second.Port)
	require.Equal(t, "templates/edge-ws.conf.tmpl", second.Snippet)
}

func TestParsePackageRoleGateway(t *testing.T) {
	const gatewayPackageYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: agora-edge, version: 1.4.2, revision: 1 }
role: gateway
platforms: [linux/amd64]
runtimes:
  systemd:
    unit:
      name: opsx-agora-edge
      exec: "{{ .Instance.Release }}/sbin/nginx"
health:
  readiness: { exec: { command: ["nginx", "-t"] }, period: 5s, failures: 3 }
upgrade:
  rollback: switch
`
	p, err := ParsePackage([]byte(gatewayPackageYAML))
	require.NoError(t, err)
	require.NoError(t, Validate(p, nil))
	require.Equal(t, "gateway", p.Role)
	require.Nil(t, p.Gateway)

	// Ordinary packages carry neither role nor gateway block.
	plain := parseSpecPackage(t)
	require.Empty(t, plain.Role)
	require.Nil(t, plain.Gateway)
}

func TestRouteConflictIdenticalBlocks(t *testing.T) {
	entries := []RouteEntry{
		{Host: "", Path: "/system-api/", Source: "system-server"},
		{Host: "", Path: "/system-api/", Source: "system-web"},
	}
	conflicts := CheckRouteConflicts(entries)
	require.Equal(t, []RouteConflict{
		{A: "system-server", B: "system-web", Nested: false},
	}, conflicts)
}

func TestRouteNestedWarns(t *testing.T) {
	entries := []RouteEntry{
		{Path: "/system/", Source: "system-web"},
		{Path: "/system/api/", Source: "system-server"},
	}
	conflicts := CheckRouteConflicts(entries)
	require.Equal(t, []RouteConflict{
		{A: "system-server", B: "system-web", Nested: true},
	}, conflicts)

	// Root "/" fallback nesting is covered by TestRouteRootFallbackNotNested.
}

func TestRouteDistinctHostsOK(t *testing.T) {
	entries := []RouteEntry{
		{Host: "", Path: "/system-api/", Source: "default-route"},
		{Host: "a.example.com", Path: "/system-api/", Source: "route-a"},
		{Host: "b.example.com", Path: "/system-api/", Source: "route-b"},
	}
	require.Empty(t, CheckRouteConflicts(entries))
}

func TestRouteTrailingSlashNormalized(t *testing.T) {
	// "/system-api" and "/system-api/" are the same route after
	// normalization: identical, not merely nested.
	conflicts := CheckRouteConflicts([]RouteEntry{
		{Path: "/system-api", Source: "system-server"},
		{Path: "/system-api/", Source: "system-web"},
	})
	require.Equal(t, []RouteConflict{
		{A: "system-server", B: "system-web", Nested: false},
	}, conflicts)

	// Nesting is also detected after stripping trailing slashes.
	conflicts = CheckRouteConflicts([]RouteEntry{
		{Path: "/system", Source: "system-web"},
		{Path: "/system/api", Source: "system-server"},
	})
	require.Equal(t, []RouteConflict{
		{A: "system-server", B: "system-web", Nested: true},
	}, conflicts)
}

func TestRouteDistinctPathsOK(t *testing.T) {
	require.Empty(t, CheckRouteConflicts([]RouteEntry{
		{Path: "/system-api/", Source: "system-server"},
		{Path: "/billing/", Source: "billing"},
	}))
	require.Empty(t, CheckRouteConflicts(nil))
	require.Empty(t, CheckRouteConflicts([]RouteEntry{
		{Path: "/system-api/", Source: "system-server"},
	}))
}

func TestRoutePrefixBoundaryIsNested(t *testing.T) {
	// nginx prefix locations match by raw string prefix, so /system also
	// shadows /system-api; flag it as a nesting warning (D-32).
	conflicts := CheckRouteConflicts([]RouteEntry{
		{Path: "/system", Source: "system-web"},
		{Path: "/system-api/", Source: "system-server"},
	})
	require.Equal(t, []RouteConflict{
		{A: "system-server", B: "system-web", Nested: true},
	}, conflicts)
}

func TestRouteRootFallbackNotNested(t *testing.T) {
	// The root "/" is a static fallback shadowing everything by design;
	// nesting against it must not warn, but two roots still conflict.
	conflicts := CheckRouteConflicts([]RouteEntry{
		{Path: "/", Source: "system-web"},
		{Path: "/system-api/", Source: "system-server"},
	})
	require.Empty(t, conflicts)

	conflicts = CheckRouteConflicts([]RouteEntry{
		{Path: "/", Source: "a"},
		{Path: "/", Source: "b"},
	})
	require.Equal(t, []RouteConflict{{A: "a", B: "b", Nested: false}}, conflicts)
}

func TestRouteConflictDeterministicOrder(t *testing.T) {
	entries := []RouteEntry{
		{Path: "/system/", Source: "web"},
		{Path: "/system/api/", Source: "api"},
		{Path: "/system/api/", Source: "api-copy"},
	}
	want := []RouteConflict{
		{A: "api", B: "api-copy", Nested: false},
		{A: "api", B: "web", Nested: true},
		{A: "api-copy", B: "web", Nested: true},
	}
	require.Equal(t, want, CheckRouteConflicts(entries))

	// Input order must not change the result.
	reversed := []RouteEntry{entries[2], entries[1], entries[0]}
	require.Equal(t, want, CheckRouteConflicts(reversed))
}

const specGatewayRouteYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata: { name: legacy-report }
host: reports.example.com
path: /legacy/
port: 9000
upstream: http://127.0.0.1:9000
`

func TestParseGatewayRoute(t *testing.T) {
	gr, err := ParseGatewayRoute([]byte(specGatewayRouteYAML))
	require.NoError(t, err)
	require.Equal(t, "opsx.suaniao.tech/v1alpha1", gr.APIVersion)
	require.Equal(t, "GatewayRoute", gr.Kind)
	require.Equal(t, "legacy-report", gr.Metadata.Name)
	require.Equal(t, "reports.example.com", gr.Host)
	require.Equal(t, "/legacy/", gr.Path)
	require.Equal(t, 9000, gr.Port)
	require.Equal(t, "http://127.0.0.1:9000", gr.Upstream)

	// Host and upstream are optional; an empty host means the default
	// (same-machine) gateway host.
	const minimal = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata: { name: local-tool }
path: /tool/
port: 8080
`
	gr, err = ParseGatewayRoute([]byte(minimal))
	require.NoError(t, err)
	require.Empty(t, gr.Host)
	require.Empty(t, gr.Upstream)
}

func TestParseGatewayRouteRejectsBadPort(t *testing.T) {
	for _, port := range []string{"0", "-1", "65536"} {
		yaml := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata: { name: bad-port }
path: /bad/
port: ` + port + "\n"
		_, err := ParseGatewayRoute([]byte(yaml))
		require.Error(t, err, "port %s must be rejected", port)
	}

	// A missing port decodes to 0 and must be rejected as well.
	const missing = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata: { name: no-port }
path: /no-port/
`
	_, err := ParseGatewayRoute([]byte(missing))
	require.Error(t, err)
}

func TestParseGatewayRouteRejectsInvalidManifest(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"invalid yaml", "apiVersion: [unclosed"},
		{"empty apiVersion", "kind: GatewayRoute\nmetadata: { name: x }\npath: /x/\nport: 80\n"},
		{"bad group", "apiVersion: example.com/v1alpha1\nkind: GatewayRoute\nmetadata: { name: x }\npath: /x/\nport: 80\n"},
		{"bad version", "apiVersion: opsx.suaniao.tech/v1beta1\nkind: GatewayRoute\nmetadata: { name: x }\npath: /x/\nport: 80\n"},
		{"wrong kind", "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: x }\npath: /x/\nport: 80\n"},
		{"missing name", "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: GatewayRoute\npath: /x/\nport: 80\n"},
		{"missing path", "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: GatewayRoute\nmetadata: { name: x }\nport: 80\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseGatewayRoute([]byte(tc.yaml))
			require.Error(t, err)
		})
	}
}
