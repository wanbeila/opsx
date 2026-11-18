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

// preflightFormsYAML exercises every spec form (03-package-format.md
// section 17.4 plus port_free/clock/http), including template strings.
const preflightFormsYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: preflight-forms, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  static: {}
health:
  readiness: { exec: { command: ["true"] } }
preflight:
  - port_free: "8080"
  - port_free: 9090
  - port_free: "{{ .Params.http_port }}"
  - kernel: ">=4.18"
  - cgroup: v2_or_v1
  - conflicts: [docker-ce, podman-docker]
  - disk_free: { path: "{{ .Params.data_root }}", min: 30Gi }
  - clock: {}
  - http: { url: "http://127.0.0.1:8080/health" }
`

func TestParsePreflightSpecForms(t *testing.T) {
	p, err := ParsePackage([]byte(preflightFormsYAML))
	require.NoError(t, err)
	items, err := ParsePreflight(p.Preflight)
	require.NoError(t, err)

	want := []struct{ typ, args string }{
		{"port_free", `{"port":8080}`},
		{"port_free", `{"port":9090}`},
		// Template strings are preserved verbatim for later rendering.
		{"port_free", `{"port":"{{ .Params.http_port }}"}`},
		{"kernel", `{"constraint":">=4.18"}`},
		{"cgroup", `{"mode":"v2_or_v1"}`},
		{"conflicts", `{"packages":["docker-ce","podman-docker"]}`},
		{"disk_free", `{"path":"{{ .Params.data_root }}","min":"30Gi"}`},
		{"clock", `{}`},
		{"http", `{"url":"http://127.0.0.1:8080/health"}`},
	}
	require.Len(t, items, len(want))
	for i, w := range want {
		require.Equal(t, w.typ, items[i].Type, "item %d type", i)
		require.JSONEq(t, w.args, string(items[i].Args), "item %d args", i)
	}

	// The four forms of the spec's docker-engine example (section 17.4).
	spec := parseSpecPackage(t)
	specItems, err := ParsePreflight(spec.Preflight)
	require.NoError(t, err)
	require.Len(t, specItems, 4)
	require.Equal(t, "kernel", specItems[0].Type)
	require.JSONEq(t, `{"constraint":">=4.18"}`, string(specItems[0].Args))
	require.Equal(t, "cgroup", specItems[1].Type)
	require.JSONEq(t, `{"mode":"v2_or_v1"}`, string(specItems[1].Args))
	require.Equal(t, "conflicts", specItems[2].Type)
	require.JSONEq(t, `{"packages":["docker-ce","podman-docker"]}`, string(specItems[2].Args))
	require.Equal(t, "disk_free", specItems[3].Type)
	require.JSONEq(t, `{"path":"{{ .Params.data_root }}","min":"30Gi"}`, string(specItems[3].Args))
}

func TestParsePreflightEmptyAndNullForms(t *testing.T) {
	// No preflight section at all.
	items, err := ParsePreflight(nil)
	require.NoError(t, err)
	require.Empty(t, items)

	// "- clock:" (null value) and an empty conflicts list normalize cleanly.
	p, err := ParsePackage([]byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: empty-forms, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  static: {}
health:
  readiness: { exec: { command: ["true"] } }
preflight:
  - clock:
  - conflicts: []
`))
	require.NoError(t, err)
	items, err = ParsePreflight(p.Preflight)
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, "clock", items[0].Type)
	require.JSONEq(t, `{}`, string(items[0].Args))
	require.Equal(t, "conflicts", items[1].Type)
	require.JSONEq(t, `{"packages":[]}`, string(items[1].Args))
}

func TestParsePreflightRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"unknown type", "preflight:\n  - gpu_free: 1\n"},
		{"scalar entry", "preflight:\n  - 8080\n"},
		{"empty mapping", "preflight:\n  - {}\n"},
		{"multi-key mapping", "preflight:\n  - port_free: 8080\n    kernel: \">=4.18\"\n"},
		{"port_free mapping", "preflight:\n  - port_free: { port: 8080 }\n"},
		{"kernel null", "preflight:\n  - kernel:\n"},
		{"cgroup list", "preflight:\n  - cgroup: [v2]\n"},
		{"conflicts scalar", "preflight:\n  - conflicts: docker-ce\n"},
		{"disk_free scalar", "preflight:\n  - disk_free: /data\n"},
		{"http scalar", "preflight:\n  - http: \"http://127.0.0.1/\"\n"},
		{"clock with args", "preflight:\n  - clock: { skew: 2s }\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePackage([]byte(tc.yaml))
			require.NoError(t, err)
			_, err = ParsePreflight(p.Preflight)
			require.Error(t, err)
		})
	}
}
