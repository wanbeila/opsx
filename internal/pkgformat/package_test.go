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

func TestParsePackageHooks(t *testing.T) {
	raw := []byte(`
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: db, version: 1.0.0, revision: 1 }
hooks:
  backup: { builtin: postgres.dump }
`)
	p, err := ParsePackage(raw)
	require.NoError(t, err)
	require.Len(t, p.Hooks, 1)
	_, ok := p.Hooks["backup"]
	require.True(t, ok)

	plain, err := ParsePackage([]byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: db, version: 1.0.0, revision: 1 }\n"))
	require.NoError(t, err)
	require.Empty(t, plain.Hooks)
}

func TestParseMetrics(t *testing.T) {
	raw := []byte(`
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: system-server, version: 2.3.0, revision: 1 }
metrics:
  - port: "{{ .Params.mgmt_port }}"
    path: /actuator/prometheus
  - companion: postgres-exporter
    port: 9187
`)
	pkg, err := ParsePackage(raw)
	require.NoError(t, err)
	require.Equal(t, []MetricTarget{
		{Port: "{{ .Params.mgmt_port }}", Path: "/actuator/prometheus"},
		{Companion: "postgres-exporter", Port: "9187"},
	}, pkg.Metrics)
	require.Empty(t, pkg.Metrics[1].Path, "missing path stays empty; the caller supplies /metrics")
}

func TestParsePackageWithoutMetrics(t *testing.T) {
	raw := []byte(`
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: nginx, version: 1.4.0, revision: 1 }
dashboards:
  - title: ignored
`)
	pkg, err := ParsePackage(raw)
	require.NoError(t, err)
	require.Nil(t, pkg.Metrics)
}
