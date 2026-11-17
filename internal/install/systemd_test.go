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

package install

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const serverExecStart = "ExecStart=/opt/opsx/bin/opsx server --data-dir /var/lib/opsx/server --listen :443"

func TestRenderServerUnitStandalone(t *testing.T) {
	data, err := RenderServerUnit(false)
	require.NoError(t, err)
	unit := string(data)

	require.Contains(t, unit, serverExecStart)
	require.NotContains(t, unit, "CPUQuota")
	require.NotContains(t, unit, "MemoryMax")
	requireCommonUnitDirectives(t, unit)
	requireNoTemplateLeftovers(t, unit)
}

func TestRenderServerUnitCoLocated(t *testing.T) {
	data, err := RenderServerUnit(true)
	require.NoError(t, err)
	unit := string(data)

	require.Contains(t, unit, serverExecStart)
	require.Contains(t, unit, "CPUQuota=100%")
	require.Contains(t, unit, "MemoryMax=1536M")
	requireCommonUnitDirectives(t, unit)
	requireNoTemplateLeftovers(t, unit)
}

func TestRenderAgentUnit(t *testing.T) {
	data, err := RenderAgentUnit()
	require.NoError(t, err)
	unit := string(data)

	require.Contains(t, unit, "ExecStart=/opt/opsx/bin/opsx-agent run")
	require.Contains(t, unit, "Description=opsx agent")
	require.NotContains(t, unit, "CPUQuota")
	require.NotContains(t, unit, "MemoryMax")
	requireCommonUnitDirectives(t, unit)
	requireNoTemplateLeftovers(t, unit)
}

// requireCommonUnitDirectives checks the directives shared by both units.
func requireCommonUnitDirectives(t *testing.T, unit string) {
	t.Helper()
	for _, directive := range []string{
		"After=network-online.target",
		"Wants=network-online.target",
		"Type=simple",
		"Restart=on-failure",
		"RestartSec=5",
		"LimitNOFILE=65536",
		"WantedBy=multi-user.target",
	} {
		require.Contains(t, unit, directive)
	}
}

// requireNoTemplateLeftovers ensures no unrendered template actions remain.
func requireNoTemplateLeftovers(t *testing.T, unit string) {
	t.Helper()
	require.False(t, strings.Contains(unit, "{{"), "unrendered template action in unit:\n%s", unit)
}
