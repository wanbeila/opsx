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

package approval

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultOperations(t *testing.T) {
	require.Equal(t, []string{
		"deployment.delete",
		"site_secret.rotate",
		"site_secret.clear_previous",
		"package.script",
		"backup.restore",
		"instance.restore",
		"terminal.open",
		"command.exec",
		"vendor.assist",
	}, DefaultOperations())

	action, ok := ActionFor("site_secret.rotate")
	require.True(t, ok)
	require.Equal(t, "secret.use", action)

	_, ok = ActionFor("nope")
	require.False(t, ok)

	want := map[string]string{
		"deployment.delete":          "deployment.delete",
		"site_secret.rotate":         "secret.use",
		"site_secret.clear_previous": "secret.use",
		"package.script":             "deployment.apply",
		"backup.restore":             "user.manage",
		"instance.restore":           "deployment.apply",
		"terminal.open":              "terminal.open",
		"command.exec":               "node.exec",
		"vendor.assist":              "user.manage",
	}
	for op, action := range want {
		got, ok := ActionFor(op)
		require.True(t, ok, op)
		require.Equal(t, action, got, op)
	}
}

func TestParseOperations(t *testing.T) {
	got, err := ParseOperations("deployment.delete, site_secret.rotate")
	require.NoError(t, err)
	require.Equal(t, []string{"deployment.delete", "site_secret.rotate"}, got)

	got, err = ParseOperations("")
	require.NoError(t, err)
	require.Empty(t, got)

	_, err = ParseOperations("nope")
	require.Error(t, err)
}
