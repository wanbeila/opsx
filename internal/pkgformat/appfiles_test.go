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

func TestAppFileRoots(t *testing.T) {
	for _, raw := range []string{"", "hooks: {backup: {builtin: postgres.dump}}"} {
		p, err := ParsePackage([]byte(raw))
		require.NoError(t, err)
		got, err := AppFileRoots(p.Hooks)
		require.NoError(t, err)
		require.Nil(t, got)
	}
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{"[site_config, site_html]", true},
		{"[site_html, site_html]", false},
		{"[site_html, ../site_config]", false},
		{"[site_html, /etc]", false},
		{"[site_html, site_other]", false},
		{"[site_config]", false},
		{"[]", false},
		{"null", false},
		{"site_config", false},
		{"[site_config, site_html], roots: [site_html, site_config]", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			p, err := ParsePackage([]byte("hooks: {backup: {builtin: nginx.files.dump, roots: " + tc.raw + "}}"))
			require.NoError(t, err)
			got, err := AppFileRoots(p.Hooks)
			if !tc.valid {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"site_config", "site_html"}, got)
			hook, err := HookBuiltin(p.Hooks, "backup")
			require.NoError(t, err)
			require.Equal(t, "nginx.files.dump", hook)
		})
	}
}
