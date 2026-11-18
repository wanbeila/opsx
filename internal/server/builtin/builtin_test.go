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

package builtin

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// openTestStore opens a migrated store in a temporary directory.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "opsx.db"))
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func TestBuiltinPackageValid(t *testing.T) {
	p, err := pkgformat.ParsePackage(baselineYAML)
	require.NoError(t, err)
	l, err := pkgformat.ParseLock(baselineLockYAML)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, l))

	require.Equal(t, "server-baseline", p.Metadata.Name)
	require.Equal(t, "1.0.0", p.Metadata.Version)
	require.Equal(t, 1, p.Metadata.Revision)
	require.Equal(t, "server-baseline-1.0.0-1", p.ID())
	require.Equal(t, "node", p.Scope)
	require.Equal(t, []string{"baseline"}, p.Provides)
	require.Equal(t, []string{"linux/amd64", "linux/arm64", "linux/loong64"}, p.Platforms)
	require.Contains(t, p.Runtimes, "static")
	require.Contains(t, p.Health, "readiness")

	// The embedded preflight must normalize to a single clock check.
	items, err := pkgformat.ParsePreflight(p.Preflight)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "clock", items[0].Type)
	require.JSONEq(t, `{}`, string(items[0].Args))

	// Parameter schema defaults per the M2-P3 baseline brief.
	var params map[string]any
	require.NoError(t, p.Params.Decode(&params))
	require.Equal(t, "object", params["type"])
	props, ok := params["properties"].(map[string]any)
	require.True(t, ok)
	defaults := map[string]any{
		"ntp_servers":  []any{},
		"hostname":     "",
		"ops_user":     "ops",
		"swap_off":     true,
		"serve":        false,
		"allow_subnet": "10.0.0.0/8",
		"ports":        []any{},
		"dry_run":      false,
		"sysctl":       map[string]any{"vm.overcommit_memory": "1"},
		"nofile":       65536,
	}
	require.Len(t, props, len(defaults))
	for name, want := range defaults {
		prop, ok := props[name].(map[string]any)
		require.True(t, ok, "param %q must be declared", name)
		require.Equal(t, want, prop["default"], "param %q default", name)
	}
}

func TestBuiltinRegisterIdempotent(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	require.NoError(t, Register(ctx, st))
	first, err := st.GetPackage(ctx, "server-baseline-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, "server-baseline", first.Name)
	require.Equal(t, "1.0.0", first.Version)
	require.Equal(t, 1, first.Revision)
	require.Equal(t, "builtin", first.Trust)
	require.Equal(t, "builtin", first.SignerKeyID)

	// The stored manifest must itself be a valid package.
	p, err := pkgformat.ParsePackage(first.Manifest)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, nil))

	// A second Register skips the existing record: still exactly one row,
	// and CreatedAt is untouched (a re-insert would refresh it).
	time.Sleep(5 * time.Millisecond)
	require.NoError(t, Register(ctx, st))
	list, err := st.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	second, err := st.GetPackage(ctx, first.ID)
	require.NoError(t, err)
	require.Equal(t, first.CreatedAt, second.CreatedAt)
	require.Equal(t, first.Manifest, second.Manifest)
	require.Equal(t, "builtin", second.Trust)
}
