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

package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestBaselineCLIShow(t *testing.T) {
	dir := seedPkgDir(t)

	// Before the control plane ever registered the built-in package the
	// command fails with an actionable message.
	_, err := runPkgCLI(t, dir, "baseline", "show")
	require.Error(t, err)
	require.Contains(t, err.Error(), "未注册")

	// Register the built-in package the way server startup does.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, builtin.Register(context.Background(), st))
	require.NoError(t, st.Close())

	// Table output: metadata plus the parameter defaults table.
	out, err := runPkgCLI(t, dir, "baseline", "show")
	require.NoError(t, err)
	require.Contains(t, out, "server-baseline-1.0.0-1")
	require.Contains(t, out, "builtin")
	require.Contains(t, out, "PARAM")
	require.Contains(t, out, "ops_user")
	require.Contains(t, out, "ntp_servers")
	require.Contains(t, out, "65536")
	require.Contains(t, out, "vm.overcommit_memory")
	require.Contains(t, out, "10.0.0.0/8")

	// JSON output: package metadata and the defaults map.
	out, err = runPkgCLI(t, dir, "baseline", "show", "--json")
	require.NoError(t, err)
	var body struct {
		Package struct {
			ID       string   `json:"id"`
			Name     string   `json:"name"`
			Version  string   `json:"version"`
			Revision int      `json:"revision"`
			Trust    string   `json:"trust"`
			Scope    string   `json:"scope"`
			Provides []string `json:"provides"`
		} `json:"package"`
		Defaults map[string]any `json:"defaults"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &body), "output: %s", out)
	require.Equal(t, "server-baseline-1.0.0-1", body.Package.ID)
	require.Equal(t, "server-baseline", body.Package.Name)
	require.Equal(t, "1.0.0", body.Package.Version)
	require.Equal(t, 1, body.Package.Revision)
	require.Equal(t, "builtin", body.Package.Trust)
	require.Equal(t, "node", body.Package.Scope)
	require.Equal(t, []string{"baseline"}, body.Package.Provides)
	require.Equal(t, "ops", body.Defaults["ops_user"])
	require.EqualValues(t, 65536, body.Defaults["nofile"])
	require.Equal(t, true, body.Defaults["swap_off"])
	require.Equal(t, false, body.Defaults["dry_run"])
	require.Equal(t, false, body.Defaults["serve"])
	require.Equal(t, "10.0.0.0/8", body.Defaults["allow_subnet"])
	require.Equal(t, "", body.Defaults["hostname"])
	require.Equal(t, map[string]any{"vm.overcommit_memory": "1"}, body.Defaults["sysctl"])

	// An uninitialized data directory is refused.
	_, err = runPkgCLI(t, t.TempDir(), "baseline", "show")
	require.Error(t, err)
	require.Contains(t, err.Error(), "尚未初始化")
}
