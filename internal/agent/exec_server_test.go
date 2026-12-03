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

package agent

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// TestListenExecSocketUmask checks that the execution socket is created
// with umask 0177 and that the previous mask is restored immediately,
// including when listen fails. The listen call is stubbed so Windows
// does not need a Unix socket. Serve on Windows still uses the listener
// the caller passed and does not change its permissions.
func TestListenExecSocketUmask(t *testing.T) {
	var masks []int
	prevUmask := execUmask
	prevListen := listenUnix
	execUmask = func(mask int) int {
		masks = append(masks, mask)
		if len(masks) == 1 {
			return 0o022
		}
		return 0
	}
	listenUnix = func(network, address string) (net.Listener, error) {
		if network != "unix" {
			t.Fatalf("network = %q, want unix", network)
		}
		if len(masks) != 1 || masks[0] != 0o177 {
			t.Fatalf("umask during listen = %v, want [0177]", masks)
		}
		return nil, errors.New("no socket")
	}
	t.Cleanup(func() {
		execUmask = prevUmask
		listenUnix = prevListen
	})

	_, err := listenExecSocket(filepath.Join(t.TempDir(), "exec.sock"))
	if err == nil || err.Error() != "no socket" {
		t.Fatalf("listenExecSocket err = %v, want no socket", err)
	}
	if len(masks) != 2 || masks[1] != 0o022 {
		t.Fatalf("umask after listen = %v, want restore 022", masks)
	}
}

func TestBuildTaskRegistryRegistersAgentUninstall(t *testing.T) {
	dir := t.TempDir()
	reg, _, _, err := buildTaskRegistry(Options{
		Config: Config{
			Servers:  []string{"https://127.0.0.1:8443"},
			PKIDir:   dir,
			StateDir: dir,
		},
		Policy: Policy{
			Mode: ModeManage,
		},
		ArtifactCacheDir: dir,
	})
	require.NoError(t, err)

	mod, err := reg.Get("agent.uninstall")
	require.NoError(t, err)
	require.Equal(t, "agent.uninstall", mod.Name())
	require.NoError(t, reg.CheckPolicy("agent.uninstall", nil))

	monReg, _, _, err := buildTaskRegistry(Options{
		Config: Config{
			Servers:  []string{"https://127.0.0.1:8443"},
			PKIDir:   dir,
			StateDir: dir,
		},
		Policy: Policy{
			Mode: ModeMonitor,
		},
		ArtifactCacheDir: dir,
	})
	require.NoError(t, err)
	require.ErrorIs(t, monReg.CheckPolicy("agent.uninstall", nil), task.ErrPolicyDenied)
}
