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
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadPolicyDefaultsWhenMissing(t *testing.T) {
	p, err := LoadPolicy(filepath.Join(t.TempDir(), "missing.yaml"))
	require.NoError(t, err)
	require.Equal(t, ModeMonitor, p.Mode)
	require.False(t, p.Terminal)
	require.False(t, p.Scripts.Enabled)
	require.False(t, p.AdhocCommand.Enabled)
	require.Equal(t, 2, p.MaxConcurrentTasks)
}

func TestLoadPolicyParsesSpecExample(t *testing.T) {
	// The YAML example from docs/specs/04-security-model.md section 6,
	// with the publisher key replaced by a test value.
	const specExample = `mode: manage
modules:
  allow: [file, artifact, systemd, compose, sysctl, user, mount]
terminal: false
adhoc_command:
  enabled: false
  readonly_allowlist: [df, free, ss, uptime]
scripts:
  enabled: true
  trusted_publishers:
    - name: hbt-official
      key: ed25519:TESTKEY
paths:
  writable: [/opt/opsx, /data]
systemd:
  unit_prefix: opsx-
max_concurrent_tasks: 2
`
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte(specExample), 0o600))

	p, err := LoadPolicy(path)
	require.NoError(t, err)
	require.Equal(t, Policy{
		Mode: ModeManage,
		Modules: Modules{
			Allow: []string{"file", "artifact", "systemd", "compose", "sysctl", "user", "mount"},
		},
		Terminal: false,
		AdhocCommand: AdhocCommand{
			Enabled:           false,
			ReadonlyAllowlist: []string{"df", "free", "ss", "uptime"},
		},
		Scripts: Scripts{
			Enabled: true,
			TrustedPublishers: []TrustedPublisher{
				{Name: "hbt-official", Key: "ed25519:TESTKEY"},
			},
		},
		Paths:              Paths{Writable: []string{"/opt/opsx", "/data"}},
		Systemd:            Systemd{UnitPrefix: "opsx-"},
		MaxConcurrentTasks: 2,
	}, p)
}

func TestEnableTerminalPolicyCreatesMonitorFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "opsx", "policy.yaml")
	require.NoError(t, EnableTerminalPolicy(path))
	p, err := LoadPolicy(path)
	require.NoError(t, err)
	require.Equal(t, ModeMonitor, p.Mode)
	require.True(t, p.Terminal)

	require.NoError(t, os.WriteFile(path, []byte("mode: manage\nterminal: false\n"), 0o600))
	require.NoError(t, EnableTerminalPolicy(path))
	p, err = LoadPolicy(path)
	require.NoError(t, err)
	require.Equal(t, ModeManage, p.Mode)
	require.True(t, p.Terminal)
}

func TestLoadPolicyRejectsUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte("mode: monitor\ntermnal: true\n"), 0o600))
	_, err := LoadPolicy(path)
	require.Error(t, err)
}

func TestLoadPolicyRejectsBadMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte("mode: admin\n"), 0o600))
	_, err := LoadPolicy(path)
	require.Error(t, err)
}

func TestLoadPolicyRejectsLoosePermissions(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("permission bits are only enforced on Linux")
	}
	dir := t.TempDir()
	content := []byte("mode: monitor\n")

	loose := filepath.Join(dir, "loose.yaml")
	require.NoError(t, os.WriteFile(loose, content, 0o600))
	require.NoError(t, os.Chmod(loose, 0o644))
	_, err := LoadPolicy(loose)
	require.Error(t, err, "0644 policy must be rejected")

	tight := filepath.Join(dir, "tight.yaml")
	require.NoError(t, os.WriteFile(tight, content, 0o600))
	require.NoError(t, os.Chmod(tight, 0o600))
	p, err := LoadPolicy(tight)
	require.NoError(t, err, "0600 policy must be accepted")
	require.Equal(t, ModeMonitor, p.Mode)
}

func TestEnableManagePolicyAllowsAgentUninstall(t *testing.T) {
	dir := t.TempDir()

	// Fresh policy file: empty Modules.Allow stays empty so all modules (including agent.uninstall) are allowed.
	fresh := filepath.Join(dir, "fresh.yaml")
	require.NoError(t, EnableManagePolicy(fresh))
	p, err := LoadPolicy(fresh)
	require.NoError(t, err)
	require.Equal(t, ModeManage, p.Mode)
	require.Empty(t, p.Modules.Allow)

	// Pre-configured non-empty allowlist gains "agent.uninstall" without dropping existing entries.
	restricted := filepath.Join(dir, "restricted.yaml")
	require.NoError(t, os.WriteFile(restricted, []byte("mode: monitor\nmodules:\n  allow: [file.write]\n"), 0o600))
	require.NoError(t, EnableManagePolicy(restricted))
	p, err = LoadPolicy(restricted)
	require.NoError(t, err)
	require.Equal(t, ModeManage, p.Mode)
	require.Equal(t, []string{"file.write", "agent.uninstall", "agent.upgrade"}, p.Modules.Allow)
}
