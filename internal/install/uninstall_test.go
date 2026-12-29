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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// uninstallFixture creates a fake installed layout under a fresh temp
// root: bin/<name>, units/<name>.service and populated platform data
// and config directories. The data directory is named platform-data so
// tests can place business data under root/data without colliding.
func uninstallFixture(t *testing.T, name string) (root, binDir, unitDir, dataDir, configDir string) {
	t.Helper()
	root = t.TempDir()
	binDir = filepath.Join(root, "bin")
	unitDir = filepath.Join(root, "units")
	dataDir = filepath.Join(root, "platform-data")
	configDir = filepath.Join(root, "etc-opsx")
	for _, dir := range []string{binDir, unitDir, dataDir, configDir} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte("binary"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(unitDir, name+".service"), []byte("[Unit]\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "state.db"), []byte("state"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("config"), 0o644))
	return root, binDir, unitDir, dataDir, configDir
}

// requireGone asserts path no longer exists.
func requireGone(t *testing.T, path string) {
	t.Helper()
	_, err := os.Stat(path)
	require.True(t, os.IsNotExist(err), "%s still exists (stat err: %v)", path, err)
}

func TestUninstallServerRemovesFiles(t *testing.T) {
	_, binDir, unitDir, dataDir, configDir := uninstallFixture(t, "opsx")

	err := UninstallServer(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	requireGone(t, filepath.Join(binDir, "opsx"))
	requireGone(t, filepath.Join(unitDir, "opsx.service"))
	requireGone(t, dataDir)
	requireGone(t, configDir)

	// A repeated uninstall must succeed on the already-removed files.
	require.NoError(t, UninstallServer(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	}))
}

func TestUninstallDoesNotTouchBusinessData(t *testing.T) {
	root, binDir, unitDir, dataDir, configDir := uninstallFixture(t, "opsx")

	// Business data lives under root/data, outside every platform dir.
	businessFile := filepath.Join(root, "data", "myapp", "important.dat")
	require.NoError(t, os.MkdirAll(filepath.Dir(businessFile), 0o755))
	require.NoError(t, os.WriteFile(businessFile, []byte("business data"), 0o644))

	err := UninstallServer(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	// Platform files are gone, business data is untouched.
	requireGone(t, filepath.Join(binDir, "opsx"))
	requireGone(t, dataDir)
	requireGone(t, configDir)
	got, err := os.ReadFile(businessFile)
	require.NoError(t, err)
	require.Equal(t, "business data", string(got))
}

func TestUninstallWithoutPurgeKeepsData(t *testing.T) {
	_, binDir, unitDir, dataDir, configDir := uninstallFixture(t, "opsx")

	err := UninstallServer(UninstallOptions{
		PurgeData:     false,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	requireGone(t, filepath.Join(binDir, "opsx"))
	requireGone(t, filepath.Join(unitDir, "opsx.service"))
	for _, path := range []string{
		filepath.Join(dataDir, "state.db"),
		filepath.Join(configDir, "config.yaml"),
	} {
		_, err := os.Stat(path)
		require.NoError(t, err, "%s was removed without --purge-data", path)
	}
}

func TestUninstallAgentRemovesFiles(t *testing.T) {
	_, binDir, unitDir, dataDir, configDir := uninstallFixture(t, "opsx-agent")

	err := UninstallAgent(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	requireGone(t, filepath.Join(binDir, "opsx-agent"))
	requireGone(t, filepath.Join(unitDir, "opsx-agent.service"))
	requireGone(t, dataDir)
	requireGone(t, configDir)
}

func TestUninstallMissingFilesTolerated(t *testing.T) {
	// Nothing was ever installed: uninstall must still succeed.
	root := t.TempDir()
	err := UninstallServer(UninstallOptions{
		PurgeData:     true,
		BinDir:        filepath.Join(root, "bin"),
		UnitDir:       filepath.Join(root, "units"),
		DataDir:       filepath.Join(root, "platform-data"),
		ConfigDir:     filepath.Join(root, "etc-opsx"),
		SkipSystemctl: true,
	})
	require.NoError(t, err)
}

func TestCoLocatedUninstallPreservesSiblingComponent(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	unitDir := filepath.Join(root, "units")
	sharedData := filepath.Join(root, "var-lib-opsx")
	serverData := filepath.Join(sharedData, "server")
	sharedConfig := filepath.Join(root, "etc-opsx")
	serverConfig := filepath.Join(sharedConfig, "server")
	agentPKI := filepath.Join(sharedConfig, "pki")

	for _, d := range []string{binDir, unitDir, serverData, serverConfig, agentPKI} {
		require.NoError(t, os.MkdirAll(d, 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "opsx"), []byte("srv"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "opsx-agent"), []byte("agt"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(unitDir, "opsx.service"), []byte("[Unit]\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(unitDir, "opsx-agent.service"), []byte("[Unit]\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(serverData, "opsx.db"), []byte("db"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sharedData, "agent.state"), []byte("st"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sharedConfig, "master.key"), []byte("mk"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(serverConfig, "master.key"), []byte("mk2"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sharedConfig, "agent.yaml"), []byte("ay"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sharedConfig, "policy.yaml"), []byte("py"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(agentPKI, "node.crt"), []byte("crt"), 0o600))

	// Uninstalling agent with legacy shared /var/lib/opsx and /etc/opsx must
	// preserve control plane DB and master keys.
	require.NoError(t, UninstallAgent(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       sharedData,
		ConfigDir:     sharedConfig,
		SkipSystemctl: true,
	}))
	requireGone(t, filepath.Join(binDir, "opsx-agent"))
	requireGone(t, filepath.Join(sharedData, "agent.state"))
	requireGone(t, filepath.Join(sharedConfig, "agent.yaml"))
	requireGone(t, filepath.Join(sharedConfig, "policy.yaml"))
	requireGone(t, agentPKI)
	// Control plane files remain intact.
	_, err := os.Stat(filepath.Join(serverData, "opsx.db"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(sharedConfig, "master.key"))
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(serverConfig, "master.key"))
	require.NoError(t, err)

	// Re-create agent config in sharedConfig and uninstall server; agent config must stay.
	require.NoError(t, os.WriteFile(filepath.Join(sharedConfig, "agent.yaml"), []byte("ay"), 0o600))
	require.NoError(t, UninstallServer(UninstallOptions{
		PurgeData:     true,
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       serverData,
		ConfigDir:     sharedConfig,
		SkipSystemctl: true,
	}))
	requireGone(t, serverData)
	requireGone(t, filepath.Join(sharedConfig, "master.key"))
	requireGone(t, serverConfig)
	_, err = os.Stat(filepath.Join(sharedConfig, "agent.yaml"))
	require.NoError(t, err)
}
