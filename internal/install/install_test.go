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
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// installDirs returns fresh, not-yet-created directories under a temp
// root so the tests also exercise directory creation and never touch
// real system paths (the tests run on Windows too).
func installDirs(t *testing.T) (binDir, unitDir, dataDir, configDir string) {
	t.Helper()
	root := t.TempDir()
	return filepath.Join(root, "bin"),
		filepath.Join(root, "units"),
		filepath.Join(root, "data"),
		filepath.Join(root, "etc-opsx")
}

// requireBinaryCopy asserts dst exists and matches the running test
// binary byte for byte.
func requireBinaryCopy(t *testing.T, dst string) {
	t.Helper()
	info, err := os.Stat(dst)
	require.NoError(t, err)
	require.False(t, info.IsDir())

	src, err := os.Executable()
	require.NoError(t, err)
	want, err := os.ReadFile(src)
	require.NoError(t, err)
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(want), sha256.Sum256(got),
		"installed binary differs from the running executable")
}

func TestInstallServerRequiresAdvertise(t *testing.T) {
	binDir, unitDir, dataDir, configDir := installDirs(t)
	err := InstallServer(ServerInstallOptions{
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "--advertise")
}

func TestInstallServerCreatesFiles(t *testing.T) {
	binDir, unitDir, dataDir, configDir := installDirs(t)

	err := InstallServer(ServerInstallOptions{
		Advertise:     []string{"10.0.0.10:443"},
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	requireBinaryCopy(t, filepath.Join(binDir, "opsx"))

	unit, err := os.ReadFile(filepath.Join(unitDir, "opsx.service"))
	require.NoError(t, err)
	require.Contains(t, string(unit), "--advertise 10.0.0.10:443")
	require.Contains(t, string(unit), "--data-dir "+dataDir)
	require.Contains(t, string(unit), "--master-key-file "+filepath.Join(configDir, "master.key"))
	require.Contains(t, string(unit), "EnvironmentFile=-"+filepath.Join(configDir, "server.env"))
	// Standalone installs carry no co-located resource limits.
	require.NotContains(t, string(unit), "CPUQuota")
	require.NotContains(t, string(unit), "MemoryMax")

	_, err = os.Stat(filepath.Join(configDir, "server.env"))
	require.NoError(t, err)

	for _, dir := range []string{dataDir, configDir} {
		info, err := os.Stat(dir)
		require.NoError(t, err, "directory %s", dir)
		require.True(t, info.IsDir(), "%s is not a directory", dir)
	}
}

func TestCoLocatedInstallRejectsInsufficientResources(t *testing.T) {
	mockCollectors(t, 2, 4<<30)
	binDir, unitDir, dataDir, configDir := installDirs(t)
	opts := ServerInstallOptions{
		CoLocated:     true,
		Advertise:     []string{"10.0.0.10:443"},
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	}

	err := InstallServer(opts)
	require.ErrorIs(t, err, ErrInsufficientResources)
	// A rejected install must not leave partial state behind.
	_, statErr := os.Stat(filepath.Join(binDir, "opsx"))
	require.True(t, os.IsNotExist(statErr))
	_, statErr = os.Stat(unitDir)
	require.True(t, os.IsNotExist(statErr))

	// --i-know-what-i-am-doing (ForceUnsafe) is the only bypass.
	opts.ForceUnsafe = true
	require.NoError(t, InstallServer(opts))
	requireBinaryCopy(t, filepath.Join(binDir, "opsx"))
}

func TestInstallAgentCreatesFiles(t *testing.T) {
	binDir, unitDir, _, _ := installDirs(t)

	err := InstallAgent(AgentInstallOptions{
		BinDir:        binDir,
		UnitDir:       unitDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	requireBinaryCopy(t, filepath.Join(binDir, "opsx-agent"))

	unit, err := os.ReadFile(filepath.Join(unitDir, "opsx-agent.service"))
	require.NoError(t, err)
	require.Contains(t, string(unit), "ExecStart=/opt/opsx/bin/opsx-agent run")
	require.Contains(t, string(unit), "Description=opsx agent")
}

func TestInstallServerCoLocatedUnitHasLimits(t *testing.T) {
	binDir, unitDir, dataDir, configDir := installDirs(t)

	err := InstallServer(ServerInstallOptions{
		CoLocated:     true,
		Advertise:     []string{"10.0.0.10:443"},
		BinDir:        binDir,
		UnitDir:       unitDir,
		DataDir:       dataDir,
		ConfigDir:     configDir,
		SkipSystemctl: true,
	})
	require.NoError(t, err)

	unit, err := os.ReadFile(filepath.Join(unitDir, "opsx.service"))
	require.NoError(t, err)
	require.Contains(t, string(unit), "CPUQuota=100%")
	require.Contains(t, string(unit), "MemoryMax=1536M")
}