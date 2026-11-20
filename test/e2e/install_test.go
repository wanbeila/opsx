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

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
)

// randomPassphrase generates a fresh custody passphrase at runtime so no
// test secret is ever committed.
func randomPassphrase(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 16)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(buf)
}

// TestBackupRestoreCLI walks the full backup lifecycle through the
// command line: initialize a data directory → write data via the store →
// backup → wipe the directory → restore → verify the data is back.
func TestBackupRestoreCLI(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	dataDir := t.TempDir()
	backupDir := t.TempDir()

	// Initialize the data directory without starting the listener.
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       dataDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dataDir, "master.key"),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Close())

	// Write recognizable data through the store.
	const settingName, settingValue = "e2e-marker", "backup-restore-roundtrip"
	st, err := store.Open(filepath.Join(dataDir, "opsx.db"))
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), settingName, settingValue))
	require.NoError(t, st.Close())

	// The backup CLI prints the archive path.
	var backupOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &backupOut,
		"backup", "--data-dir", dataDir, "--output-dir", backupDir))
	backupFile := strings.TrimSpace(backupOut.String())
	require.NotEmpty(t, backupFile)
	require.FileExists(t, backupFile)
	require.True(t, strings.HasPrefix(filepath.Base(backupFile), "opsx-backup-"),
		"unexpected backup file name %q", backupFile)

	// Wipe the data directory entirely.
	require.NoError(t, os.RemoveAll(dataDir))
	require.NoDirExists(t, dataDir)

	// The wiped directory has no approval row. Turn the policy off in a
	// fresh database so this round-trip still proves the archive, then
	// let restore replace that database.
	require.NoError(t, os.MkdirAll(dataDir, 0o755))
	st, err = store.Open(filepath.Join(dataDir, "opsx.db"))
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, ""))
	require.NoError(t, st.Close())

	// The restore CLI recreates it from the archive.
	require.NoError(t, runServerCLI(t, io.Discard,
		"restore", "--backup-file", backupFile, "--data-dir", dataDir))

	// The data is back.
	st, err = store.Open(filepath.Join(dataDir, "opsx.db"))
	require.NoError(t, err)
	defer st.Close()
	got, err := st.GetSetting(context.Background(), settingName)
	require.NoError(t, err)
	require.Equal(t, settingValue, got)
}

// TestKeyExportImportCLI exports the master key under a passphrase,
// deletes the original key file and imports it back, verifying the key
// bytes are identical. It also covers the --force overwrite guard.
func TestKeyExportImportCLI(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "master.key")
	exportFile := filepath.Join(dir, "master.key.enc")

	// Generate a master key file.
	key, err := seal.LoadOrCreateKey(keyFile, true)
	require.NoError(t, err)

	t.Setenv("OPSX_KEY_PASSPHRASE", randomPassphrase(t))
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-export", "--master-key-file", keyFile, "--output", exportFile))
	require.FileExists(t, exportFile)

	// Delete the original, then import it back.
	require.NoError(t, os.Remove(keyFile))
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-import", "--input", exportFile, "--master-key-file", keyFile))

	got, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(got)))
	require.NoError(t, err)
	require.Equal(t, key[:], decoded, "imported key must match the exported key")

	// The key file is written with 0600 permissions (POSIX only).
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyFile)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}

	// Importing onto an existing target without --force is refused and
	// leaves the file untouched.
	err = runServerCLI(t, io.Discard,
		"key-import", "--input", exportFile, "--master-key-file", keyFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--force")
	unchanged, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.Equal(t, got, unchanged)

	// With --force the import succeeds and restores the same key.
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-import", "--input", exportFile, "--master-key-file", keyFile, "--force"))
	forced, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.Equal(t, got, forced)
}

// TestKeyImportWrongPassphrase verifies that a wrong passphrase fails the
// import and never creates or overwrites the target key file.
func TestKeyImportWrongPassphrase(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "master.key")
	exportFile := filepath.Join(dir, "master.key.enc")

	_, err := seal.LoadOrCreateKey(keyFile, true)
	require.NoError(t, err)
	t.Setenv("OPSX_KEY_PASSPHRASE", randomPassphrase(t))
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-export", "--master-key-file", keyFile, "--output", exportFile))

	// Wrong passphrase against a missing target: error, no file created.
	require.NoError(t, os.Remove(keyFile))
	t.Setenv("OPSX_KEY_PASSPHRASE", randomPassphrase(t))
	err = runServerCLI(t, io.Discard,
		"key-import", "--input", exportFile, "--master-key-file", keyFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "口令")
	require.NoFileExists(t, keyFile)

	// Wrong passphrase against an existing target with --force: error,
	// the original file is left untouched.
	_, err = seal.LoadOrCreateKey(keyFile, true)
	require.NoError(t, err)
	original, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	err = runServerCLI(t, io.Discard,
		"key-import", "--input", exportFile, "--master-key-file", keyFile, "--force")
	require.Error(t, err)
	require.Contains(t, err.Error(), "口令")
	after, err := os.ReadFile(keyFile)
	require.NoError(t, err)
	require.Equal(t, original, after, "failed import must not overwrite the key file")
}

// TestInstallUninstallCLISmoke checks the install/uninstall wiring at the
// CLI level. Installation targets systemd and system paths, so the
// destructive file operations stay covered by the internal/install unit
// tests; here we verify command registration, the platform guard on
// non-Linux hosts and the non-destructive --purge-data confirmation path
// on Linux.
func TestInstallUninstallCLISmoke(t *testing.T) {
	root := cli.NewServerCommand()
	for _, name := range []string{"install", "uninstall", "backup", "restore", "key-export", "key-import"} {
		cmd, _, err := root.Find([]string{name})
		require.NoError(t, err, "subcommand %s must be registered", name)
		require.Equal(t, name, cmd.Name())
	}

	if runtime.GOOS != "linux" {
		// Both binaries reject installation on non-Linux platforms.
		for _, args := range [][]string{{"install"}, {"uninstall"}} {
			err := runServerCLI(t, io.Discard, args...)
			require.Error(t, err)
			require.Contains(t, err.Error(), "仅支持 Linux")

			agentCmd := cli.NewAgentCommand()
			agentCmd.SetArgs(args)
			agentCmd.SetOut(io.Discard)
			agentCmd.SetErr(io.Discard)
			err = agentCmd.Execute()
			require.Error(t, err)
			require.Contains(t, err.Error(), "仅支持 Linux")
		}
		return
	}

	// On Linux, --purge-data without --yes must ask for confirmation and
	// abort on a declined answer before touching any file or service.
	cmd := cli.NewServerCommand()
	cmd.SetArgs([]string{"uninstall", "--purge-data"})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetIn(strings.NewReader("n\n"))
	err := cmd.Execute()
	require.Error(t, err)
	require.Contains(t, err.Error(), "已取消卸载")
}
