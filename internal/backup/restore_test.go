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

package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

// repackArchive rewrites files (member name -> content) as a tar.gz at
// outPath, so tests can tamper with an archive produced by Create.
func repackArchive(t *testing.T, files map[string][]byte, outPath string) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	f, err := os.Create(outPath)
	require.NoError(t, err)
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for _, name := range names {
		data := files[name]
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	require.NoError(t, f.Close())
}

// writeSingleEntryArchive writes a tar.gz containing exactly one regular
// file entry with the given (possibly unsafe) name.
func writeSingleEntryArchive(t *testing.T, outPath, entryName string) {
	t.Helper()
	payload := []byte("evil")
	repackArchive(t, map[string][]byte{entryName: payload}, outPath)
}

func TestRestoreRoundTrip(t *testing.T) {
	dataDir, st := setupDataDir(t)
	tsdbFiles := writeTSDBFiles(t, dataDir)
	backupPath, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)

	// The CLI stops the service before restoring: close the store, wipe
	// the data directory and plant stale files that must be replaced.
	require.NoError(t, st.Close())
	require.NoError(t, os.RemoveAll(dataDir))
	require.NoError(t, os.MkdirAll(filepath.Join(dataDir, "tsdb"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "opsx.db"), []byte("stale"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "tsdb", "stale"), []byte("stale"), 0o644))

	require.NoError(t, Restore(RestoreOptions{BackupFile: backupPath, DataDir: dataDir}))

	// Stale files must be gone.
	_, err = os.Stat(filepath.Join(dataDir, "tsdb", "stale"))
	assert.True(t, os.IsNotExist(err), "stale tsdb file must be removed")

	// The restored database must contain the original data.
	restored, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { restored.Close() })
	var n int
	require.NoError(t, restored.DB().QueryRow(`SELECT COUNT(*) FROM backup_probe`).Scan(&n))
	assert.Equal(t, 2, n)
	var v string
	require.NoError(t, restored.DB().QueryRow(`SELECT v FROM backup_probe WHERE id = 1`).Scan(&v))
	assert.Equal(t, "alpha", v)

	// The TSDB files must be restored byte-for-byte.
	for rel, want := range tsdbFiles {
		got, err := os.ReadFile(filepath.Join(dataDir, filepath.FromSlash(rel)))
		require.NoError(t, err, "tsdb file %s", rel)
		assert.Equal(t, want, got, "tsdb file %s", rel)
	}
}

func TestRestoreRejectsUnlistedSnapshotArtifact(t *testing.T) {
	live, st := setupDataDir(t)
	content := []byte("a release")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	require.NoError(t, st.PutArtifactMeta(t.Context(), store.ArtifactMeta{SHA256: sha, Size: int64(len(content))}))
	require.NoError(t, os.Mkdir(filepath.Join(live, "artifacts"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(live, "artifacts", sha), content, 0600))
	archive, err := Create(BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)

	// Reproduce an old backup taken while the blob was removed after VACUUM.
	// Its own manifest is consistent, and the live DB no longer lists the blob.
	files := extractArchive(t, archive)
	m := readManifest(t, files)
	delete(files, "artifacts/"+sha)
	m.Files = slices.DeleteFunc(m.Files, func(e FileEntry) bool { return e.Path == "artifacts/"+sha })
	files["manifest.json"], err = json.Marshal(m)
	require.NoError(t, err)
	repackArchive(t, files, archive)
	require.NoError(t, st.DeleteArtifactMeta(t.Context(), sha))
	require.ErrorIs(t, verifyUpgradeArchive(archive), ErrBackupTampered)

	dest := t.TempDir()
	db := filepath.Join(dest, "opsx.db")
	require.NoError(t, os.WriteFile(db, []byte("original"), 0600))
	require.ErrorIs(t, Restore(RestoreOptions{BackupFile: archive, DataDir: dest}), ErrBackupTampered)
	got, err := os.ReadFile(db)
	require.NoError(t, err)
	require.Equal(t, "original", string(got))

	drillDir := t.TempDir()
	err = Drill(t.Context(), DrillOptions{BackupFile: archive, DataDir: drillDir, LiveDataDir: live})
	require.ErrorIs(t, err, ErrBackupTampered)
	require.NoFileExists(t, filepath.Join(drillDir, "opsx.db"))
	require.NoFileExists(t, filepath.Join(drillDir, DrillMarker))
}

func TestRestoreDetectsTamperedBackup(t *testing.T) {
	dataDir, _ := setupDataDir(t)
	writeTSDBFiles(t, dataDir)
	backupPath, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)

	// Modify a file inside the archive without updating the manifest.
	files := extractArchive(t, backupPath)
	const victim = "tsdb/01J0000000000000000000000/index"
	files[victim] = []byte("tampered-content")
	repackArchive(t, files, backupPath)

	err = Restore(RestoreOptions{BackupFile: backupPath, DataDir: dataDir})
	require.ErrorIs(t, err, ErrBackupTampered)

	// Validation must fail before any data is replaced.
	got, err := os.ReadFile(filepath.Join(dataDir, filepath.FromSlash(victim)))
	require.NoError(t, err)
	assert.Equal(t, []byte("index-data"), got)
}

func TestRestoreValidatesManifestChecksums(t *testing.T) {
	dataDir, _ := setupDataDir(t)
	backupPath, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)

	// Corrupt a SHA-256 recorded in manifest.json.
	files := extractArchive(t, backupPath)
	m := readManifest(t, files)
	require.NotEmpty(t, m.Files)
	m.Files[0].SHA256 = strings.Repeat("0", 64)
	data, err := json.MarshalIndent(m, "", "  ")
	require.NoError(t, err)
	files["manifest.json"] = data
	repackArchive(t, files, backupPath)

	err = Restore(RestoreOptions{BackupFile: backupPath, DataDir: dataDir})
	require.ErrorIs(t, err, ErrBackupTampered)
}

func TestRestoreRejectsPathTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "tsdb/../../evil", "/etc/evil", "C:/evil", `..\evil`} {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			backupPath := filepath.Join(t.TempDir(), "evil.tar.gz")
			writeSingleEntryArchive(t, backupPath, name)

			err := Restore(RestoreOptions{BackupFile: backupPath, DataDir: dataDir})
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrBackupTampered)

			// Nothing may be written into the data directory.
			entries, err := os.ReadDir(dataDir)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

func TestRestoreRejectsUnlistedFile(t *testing.T) {
	dataDir, _ := setupDataDir(t)
	backupPath, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)

	// Add a file that the manifest does not list.
	files := extractArchive(t, backupPath)
	files["tsdb/unlisted"] = []byte("extra")
	repackArchive(t, files, backupPath)

	err = Restore(RestoreOptions{BackupFile: backupPath, DataDir: dataDir})
	require.ErrorIs(t, err, ErrBackupTampered)
}

func TestRestoreRequiresOptions(t *testing.T) {
	require.Error(t, Restore(RestoreOptions{}))
	require.Error(t, Restore(RestoreOptions{BackupFile: "missing.tar.gz"}))
	require.Error(t, Restore(RestoreOptions{DataDir: t.TempDir()}))
}
