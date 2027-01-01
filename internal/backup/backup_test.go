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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

// setupDataDir creates a temporary control-plane data directory with an
// open store containing test data. The store stays open until test cleanup,
// mimicking a running control plane.
func setupDataDir(t *testing.T) (string, *store.Store) {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	_, err = st.DB().Exec(`CREATE TABLE backup_probe (id INTEGER PRIMARY KEY, v TEXT)`)
	require.NoError(t, err)
	_, err = st.DB().Exec(`INSERT INTO backup_probe (v) VALUES ('alpha'), ('beta')`)
	require.NoError(t, err)
	return dataDir, st
}

// writeTSDBFiles creates a fake tsdb directory layout and returns the
// expected archive contents keyed by slash-separated archive path.
func writeTSDBFiles(t *testing.T, dataDir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{
		"tsdb/01J0000000000000000000000/chunks/000001": []byte("chunk-data-0001"),
		"tsdb/01J0000000000000000000000/index":         []byte("index-data"),
		"tsdb/wal/00000001":                            []byte("wal-segment"),
	}
	for rel, data := range files {
		path := filepath.Join(dataDir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, data, 0o644))
	}
	return files
}

// extractArchive reads a tar.gz into a map of member name -> content,
// skipping directory entries.
func extractArchive(t *testing.T, archivePath string) map[string][]byte {
	t.Helper()
	f, err := os.Open(archivePath)
	require.NoError(t, err)
	defer f.Close()
	gr, err := gzip.NewReader(f)
	require.NoError(t, err)
	defer gr.Close()
	tr := tar.NewReader(gr)
	files := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		files[hdr.Name] = data
	}
	return files
}

// readManifest extracts and parses manifest.json from the archive contents.
func readManifest(t *testing.T, files map[string][]byte) Manifest {
	t.Helper()
	data, ok := files["manifest.json"]
	require.True(t, ok, "archive must contain manifest.json")
	var m Manifest
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}

// openSnapshot writes the archived opsx.db to a temp file and opens it.
func openSnapshot(t *testing.T, files map[string][]byte) *sql.DB {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "restored.db")
	require.NoError(t, os.WriteFile(dbPath, files["opsx.db"], 0o644))
	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestBackupCreatesArchive(t *testing.T) {
	dataDir, _ := setupDataDir(t)
	tsdbFiles := writeTSDBFiles(t, dataDir)
	// Key material must never be archived.
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "master.key"), []byte("c2VjcmV0"), 0o600))

	outDir := t.TempDir()
	path, err := Create(BackupOptions{DataDir: dataDir, OutputDir: outDir})
	require.NoError(t, err)

	assert.Equal(t, outDir, filepath.Dir(path))
	base := filepath.Base(path)
	assert.True(t, strings.HasPrefix(base, "opsx-backup-"), "name %q", base)
	assert.True(t, strings.HasSuffix(base, ".tar.gz"), "name %q", base)
	stamp := strings.TrimSuffix(strings.TrimPrefix(base, "opsx-backup-"), ".tar.gz")
	_, err = time.Parse("20060102-150405", stamp)
	assert.NoError(t, err, "timestamp %q must be YYYYMMDD-HHmmss", stamp)

	files := extractArchive(t, path)
	assert.Contains(t, files, "opsx.db")
	assert.Contains(t, files, "manifest.json")
	for rel, want := range tsdbFiles {
		assert.Equal(t, want, files[rel], "tsdb file %s", rel)
	}
	assert.NotContains(t, files, "master.key")

	m := readManifest(t, files)
	assert.Equal(t, "1", m.Version)
	assert.False(t, m.CreatedAt.IsZero())
	assert.Len(t, m.Files, 1+len(tsdbFiles))

	// The snapshot must contain the data written through the still-open
	// store, including rows living in the WAL at backup time.
	db := openSnapshot(t, files)
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM backup_probe`).Scan(&n))
	assert.Equal(t, 2, n)
	var v string
	require.NoError(t, db.QueryRow(`SELECT v FROM backup_probe WHERE id = 1`).Scan(&v))
	assert.Equal(t, "alpha", v)
}

func TestBackupManifestContainsChecksums(t *testing.T) {
	dataDir, _ := setupDataDir(t)
	writeTSDBFiles(t, dataDir)

	path, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)
	files := extractArchive(t, path)
	m := readManifest(t, files)
	require.NotEmpty(t, m.Files)

	seen := make(map[string]bool)
	for _, entry := range m.Files {
		data, ok := files[entry.Path]
		require.True(t, ok, "manifest entry %s must exist in archive", entry.Path)
		sum := sha256.Sum256(data)
		assert.Equal(t, hex.EncodeToString(sum[:]), entry.SHA256, "sha256 of %s", entry.Path)
		assert.Equal(t, int64(len(data)), entry.Size, "size of %s", entry.Path)
		seen[entry.Path] = true
	}
	// Every archived data file (everything except the manifest itself)
	// must be covered by an entry.
	for name := range files {
		if name == "manifest.json" {
			continue
		}
		assert.True(t, seen[name], "archived file %s must have a manifest entry", name)
	}
}

func TestBackupVacuumDoesNotLockDB(t *testing.T) {
	dataDir, st := setupDataDir(t)
	writeTSDBFiles(t, dataDir)

	// Keep writing through the open store while the backup runs, like a
	// live control plane would.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := st.DB().Exec(`INSERT INTO backup_probe (v) VALUES (?)`, fmt.Sprintf("live-%d", i)); err != nil {
				t.Errorf("live write failed: %v", err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	path, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	close(stop)
	wg.Wait()
	if err != nil {
		assert.NotContains(t, err.Error(), "database is locked")
	}
	require.NoError(t, err)

	// The store must still be fully usable after the backup.
	_, err = st.DB().Exec(`INSERT INTO backup_probe (v) VALUES ('post-backup')`)
	require.NoError(t, err)
	var n int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM backup_probe WHERE v = 'post-backup'`).Scan(&n))
	assert.Equal(t, 1, n)

	// The archive is a valid snapshot taken mid-write.
	files := extractArchive(t, path)
	db := openSnapshot(t, files)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM backup_probe`).Scan(&n))
	assert.GreaterOrEqual(t, n, 2)
}

func TestBackupSkipsMissingTSDB(t *testing.T) {
	dataDir, _ := setupDataDir(t)

	path, err := Create(BackupOptions{DataDir: dataDir, OutputDir: t.TempDir()})
	require.NoError(t, err)
	files := extractArchive(t, path)
	assert.Contains(t, files, "opsx.db")
	assert.Contains(t, files, "manifest.json")
	for name := range files {
		assert.False(t, strings.HasPrefix(name, "tsdb/"), "unexpected tsdb file %s", name)
	}
	m := readManifest(t, files)
	require.Len(t, m.Files, 1)
	assert.Equal(t, "opsx.db", m.Files[0].Path)
}

func TestBackupMissingDatabase(t *testing.T) {
	_, err := Create(BackupOptions{DataDir: t.TempDir(), OutputDir: t.TempDir()})
	require.Error(t, err)
}

func TestBackupRequiresOptions(t *testing.T) {
	_, err := Create(BackupOptions{})
	require.Error(t, err)
	_, err = Create(BackupOptions{DataDir: t.TempDir()})
	require.Error(t, err)
}

func TestBackupRequiresSnapshotArtifacts(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			testSnapshotArtifacts(t, strict)
		})
	}
}

func testSnapshotArtifacts(t *testing.T, strict bool) {
	t.Helper()
	data, st := setupDataDir(t)
	opts := BackupOptions{DataDir: data, OutputDir: t.TempDir(), Strict: strict}
	_, err := Create(opts)
	require.NoError(t, err, "empty artifact store")
	opts.OutputDir = t.TempDir()

	content := []byte("good")
	sha := fmt.Sprintf("%x", sha256.Sum256(content))
	_, err = st.DB().Exec("INSERT INTO artifacts(sha256, size, created_at) VALUES(?,4,0)", sha)
	require.NoError(t, err)
	_, err = Create(opts)
	require.ErrorIs(t, err, ErrBackupTampered)
	blob := filepath.Join(data, "artifacts", sha)
	require.NoError(t, os.Mkdir(filepath.Dir(blob), 0700))
	require.NoError(t, os.WriteFile(blob, []byte("evil"), 0600))
	_, err = Create(opts)
	require.ErrorIs(t, err, ErrBackupTampered, "same size but different content")
	require.NoError(t, os.WriteFile(blob, content, 0600))
	_, err = st.DB().Exec("UPDATE artifacts SET size = 5")
	require.NoError(t, err)
	_, err = Create(opts)
	require.ErrorIs(t, err, ErrBackupTampered, "wrong size in snapshot")
	files, err := os.ReadDir(opts.OutputDir)
	require.NoError(t, err)
	require.Empty(t, files, "failed backups must not publish an archive")

	_, err = st.DB().Exec("UPDATE artifacts SET size = 4")
	require.NoError(t, err)
	path, err := Create(opts)
	require.NoError(t, err)
	require.Equal(t, content, extractArchive(t, path)["artifacts/"+sha])

	if strict && os.Symlink(blob, filepath.Join(data, "artifacts", "link")) == nil {
		_, err = Create(opts)
		require.ErrorContains(t, err, "non-regular")
	}
}

func TestBackupArtifactTableRequiredFromMigrationEight(t *testing.T) {
	data, st := setupDataDir(t)
	_, err := st.DB().Exec("DROP TABLE artifacts")
	require.NoError(t, err)
	opts := BackupOptions{DataDir: data, OutputDir: t.TempDir()}
	_, err = Create(opts)
	require.Error(t, err, "a current database with missing metadata cannot be verified")

	// Archives already existed before migration 0008 introduced the artifact store.
	_, err = st.DB().Exec("DELETE FROM schema_version WHERE version >= 8")
	require.NoError(t, err)
	archive, err := Create(opts)
	require.NoError(t, err)
	require.NoError(t, Restore(RestoreOptions{BackupFile: archive, DataDir: t.TempDir()}))
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func visibleArchiveNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

func newVisibleArchives(before, after []string) int {
	seen := make(map[string]struct{}, len(before))
	for _, name := range before {
		seen[name] = struct{}{}
	}
	n := 0
	for _, name := range after {
		if _, ok := seen[name]; !ok {
			n++
		}
	}
	return n
}

func TestBackupPublishesOnlyCompleteArchives(t *testing.T) {
	dataDir, st := setupDataDir(t)
	writeTSDBFiles(t, dataDir)
	outDir := t.TempDir()
	opts := BackupOptions{DataDir: dataDir, OutputDir: outDir}

	prior, err := Create(opts)
	require.NoError(t, err)
	before := fileDigest(t, prior)
	priorNames := visibleArchiveNames(t, outDir)
	require.Len(t, priorNames, 1)

	assertPriorIntact := func(t *testing.T) {
		t.Helper()
		visibleNewArchives := newVisibleArchives(priorNames, visibleArchiveNames(t, outDir))
		priorDigest := fileDigest(t, prior)
		require.Equal(t, 0, visibleNewArchives)
		require.Equal(t, before, priorDigest)
	}

	t.Run("missing artifacts", func(t *testing.T) {
		content := []byte("missing-blob")
		sha := fmt.Sprintf("%x", sha256.Sum256(content))
		_, err := st.DB().Exec("INSERT INTO artifacts(sha256, size, created_at) VALUES(?,?,0)", sha, len(content))
		require.NoError(t, err)
		_, err = Create(opts)
		require.ErrorIs(t, err, ErrBackupTampered)
		assertPriorIntact(t)
		_, err = st.DB().Exec("DELETE FROM artifacts WHERE sha256 = ?", sha)
		require.NoError(t, err)
	})

	t.Run("during write", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		archiveWriteHook = func() {
			close(started)
			<-release
		}
		t.Cleanup(func() { archiveWriteHook = nil })

		done := make(chan struct{})
		var path string
		var err error
		go func() {
			path, err = Create(opts)
			close(done)
		}()
		select {
		case <-started:
		case <-done:
			t.Fatal("backup finished before archive write started")
		}
		visibleNewArchives := newVisibleArchives(priorNames, visibleArchiveNames(t, outDir))
		priorDigest := fileDigest(t, prior)
		require.Equal(t, 0, visibleNewArchives)
		require.Equal(t, before, priorDigest)
		close(release)
		<-done
		require.NoError(t, err)
		visibleNewArchives = newVisibleArchives(priorNames, visibleArchiveNames(t, outDir))
		priorDigest = fileDigest(t, prior)
		require.Equal(t, 1, visibleNewArchives)
		require.Equal(t, before, priorDigest)
		require.NoError(t, verifyUpgradeArchive(path))
		priorNames = visibleArchiveNames(t, outDir)
		prior = path
		before = fileDigest(t, prior)
	})

	t.Run("close failure", func(t *testing.T) {
		orig := closeArchiveFile
		closeArchiveFile = func(f *os.File) error {
			_ = f.Close()
			return errors.New("close failed")
		}
		t.Cleanup(func() { closeArchiveFile = orig })
		_, err := Create(opts)
		require.Error(t, err)
		assertPriorIntact(t)
	})

	t.Run("same name", func(t *testing.T) {
		tmp := filepath.Join(outDir, ".opsx-backup-conflict.partial")
		require.NoError(t, os.WriteFile(tmp, []byte("replacement-bytes"), 0o600))
		err := publishArchive(tmp, prior)
		require.Error(t, err)
		assertPriorIntact(t)
		got, err := os.ReadFile(prior)
		require.NoError(t, err)
		require.NotEqual(t, []byte("replacement-bytes"), got)
	})

	path, err := Create(opts)
	require.NoError(t, err)
	visibleNewArchives := newVisibleArchives(priorNames, visibleArchiveNames(t, outDir))
	priorDigest := fileDigest(t, prior)
	require.Equal(t, 1, visibleNewArchives)
	require.Equal(t, before, priorDigest)
	require.NoError(t, verifyUpgradeArchive(path))
	files := extractArchive(t, path)
	require.Contains(t, files, "opsx.db")
	require.Contains(t, files, "manifest.json")
}
