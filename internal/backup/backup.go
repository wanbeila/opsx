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

// Package backup implements control-plane backups for opsx. A backup is a
// tar.gz archive containing a consistent SQLite snapshot (produced with
// VACUUM INTO), the TSDB data directory copied as-is, and a manifest.json
// with per-file SHA-256 checksums. Master key material is never included.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// BackupOptions configures Create.
type BackupOptions struct {
	// DataDir is the control-plane data directory containing opsx.db and
	// optionally tsdb/.
	DataDir string
	// OutputDir is the directory the backup archive is written to. It is
	// created if missing.
	OutputDir string
	// Strict rejects unreadable or non-regular entries and verifies the
	// finished archive against its own SQLite snapshot before returning.
	Strict bool
}

// Create builds a backup archive of the control-plane data in opts.DataDir
// and returns the path of the resulting tar.gz file, named
// opsx-backup-<YYYYMMDD-HHmmss>.tar.gz inside opts.OutputDir.
//
// The SQLite database is snapshotted with VACUUM INTO over a read-only
// connection, so a running server keeps writing without lock conflicts.
// TSDB files are copied as-is; the TSDB replays its WAL on open, so it does
// not need to be stopped. Unreadable TSDB files are logged as warnings and
// skipped. Every artifact referenced by the snapshot must be present with
// matching content. Master key material is never included.
func Create(opts BackupOptions) (string, error) {
	if opts.DataDir == "" {
		return "", errors.New("backup: DataDir is required")
	}
	if opts.OutputDir == "" {
		return "", errors.New("backup: OutputDir is required")
	}
	if dsn := strings.TrimSpace(os.Getenv("OPSX_META_DSN")); dsn != "" {
		low := strings.ToLower(dsn)
		if strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://") {
			return "", errors.New("backup: external PostgreSQL metadata store (OPSX_META_DSN) is configured; back up metadata with pg_dump instead of SQLite backup")
		}
	}
	dbPath := filepath.Join(opts.DataDir, "opsx.db")
	if _, err := os.Stat(dbPath); err != nil {
		return "", fmt.Errorf("backup: stat database: %w", err)
	}

	stageRoot := ""
	if opts.Strict {
		stageRoot = opts.OutputDir
		if err := os.MkdirAll(stageRoot, 0700); err != nil {
			return "", err
		}
	}
	stageDir, err := os.MkdirTemp(stageRoot, "opsx-backup-")
	if err != nil {
		return "", fmt.Errorf("backup: create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	// 1. Consistent SQLite snapshot.
	stagedDB := filepath.Join(stageDir, "opsx.db")
	if err := vacuumInto(dbPath, stagedDB); err != nil {
		return "", err
	}
	dbEntry, err := hashFile("opsx.db", stagedDB)
	if err != nil {
		return "", err
	}
	entries := []FileEntry{dbEntry}

	// 2. TSDB directory (optional).
	tsdbEntries, err := collectSubdir(opts.DataDir, stageDir, "tsdb", opts.Strict)
	if err != nil {
		return "", err
	}
	entries = append(entries, tsdbEntries...)

	// 2b. Reuse the digests computed while copying. Strict backups also
	// check the finished archive, including its embedded database.
	artEntries, err := collectSubdir(opts.DataDir, stageDir, "artifacts", opts.Strict)
	if err != nil {
		return "", err
	}
	artifacts := make(map[string]FileEntry, len(artEntries))
	for _, file := range artEntries {
		artifacts[file.Path] = file
	}
	if err := verifySnapshotArtifacts(stageDir, artifacts); err != nil {
		return "", err
	}
	entries = append(entries, artEntries...)

	// 3. Manifest with per-file checksums.
	m := Manifest{
		Version:   manifestVersion,
		CreatedAt: time.Now().UTC(),
		Files:     entries,
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", fmt.Errorf("backup: marshal manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "manifest.json"), data, 0o644); err != nil {
		return "", fmt.Errorf("backup: write manifest: %w", err)
	}

	// 4. tar.gz archive: write a unique temp file in the output directory,
	// verify the closed archive, then publish without overwriting an
	// existing same-name file. Keep canonical YYYYMMDD-HHmmss name,
	// appending a short random suffix only if a same-second archive
	// already exists.
	if err := os.MkdirAll(opts.OutputDir, 0o755); err != nil {
		return "", fmt.Errorf("backup: create output dir: %w", err)
	}
	ts := time.Now().Format("20060102-150405")
	outPath := filepath.Join(opts.OutputDir, fmt.Sprintf("opsx-backup-%s.tar.gz", ts))
	if _, statErr := os.Stat(outPath); statErr == nil {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		outPath = filepath.Join(opts.OutputDir, fmt.Sprintf("opsx-backup-%s-%s.tar.gz", ts, hex.EncodeToString(rnd[:])))
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("backup: temp archive name: %w", err)
	}
	tmpPath := filepath.Join(opts.OutputDir, ".opsx-backup-"+hex.EncodeToString(rnd[:])+".partial")
	defer os.Remove(tmpPath)
	if err := writeArchive(stageDir, tmpPath); err != nil {
		return "", err
	}
	if err := verifyUpgradeArchive(tmpPath); err != nil {
		return "", err
	}
	if err := publishArchive(tmpPath, outPath); err != nil {
		return "", err
	}
	return outPath, nil
}

// vacuumInto snapshots srcPath into destPath using VACUUM INTO over a
// read-only connection, avoiding lock conflicts with a running store.
// destPath must not already exist.
func vacuumInto(srcPath, destPath string) error {
	st, err := store.OpenReadOnly(srcPath)
	if err != nil {
		return err
	}
	defer st.Close()
	db := st.DB()
	if _, err := db.Exec("VACUUM INTO ?", destPath); err != nil {
		return fmt.Errorf("backup: vacuum into: %w", err)
	}
	return nil
}

// collectSubdir copies DataDir/<subName> into the staging directory, preserving
// paths relative to DataDir. A missing directory is skipped. Files that
// cannot be read (locked, or removed mid-walk) are logged as warnings and skipped.
func collectSubdir(dataDir, stageDir, subName string, strict bool) ([]FileEntry, error) {
	srcDir := filepath.Join(dataDir, subName)
	info, err := os.Lstat(srcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: stat %s dir: %w", subName, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("backup: %s is not a directory", srcDir)
	}
	var entries []FileEntry
	walkErr := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if strict {
				return err
			}
			slog.Warn("backup: skipping unreadable path", "subdir", subName, "path", path, "error", err)
			return nil
		}
		rel, err := filepath.Rel(dataDir, path)
		if err != nil {
			return fmt.Errorf("backup: relative path %s: %w", path, err)
		}
		dest := filepath.Join(stageDir, rel)
		if d.IsDir() {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return fmt.Errorf("backup: create dir %s: %w", dest, err)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			if strict {
				return fmt.Errorf("backup: non-regular file %s", path)
			}
			slog.Warn("backup: skipping non-regular file", "subdir", subName, "path", path)
			return nil
		}
		entry, err := copyFile(filepath.ToSlash(rel), path, dest)
		if err != nil {
			if strict {
				return err
			}
			slog.Warn("backup: skipping unreadable file", "subdir", subName, "path", path, "error", err)
			return nil
		}
		entries = append(entries, entry)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return entries, nil
}

// writeArchive packs the staging directory into a tar.gz file at outPath.
// Archive member names are slash-separated paths relative to the staging
// root (opsx.db, tsdb/..., manifest.json).
func writeArchive(stageDir, outPath string) error {
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("backup: create archive: %w", err)
	}
	if archiveWriteHook != nil {
		archiveWriteHook()
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	walkErr := filepath.WalkDir(stageDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(stageDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			hdr.Name += "/"
			return tw.WriteHeader(hdr)
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		_, err = io.Copy(tw, src)
		return err
	})
	if walkErr != nil {
		_ = tw.Close()
		_ = gw.Close()
		_ = closeArchiveFile(f)
		return fmt.Errorf("backup: write archive: %w", walkErr)
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		_ = closeArchiveFile(f)
		return fmt.Errorf("backup: close tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		_ = closeArchiveFile(f)
		return fmt.Errorf("backup: close gzip: %w", err)
	}
	if err := closeArchiveFile(f); err != nil {
		return fmt.Errorf("backup: close archive: %w", err)
	}
	return nil
}

// closeArchiveFile closes the archive file. Tests replace it to simulate
// a close failure after the archive bytes have been written.
var closeArchiveFile = func(f *os.File) error { return f.Close() }

// archiveWriteHook is invoked after the temp archive is created and before
// packing starts. Tests use it to observe the output directory mid-write.
var archiveWriteHook func()

// publishArchive moves a fully written archive to its final name. It
// refuses to overwrite an existing same-name archive.
func publishArchive(tempPath, finalPath string) error {
	if err := os.Link(tempPath, finalPath); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("backup: archive %s already exists: %w", filepath.Base(finalPath), err)
		}
		return fmt.Errorf("backup: publish archive: %w", err)
	}
	if err := os.Remove(tempPath); err != nil {
		return fmt.Errorf("backup: remove temp archive: %w", err)
	}
	return nil
}
