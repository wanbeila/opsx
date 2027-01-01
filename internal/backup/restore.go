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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrBackupTampered reports that a backup archive failed integrity
// validation: a file's SHA-256 or size does not match the manifest, the
// extracted file list does not match the manifest exactly (missing or
// extra files), or the archive contains unsafe entries such as path
// traversal, absolute paths or links.
var ErrBackupTampered = errors.New("backup tampered")

// RestoreOptions configures Restore.
type RestoreOptions struct {
	// BackupFile is the tar.gz archive produced by Create.
	BackupFile string
	// DataDir is the control-plane data directory to restore into. It is
	// created if missing.
	DataDir string
}

// Restore restores the control-plane data in opts.DataDir from the backup
// archive opts.BackupFile.
//
// The archive is extracted into a temporary directory and fully validated
// before any data is replaced: every file listed in manifest.json must be
// present with a matching size and SHA-256, and no unlisted file may be
// present. All artifacts listed in the snapshot must match those files.
// Any mismatch returns ErrBackupTampered and leaves DataDir
// untouched. Only after all checks pass are DataDir/opsx.db (including
// stale -wal/-shm sidecars) and DataDir/tsdb/ replaced. tsdb/ is replaced
// wholesale, so files absent from the backup are removed; other files in
// DataDir (e.g. master.key) are left untouched. The temporary directory is
// always cleaned up.
//
// The caller (CLI) is responsible for stopping the service before Restore
// and starting it afterwards; Restore itself never touches systemd.
func Restore(opts RestoreOptions) error {
	if opts.BackupFile == "" {
		return errors.New("restore: BackupFile is required")
	}
	if opts.DataDir == "" {
		return errors.New("restore: DataDir is required")
	}

	stageDir, err := os.MkdirTemp("", "opsx-restore-")
	if err != nil {
		return fmt.Errorf("restore: create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	if err := unpackArchive(opts.BackupFile, stageDir); err != nil {
		return err
	}
	m, err := loadManifest(stageDir)
	if err != nil {
		return err
	}
	if err := verifyStagedFiles(stageDir, m); err != nil {
		return err
	}

	// All validation passed; it is now safe to replace the data.
	return replaceData(stageDir, opts.DataDir)
}

// unpackArchive unpacks a tar.gz into destDir. Entry names must be
// relative slash-separated paths without ".." elements; absolute paths,
// backslashes and non-regular/non-directory entries (symlinks, hardlinks,
// devices, ...) are rejected with ErrBackupTampered.
func unpackArchive(backupFile, destDir string) error {
	f, err := os.Open(backupFile)
	if err != nil {
		return fmt.Errorf("restore: open backup: %w", err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("restore: open gzip: %w", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("restore: read tar: %w", err)
		}
		if err := validateEntryName(hdr.Name); err != nil {
			return fmt.Errorf("restore: unsafe entry %q (%v): %w", hdr.Name, err, ErrBackupTampered)
		}
		target := filepath.Join(destDir, filepath.FromSlash(path.Clean(hdr.Name)))
		// Defense in depth: the resolved target must stay inside destDir.
		rel, err := filepath.Rel(destDir, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("restore: entry %q escapes extraction dir: %w", hdr.Name, ErrBackupTampered)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("restore: create dir %s: %w", target, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := extractFile(target, tr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("restore: unsupported entry type %d for %q: %w", hdr.Typeflag, hdr.Name, ErrBackupTampered)
		}
	}
	return nil
}

// validateEntryName rejects archive member names that could escape the
// extraction root: empty names, backslashes, POSIX or Windows absolute
// paths, and any ".." path element.
func validateEntryName(name string) error {
	if name == "" {
		return errors.New("empty name")
	}
	if strings.Contains(name, `\`) {
		return errors.New("backslash in name")
	}
	if strings.HasPrefix(name, "/") {
		return errors.New("absolute path")
	}
	if len(name) >= 2 && name[1] == ':' {
		return errors.New("absolute path with volume")
	}
	for _, elem := range strings.Split(name, "/") {
		if elem == ".." {
			return errors.New("parent directory element")
		}
	}
	return nil
}

// extractFile writes one regular tar entry to target, creating parent
// directories as needed.
func extractFile(target string, tr *tar.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("restore: create dir for %s: %w", target, err)
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("restore: create %s: %w", target, err)
	}
	if _, err := io.Copy(out, tr); err != nil {
		out.Close()
		return fmt.Errorf("restore: extract %s: %w", target, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("restore: close %s: %w", target, err)
	}
	return nil
}

// loadManifest reads and parses manifest.json from the staging directory.
func loadManifest(stageDir string) (Manifest, error) {
	data, err := os.ReadFile(filepath.Join(stageDir, "manifest.json"))
	if err != nil {
		return Manifest{}, fmt.Errorf("restore: read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("restore: parse manifest: %w", err)
	}
	if m.Version != manifestVersion {
		return Manifest{}, fmt.Errorf("restore: unsupported manifest version %q", m.Version)
	}
	return m, nil
}

// verifyStagedFiles checks the extracted files against the manifest: the
// file lists must match exactly (missing or extra files are rejected) and
// every file's size and SHA-256 must match. Any violation returns
// ErrBackupTampered.
func verifyStagedFiles(stageDir string, m Manifest) error {
	expected := make(map[string]FileEntry, len(m.Files))
	for _, entry := range m.Files {
		if err := validateEntryName(entry.Path); err != nil {
			return fmt.Errorf("restore: unsafe manifest path %q (%v): %w", entry.Path, err, ErrBackupTampered)
		}
		if _, dup := expected[entry.Path]; dup {
			return fmt.Errorf("restore: duplicate manifest entry %s: %w", entry.Path, ErrBackupTampered)
		}
		expected[entry.Path] = entry
	}
	if _, ok := expected["opsx.db"]; !ok {
		return fmt.Errorf("restore: manifest does not list opsx.db: %w", ErrBackupTampered)
	}

	actual := make(map[string]bool)
	walkErr := filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(stageDir, p)
		if err != nil {
			return err
		}
		if rel == "." || d.IsDir() {
			return nil
		}
		name := filepath.ToSlash(rel)
		if name == "manifest.json" {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("restore: unexpected non-regular file %s: %w", name, ErrBackupTampered)
		}
		actual[name] = true
		return nil
	})
	if walkErr != nil {
		return fmt.Errorf("restore: scan staging dir: %w", walkErr)
	}
	for name := range actual {
		if _, ok := expected[name]; !ok {
			return fmt.Errorf("restore: file %s not listed in manifest: %w", name, ErrBackupTampered)
		}
	}
	for _, entry := range m.Files {
		if !actual[entry.Path] {
			return fmt.Errorf("restore: manifest file %s missing from archive: %w", entry.Path, ErrBackupTampered)
		}
		got, err := hashFile(entry.Path, filepath.Join(stageDir, filepath.FromSlash(entry.Path)))
		if err != nil {
			return err
		}
		if got.Size != entry.Size || got.SHA256 != entry.SHA256 {
			return fmt.Errorf("restore: checksum mismatch for %s: %w", entry.Path, ErrBackupTampered)
		}
	}
	return verifySnapshotArtifacts(stageDir, expected)
}

// replaceData replaces DataDir/opsx.db, DataDir/tsdb/, and DataDir/artifacts/
// with the verified staged content using same-filesystem staging + atomic
// rename swaps so a copy error (such as ENOSPC) never destroys live data.
func replaceData(stageDir, dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("restore: create data dir: %w", err)
	}

	// 1. Copy every file onto the target filesystem first before touching live data.
	localStage, err := os.MkdirTemp(dataDir, ".opsx-restore-stage-*")
	if err != nil {
		return fmt.Errorf("restore: create local staging dir: %w", err)
	}
	defer os.RemoveAll(localStage)

	newDB := filepath.Join(localStage, "opsx.db")
	if err := copyRegularFile(filepath.Join(stageDir, "opsx.db"), newDB); err != nil {
		return err
	}

	hasNewTSDB := false
	newTSDB := filepath.Join(localStage, "tsdb")
	if _, err := os.Stat(filepath.Join(stageDir, "tsdb")); err == nil {
		if err := copyTree(filepath.Join(stageDir, "tsdb"), newTSDB); err != nil {
			return err
		}
		hasNewTSDB = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("restore: stat staged tsdb: %w", err)
	}

	hasNewArtifacts := false
	newArtifacts := filepath.Join(localStage, "artifacts")
	if _, err := os.Stat(filepath.Join(stageDir, "artifacts")); err == nil {
		if err := copyTree(filepath.Join(stageDir, "artifacts"), newArtifacts); err != nil {
			return err
		}
		hasNewArtifacts = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("restore: stat staged artifacts: %w", err)
	}

	// 2. Swap DB atomically on the same filesystem, removing stale WAL sidecars.
	liveDB := filepath.Join(dataDir, "opsx.db")
	prevDB := filepath.Join(localStage, "opsx.db.prev")
	hadPrevDB := false
	if _, err := os.Stat(liveDB); err == nil {
		if err := os.Rename(liveDB, prevDB); err != nil {
			return fmt.Errorf("restore: move existing db aside: %w", err)
		}
		hadPrevDB = true
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(liveDB + suffix)
	}
	if err := os.Rename(newDB, liveDB); err != nil {
		if hadPrevDB {
			_ = os.Rename(prevDB, liveDB)
		}
		return fmt.Errorf("restore: install restored db: %w", err)
	}

	// 3. Swap tsdb directory.
	liveTSDB := filepath.Join(dataDir, "tsdb")
	if _, err := os.Stat(liveTSDB); err == nil {
		if err := os.Rename(liveTSDB, filepath.Join(localStage, "tsdb.prev")); err != nil {
			return fmt.Errorf("restore: move old tsdb aside: %w", err)
		}
	}
	if hasNewTSDB {
		if err := os.Rename(newTSDB, liveTSDB); err != nil {
			return fmt.Errorf("restore: install restored tsdb: %w", err)
		}
	}

	// 4. Swap artifacts directory when present in archive.
	if hasNewArtifacts {
		liveArts := filepath.Join(dataDir, "artifacts")
		if _, err := os.Stat(liveArts); err == nil {
			if err := os.Rename(liveArts, filepath.Join(localStage, "artifacts.prev")); err != nil {
				return fmt.Errorf("restore: move old artifacts aside: %w", err)
			}
		}
		if err := os.Rename(newArtifacts, liveArts); err != nil {
			return fmt.Errorf("restore: install restored artifacts: %w", err)
		}
	}
	return nil
}

// copyTree copies a directory tree of regular files from srcDir to destDir.
func copyTree(srcDir, destDir string) error {
	walkErr := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		dest := filepath.Join(destDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dest, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("restore: unexpected non-regular file %s", p)
		}
		return copyRegularFile(p, dest)
	})
	if walkErr != nil {
		return fmt.Errorf("restore: copy tsdb: %w", walkErr)
	}
	return nil
}

// copyRegularFile copies src to dest, creating parent directories as
// needed.
func copyRegularFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("restore: open %s: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("restore: create dir for %s: %w", dest, err)
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("restore: create %s: %w", dest, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("restore: copy %s: %w", dest, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("restore: close %s: %w", dest, err)
	}
	return nil
}
