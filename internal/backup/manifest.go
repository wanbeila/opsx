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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"
)

// manifestVersion is the schema version recorded in manifest.json.
const manifestVersion = "1"

// Manifest describes the contents of a backup archive. It is stored as
// manifest.json inside the archive and lists every archived data file
// (the manifest itself is not listed).
type Manifest struct {
	Version   string      `json:"version"`
	CreatedAt time.Time   `json:"created_at"`
	Files     []FileEntry `json:"files"`
}

// FileEntry records one archived file: its slash-separated path inside the
// archive, its size in bytes and the hex-encoded SHA-256 of its content.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// hashFile computes the FileEntry for a file that is already staged.
func hashFile(archivePath, path string) (FileEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return FileEntry{}, fmt.Errorf("backup: open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return FileEntry{}, fmt.Errorf("backup: stat %s: %w", path, err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return FileEntry{}, fmt.Errorf("backup: hash %s: %w", path, err)
	}
	return FileEntry{
		Path:   archivePath,
		Size:   info.Size(),
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}

// copyFile copies src to dest and computes the FileEntry in the same pass.
// On failure the partial destination file is removed so it cannot leak into
// the archive without a manifest entry.
func copyFile(archivePath, src, dest string) (FileEntry, error) {
	in, err := os.Open(src)
	if err != nil {
		return FileEntry{}, fmt.Errorf("backup: open %s: %w", src, err)
	}
	defer in.Close()
	out, err := os.Create(dest)
	if err != nil {
		return FileEntry{}, fmt.Errorf("backup: create %s: %w", dest, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if err != nil {
		out.Close()
		os.Remove(dest)
		return FileEntry{}, fmt.Errorf("backup: copy %s: %w", src, err)
	}
	if err := out.Close(); err != nil {
		os.Remove(dest)
		return FileEntry{}, fmt.Errorf("backup: close %s: %w", dest, err)
	}
	return FileEntry{
		Path:   archivePath,
		Size:   n,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, nil
}
