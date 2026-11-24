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

// Package artifact implements the control-plane content-addressed artifact
// store: bytes live on disk at <dir>/<sha256> (typically
// <DataDir>/artifacts/<sha256>) and their metadata lives in SQLite.
// Identical content is stored only once, keyed by its SHA-256.
package artifact

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrNotFound is returned when an artifact does not exist. It aliases
// store.ErrNotFound so callers can match either sentinel.
var ErrNotFound = store.ErrNotFound

// ErrEmpty is returned by Put when the reader yields no bytes.
var ErrEmpty = errors.New("artifact: empty content")

// ArtifactMeta is the metadata record of one artifact.
type ArtifactMeta = store.ArtifactMeta

// Service stores artifact bytes on disk keyed by their SHA-256 and keeps
// their metadata in the store.
type Service struct {
	dir string
	st  *store.Store
}

// NewService creates an artifact service rooted at dir. The directory is
// created lazily on the first Put.
func NewService(dir string, st *store.Store) *Service {
	return &Service{dir: dir, st: st}
}

// Put streams r into the content-addressed store. It is PutDedup with the
// deduplicated flag discarded. Empty content is rejected with ErrEmpty.
func (s *Service) Put(ctx context.Context, name string, r io.Reader) (ArtifactMeta, error) {
	meta, _, err := s.PutDedup(ctx, name, r)
	return meta, err
}

// PutDedup streams r into a temporary file while computing its SHA-256,
// then atomically renames the file to <dir>/<sha256>. When the target
// already exists (identical content uploaded before, possibly
// concurrently) the temporary file is discarded instead. Metadata is
// recorded with INSERT OR IGNORE semantics, so the first upload's name
// and timestamp win; the stored record is returned. deduplicated is true
// when metadata for that SHA-256 already existed before this call. Empty
// content is rejected with ErrEmpty.
func (s *Service) PutDedup(ctx context.Context, name string, r io.Reader) (ArtifactMeta, bool, error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return ArtifactMeta{}, false, fmt.Errorf("artifact: create dir: %w", err)
	}
	// The temp file lives in the same directory so the rename below is
	// atomic (same filesystem).
	tmp, err := os.CreateTemp(s.dir, ".upload-*")
	if err != nil {
		return ArtifactMeta{}, false, fmt.Errorf("artifact: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	// Any failure path removes the temp file; after a successful rename
	// or dedup discard this is a harmless no-op.
	defer os.Remove(tmpName)

	h := sha256.New()
	size, err := copyWithContext(ctx, io.MultiWriter(tmp, h), r)
	if err != nil {
		tmp.Close()
		return ArtifactMeta{}, false, fmt.Errorf("artifact: read content: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return ArtifactMeta{}, false, fmt.Errorf("artifact: close temp file: %w", err)
	}
	if size == 0 {
		return ArtifactMeta{}, false, ErrEmpty
	}

	sha := hex.EncodeToString(h.Sum(nil))
	if err := commitFile(tmpName, filepath.Join(s.dir, sha)); err != nil {
		return ArtifactMeta{}, false, err
	}

	existed, err := s.st.HasArtifact(ctx, sha)
	if err != nil {
		return ArtifactMeta{}, false, err
	}
	meta := ArtifactMeta{SHA256: sha, Size: size, Name: name, CreatedAt: time.Now()}
	if err := s.st.PutArtifactMeta(ctx, meta); err != nil {
		return ArtifactMeta{}, false, err
	}
	// First upload wins: return the stored record, not the candidate.
	stored, err := s.st.GetArtifactMeta(ctx, sha)
	if err != nil {
		return ArtifactMeta{}, false, err
	}
	return stored, existed, nil
}

// Delete removes artifact metadata and the content file for sha. An
// invalid or missing sha is ErrNotFound. A content file that is already
// gone is not an error.
func (s *Service) Delete(ctx context.Context, sha string) error {
	if !validSHA256(sha) {
		return ErrNotFound
	}
	if err := s.st.DeleteArtifactMeta(ctx, sha); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, sha)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("artifact: remove %s: %w", sha, err)
	}
	return nil
}

// Open opens the artifact file for sha and returns its metadata. The
// caller must close the file. It returns ErrNotFound when sha is not a
// canonical lowercase hex SHA-256 or the artifact does not exist.
func (s *Service) Open(sha string) (*os.File, ArtifactMeta, error) {
	// Rejecting malformed ids also prevents path traversal via sha.
	if !validSHA256(sha) {
		return nil, ArtifactMeta{}, ErrNotFound
	}
	meta, err := s.st.GetArtifactMeta(context.Background(), sha)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ArtifactMeta{}, ErrNotFound
		}
		return nil, ArtifactMeta{}, err
	}
	f, err := os.Open(filepath.Join(s.dir, sha))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ArtifactMeta{}, ErrNotFound
		}
		return nil, ArtifactMeta{}, fmt.Errorf("artifact: open %s: %w", sha, err)
	}
	return f, meta, nil
}

// List returns all artifact metadata, newest first.
func (s *Service) List(ctx context.Context) ([]ArtifactMeta, error) {
	return s.st.ListArtifacts(ctx)
}

// commitFile moves tmpName to dest. When dest already exists the temporary
// file is discarded instead (content-addressed dedup).
func commitFile(tmpName, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return os.Remove(tmpName)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("artifact: stat %s: %w", dest, err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		// A concurrent Put may have created dest in the meantime; on
		// Windows rename refuses to overwrite an existing file.
		if _, statErr := os.Stat(dest); statErr == nil {
			return os.Remove(tmpName)
		}
		return fmt.Errorf("artifact: rename to %s: %w", dest, err)
	}
	return nil
}

// copyWithContext copies r to w in chunks, honoring ctx cancellation
// between chunks. It returns the number of bytes written.
func copyWithContext(ctx context.Context, w io.Writer, r io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// validSHA256 reports whether s is a 64-character lowercase hex string,
// the canonical encoding produced by hex.EncodeToString.
func validSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
