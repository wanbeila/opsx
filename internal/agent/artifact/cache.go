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

// Package artifact implements the agent-side sha256-addressed artifact
// cache with LRU eviction.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// DefaultMaxBytes is the cache capacity used when NewCache receives a
// non-positive maxBytes (10 GiB).
const DefaultMaxBytes int64 = 10 << 30

// ErrChecksumMismatch is returned by Put when the streamed content does
// not hash to the expected sha256.
var ErrChecksumMismatch = errors.New("artifact: checksum mismatch")

// Cache is a concurrency-safe, sha256-addressed file cache. Entries are
// named by their content hash and evicted oldest-mtime-first when the
// total size exceeds the capacity.
type Cache struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
}

// NewCache returns a cache rooted at dir. maxBytes <= 0 selects
// DefaultMaxBytes. The directory is created lazily on the first Put.
func NewCache(dir string, maxBytes int64) *Cache {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	return &Cache{dir: dir, maxBytes: maxBytes}
}

// Path returns the on-disk path for sha without checking existence.
func (c *Cache) Path(sha string) string { return filepath.Join(c.dir, sha) }

// Get returns the cached path for sha and reports whether it exists.
// A hit refreshes the entry's mtime so it survives LRU eviction longer.
// Content is not re-hashed on Get; integrity is guaranteed at Put time.
func (c *Cache) Get(sha string) (string, bool) {
	if !validSHA(sha) {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.Path(sha)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now) // best-effort LRU touch
	return path, true
}

// Put streams r into the cache under the expected sha256. The content
// is hashed while writing to a temp file; on mismatch the temp file is
// removed and ErrChecksumMismatch is returned. On success the file is
// committed as <dir>/<sha> and oldest entries are evicted while the
// total size exceeds the capacity. The just-added entry is never
// evicted. Putting content that is already cached is a no-op refresh.
func (c *Cache) Put(sha string, r io.Reader) (string, error) {
	if !validSHA(sha) {
		return "", fmt.Errorf("artifact: invalid sha256 %q", sha)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return "", fmt.Errorf("artifact: mkdir cache: %w", err)
	}
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return "", fmt.Errorf("artifact: create temp: %w", err)
	}
	tmpName := tmp.Name()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), r); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", fmt.Errorf("artifact: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", fmt.Errorf("artifact: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", fmt.Errorf("artifact: close temp: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		os.Remove(tmpName)
		return "", ErrChecksumMismatch
	}
	path := c.Path(sha)
	if _, err := os.Stat(path); err == nil {
		// Already cached (content identical by sha256): drop the temp
		// file and refresh the existing entry instead of renaming over
		// it, which os.Rename does not support on Windows.
		os.Remove(tmpName)
		now := time.Now()
		_ = os.Chtimes(path, now, now)
	} else if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return "", fmt.Errorf("artifact: rename: %w", err)
	}
	if err := c.evictLocked(sha); err != nil {
		return "", fmt.Errorf("artifact: evict: %w", err)
	}
	return path, nil
}

// evictLocked removes oldest-mtime entries while the total cached size
// exceeds maxBytes. keep names the entry that must never be removed.
// The caller holds c.mu.
func (c *Cache) evictLocked(keep string) error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	type item struct {
		name string
		size int64
		mod  time.Time
	}
	var items []item
	var total int64
	for _, e := range entries {
		// Only count committed cache entries; ignore dirs and any
		// leftover temp files from interrupted runs.
		if e.IsDir() || !validSHA(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		items = append(items, item{name: e.Name(), size: info.Size(), mod: info.ModTime()})
		total += info.Size()
	}
	if total <= c.maxBytes {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].mod.Equal(items[j].mod) {
			return items[i].name < items[j].name
		}
		return items[i].mod.Before(items[j].mod)
	})
	for _, it := range items {
		if total <= c.maxBytes {
			break
		}
		if it.name == keep {
			continue
		}
		if err := os.Remove(filepath.Join(c.dir, it.name)); err != nil {
			if os.IsNotExist(err) {
				total -= it.size
				continue
			}
			return err
		}
		total -= it.size
	}
	return nil
}

// validSHA reports whether s is a 64-character lowercase hex sha256.
// Cache entries are named by sha, so this also guards against path
// traversal via crafted names.
func validSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}
