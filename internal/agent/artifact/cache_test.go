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

package artifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func testSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mustPut(t *testing.T, c *Cache, data []byte) string {
	t.Helper()
	path, err := c.Put(testSHA(data), bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return path
}

// setMTime pins an entry's mtime explicitly: Windows mtime granularity
// can make same-second writes indistinguishable to LRU eviction.
func setMTime(t *testing.T, path string, ts time.Time) {
	t.Helper()
	if err := os.Chtimes(path, ts, ts); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

func dirEntries(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	return entries
}

func TestCachePutGet(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, 0)
	if c.maxBytes != DefaultMaxBytes {
		t.Fatalf("maxBytes = %d, want default %d", c.maxBytes, DefaultMaxBytes)
	}

	data := []byte("opsx artifact cache test payload")
	sha := testSHA(data)
	path, err := c.Put(sha, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if want := filepath.Join(dir, sha); path != want {
		t.Fatalf("Put path = %q, want %q", path, want)
	}
	if got := c.Path(sha); got != path {
		t.Fatalf("Path = %q, want %q", got, path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cached file: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("cached content = %q, want %q", got, data)
	}

	p, ok := c.Get(sha)
	if !ok || p != path {
		t.Fatalf("Get = (%q, %v), want (%q, true)", p, ok, path)
	}
	if _, ok := c.Get(testSHA([]byte("absent"))); ok {
		t.Fatal("Get of uncached sha should miss")
	}

	// Re-putting identical content deduplicates to a single file.
	path2, err := c.Put(sha, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("second Put: %v", err)
	}
	if path2 != path {
		t.Fatalf("second Put path = %q, want %q", path2, path)
	}
	if entries := dirEntries(t, dir); len(entries) != 1 {
		t.Fatalf("dir has %d entries after dedup put, want 1", len(entries))
	}
}

func TestCachePutRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, 1<<20)

	data := []byte("real content")
	wrong := testSHA([]byte("other content"))
	if _, err := c.Put(wrong, bytes.NewReader(data)); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("Put mismatch err = %v, want ErrChecksumMismatch", err)
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("dir has %d leftover entries after mismatch, want 0", len(entries))
	}
	if _, ok := c.Get(wrong); ok {
		t.Fatal("mismatched content must not be cached")
	}

	// A failing reader must also leave no temp file behind.
	if _, err := c.Put(testSHA([]byte("x")), iotest.ErrReader(errors.New("boom"))); err == nil {
		t.Fatal("Put with failing reader should error")
	} else if errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("reader error should not be ErrChecksumMismatch: %v", err)
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("dir has %d leftover entries after reader error, want 0", len(entries))
	}
}

func TestCacheEvictsLRU(t *testing.T) {
	dir := t.TempDir()
	const size = 100
	c := NewCache(dir, 2*size+50) // fits two entries, not three
	now := time.Now()

	a := bytes.Repeat([]byte("a"), size)
	b := bytes.Repeat([]byte("b"), size)
	cc := bytes.Repeat([]byte("c"), size)

	pa := mustPut(t, c, a)
	setMTime(t, pa, now.Add(-3*time.Hour))
	pb := mustPut(t, c, b)
	setMTime(t, pb, now.Add(-2*time.Hour))
	pc := mustPut(t, c, cc) // total 300 > 250: evict oldest (a)

	if _, ok := c.Get(testSHA(a)); ok {
		t.Fatal("oldest artifact a should have been evicted")
	}
	if _, err := os.Stat(pa); !os.IsNotExist(err) {
		t.Fatalf("evicted file still on disk: %v", err)
	}
	for _, p := range []string{pb, pc} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("newer entry missing: %v", err)
		}
	}
	var total int64
	for _, e := range dirEntries(t, dir) {
		info, err := e.Info()
		if err != nil {
			t.Fatalf("info: %v", err)
		}
		total += info.Size()
	}
	if total > c.maxBytes {
		t.Fatalf("total size %d exceeds capacity %d after eviction", total, c.maxBytes)
	}
}

func TestCacheEvictNeverDeletesAdded(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, 150) // fits one 100-byte entry
	now := time.Now()

	a := bytes.Repeat([]byte("a"), 100)
	b := bytes.Repeat([]byte("b"), 100)

	pa := mustPut(t, c, a)
	setMTime(t, pa, now.Add(time.Hour)) // a looks newest
	pb := mustPut(t, c, b)              // b is oldest AND just added

	if _, ok := c.Get(testSHA(b)); !ok {
		t.Fatal("just-added entry must survive eviction even when oldest")
	}
	if _, err := os.Stat(pb); err != nil {
		t.Fatalf("just-added file missing: %v", err)
	}
	if _, ok := c.Get(testSHA(a)); ok {
		t.Fatal("other entry a should have been evicted instead")
	}
}

func TestCacheHitRefreshes(t *testing.T) {
	dir := t.TempDir()
	const size = 100
	c := NewCache(dir, 2*size+50)
	now := time.Now()

	a := bytes.Repeat([]byte("a"), size)
	b := bytes.Repeat([]byte("b"), size)
	cc := bytes.Repeat([]byte("c"), size)

	pa := mustPut(t, c, a)
	setMTime(t, pa, now.Add(-3*time.Hour))
	pb := mustPut(t, c, b)
	setMTime(t, pb, now.Add(-2*time.Hour))

	if _, ok := c.Get(testSHA(a)); !ok {
		t.Fatal("Get a should hit")
	}
	ia, err := os.Stat(pa)
	if err != nil {
		t.Fatalf("stat a: %v", err)
	}
	ib, err := os.Stat(pb)
	if err != nil {
		t.Fatalf("stat b: %v", err)
	}
	if !ia.ModTime().After(ib.ModTime()) {
		t.Fatalf("Get should refresh mtime: a=%v b=%v", ia.ModTime(), ib.ModTime())
	}

	mustPut(t, c, cc) // now b is the oldest and must be evicted, not a
	if _, ok := c.Get(testSHA(b)); ok {
		t.Fatal("b should have been evicted after a was refreshed")
	}
	if _, ok := c.Get(testSHA(a)); !ok {
		t.Fatal("refreshed a should have survived eviction")
	}
	if _, ok := c.Get(testSHA(cc)); !ok {
		t.Fatal("just-added c should be present")
	}
}

func TestCacheInvalidSHA(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, 1<<20)
	for _, bad := range []string{"", "xyz", "../evil", testSHA([]byte("x"))[:63]} {
		if _, err := c.Put(bad, bytes.NewReader([]byte("data"))); err == nil {
			t.Fatalf("Put(%q) should reject invalid sha", bad)
		}
		if _, ok := c.Get(bad); ok {
			t.Fatalf("Get(%q) should miss for invalid sha", bad)
		}
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("invalid puts left %d entries, want 0", len(entries))
	}
}

func TestCacheConcurrent(t *testing.T) {
	dir := t.TempDir()
	c := NewCache(dir, 1<<20)
	payloads := make([][]byte, 4)
	for i := range payloads {
		payloads[i] = bytes.Repeat([]byte{byte('a' + i)}, 64)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				data := payloads[(g+i)%len(payloads)]
				sha := testSHA(data)
				if _, err := c.Put(sha, bytes.NewReader(data)); err != nil {
					t.Errorf("Put: %v", err)
					return
				}
				if p, ok := c.Get(sha); !ok {
					t.Errorf("Get(%s) missed right after Put", sha)
					return
				} else if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, data) {
					t.Errorf("cached content mismatch: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
