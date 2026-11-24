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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

// abcSHA is the well-known SHA-256 test vector for the content "abc".
const abcSHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

// newTestService builds a Service backed by a fresh store and artifact
// directory under a temporary base, registering cleanup.
func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	base := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(base, "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	dir := filepath.Join(base, "artifacts")
	return NewService(dir, st), dir
}

// dirEntries lists the names of all entries in dir (empty when dir does
// not exist yet).
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestPutComputesSHA(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	meta, err := svc.Put(ctx, "abc.txt", strings.NewReader("abc"))
	require.NoError(t, err)
	require.Equal(t, abcSHA, meta.SHA256, "sha256 must match the known vector for \"abc\"")
	require.Equal(t, int64(3), meta.Size)
	require.Equal(t, "abc.txt", meta.Name)
	require.False(t, meta.CreatedAt.IsZero())

	// The bytes must live at <dir>/<sha256> and nothing else.
	b, err := os.ReadFile(filepath.Join(dir, abcSHA))
	require.NoError(t, err)
	require.Equal(t, "abc", string(b))
	require.Equal(t, []string{abcSHA}, dirEntries(t, dir), "no temp files may remain")

	// Metadata must be persisted in the store.
	stored, err := svc.st.GetArtifactMeta(ctx, abcSHA)
	require.NoError(t, err)
	require.Equal(t, meta, stored)
	has, err := svc.st.HasArtifact(ctx, abcSHA)
	require.NoError(t, err)
	require.True(t, has)

	// Open must return the same bytes and metadata.
	f, m, err := svc.Open(abcSHA)
	require.NoError(t, err)
	defer f.Close()
	got, err := io.ReadAll(f)
	require.NoError(t, err)
	require.Equal(t, "abc", string(got))
	require.Equal(t, meta, m)
}

func TestPutDedupBySHA(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	first, err := svc.Put(ctx, "first.bin", strings.NewReader("abc"))
	require.NoError(t, err)
	second, err := svc.Put(ctx, "second.bin", strings.NewReader("abc"))
	require.NoError(t, err)
	require.Equal(t, first, second, "the first upload's metadata must win")

	require.Equal(t, []string{abcSHA}, dirEntries(t, dir), "identical content must yield one file, no temp leftovers")
	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "identical content must yield one metadata row")
	require.Equal(t, "first.bin", list[0].Name)

	// Different content must produce a second, distinct file.
	other, err := svc.Put(ctx, "other.bin", strings.NewReader("abd"))
	require.NoError(t, err)
	require.NotEqual(t, abcSHA, other.SHA256)
	require.Len(t, dirEntries(t, dir), 2)
	list, err = svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
}

func TestPutConcurrentDedup(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.Put(ctx, "same.bin", strings.NewReader("abc"))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	require.Equal(t, []string{abcSHA}, dirEntries(t, dir), "concurrent uploads of identical content must yield one file")
	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestOpenNotFound(t *testing.T) {
	svc, _ := newTestService(t)

	f, _, err := svc.Open(strings.Repeat("00", 32))
	require.Nil(t, f)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Malformed or traversal-shaped ids must be rejected as not found.
	for _, bad := range []string{
		"",
		"xyz",
		strings.Repeat("g", 64),
		strings.Repeat("AB", 32), // uppercase is not the canonical encoding
		"../../etc/passwd",
	} {
		f, _, err := svc.Open(bad)
		require.Nil(t, f, "sha %q must not open a file", bad)
		require.ErrorIs(t, err, ErrNotFound, "sha %q", bad)
	}
}

func TestPutEmptyRejected(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	_, err := svc.Put(ctx, "empty.bin", strings.NewReader(""))
	require.ErrorIs(t, err, ErrEmpty)
	require.Empty(t, dirEntries(t, dir), "no file or temp leftover may remain")

	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

// errReader fails immediately with a fixed error.
type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestPutReaderErrorCleansUp(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()
	boom := errors.New("boom")

	// Failure before any bytes.
	_, err := svc.Put(ctx, "x", errReader{boom})
	require.ErrorIs(t, err, boom)

	// Failure after a partial read.
	_, err = svc.Put(ctx, "x", io.MultiReader(strings.NewReader("partial"), errReader{boom}))
	require.ErrorIs(t, err, boom)

	require.Empty(t, dirEntries(t, dir), "failed uploads must leave no temp files")
	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestPutCancelledContextCleansUp(t *testing.T) {
	svc, dir := newTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := svc.Put(ctx, "x", strings.NewReader("abc"))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, dirEntries(t, dir))

	list, err := svc.List(context.Background())
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestPutLargeContentStreams(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	// Larger than the internal copy buffer to exercise the chunk loop.
	content := bytes.Repeat([]byte("opsx-artifact-"), 10_000)
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])

	meta, err := svc.Put(ctx, "large.bin", bytes.NewReader(content))
	require.NoError(t, err)
	require.Equal(t, wantSHA, meta.SHA256)
	require.Equal(t, int64(len(content)), meta.Size)

	got, err := os.ReadFile(filepath.Join(dir, wantSHA))
	require.NoError(t, err)
	require.Equal(t, content, got)
	require.Equal(t, []string{wantSHA}, dirEntries(t, dir))
}

func TestListEmpty(t *testing.T) {
	svc, _ := newTestService(t)
	list, err := svc.List(context.Background())
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestPutDedupAndDelete(t *testing.T) {
	svc, dir := newTestService(t)
	ctx := context.Background()

	first, dedup, err := svc.PutDedup(ctx, "first.bin", strings.NewReader("abc"))
	require.NoError(t, err)
	require.False(t, dedup)
	require.Equal(t, abcSHA, first.SHA256)
	require.Equal(t, "first.bin", first.Name)
	require.Equal(t, int64(3), first.Size)

	second, dedup, err := svc.PutDedup(ctx, "second.bin", strings.NewReader("abc"))
	require.NoError(t, err)
	require.True(t, dedup, "identical content must report that the SHA-256 already existed")
	require.Equal(t, first, second, "the original name and timestamp must be preserved")
	require.Equal(t, []string{abcSHA}, dirEntries(t, dir))

	require.NoError(t, svc.Delete(ctx, abcSHA))
	_, err = os.Stat(filepath.Join(dir, abcSHA))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NotContains(t, dirEntries(t, dir), abcSHA)
	f, _, err := svc.Open(abcSHA)
	require.Nil(t, f)
	require.ErrorIs(t, err, ErrNotFound)

	require.ErrorIs(t, svc.Delete(ctx, "not-a-sha"), ErrNotFound)
	require.ErrorIs(t, svc.Delete(ctx, strings.Repeat("ab", 32)), ErrNotFound)
}
