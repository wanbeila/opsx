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

package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMigrationsCreateArtifactsTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "artifacts")

	cols := tableColumns(t, s, "artifacts")
	for _, name := range []string{"sha256", "size", "name", "created_at"} {
		require.Contains(t, cols, name, "artifacts must have column %s", name)
	}
	require.Equal(t, 1, cols["sha256"].pk, "sha256 must be the primary key")
	require.Equal(t, "TEXT", cols["sha256"].typ)
	require.Equal(t, "INTEGER", cols["size"].typ)
	require.Equal(t, "TEXT", cols["name"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	require.True(t, cols["size"].notNull)
	require.True(t, cols["created_at"].notNull)
}

func TestArtifactMetaRoundTripAndNotFound(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	m := ArtifactMeta{
		SHA256:    strings.Repeat("ab", 32),
		Size:      3,
		Name:      "abc.txt",
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}

	has, err := s.HasArtifact(ctx, m.SHA256)
	require.NoError(t, err)
	require.False(t, has)

	_, err = s.GetArtifactMeta(ctx, m.SHA256)
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.PutArtifactMeta(ctx, m))

	got, err := s.GetArtifactMeta(ctx, m.SHA256)
	require.NoError(t, err)
	require.Equal(t, m, got, "all artifact fields must round-trip")

	has, err = s.HasArtifact(ctx, m.SHA256)
	require.NoError(t, err)
	require.True(t, has)

	list, err := s.ListArtifacts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, m, list[0])
}

func TestPutArtifactMetaIgnoresDuplicate(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	sha := strings.Repeat("cd", 32)
	t0 := time.UnixMilli(1_700_000_000_000)

	first := ArtifactMeta{SHA256: sha, Size: 3, Name: "first.bin", CreatedAt: t0}
	second := ArtifactMeta{SHA256: sha, Size: 99, Name: "second.bin", CreatedAt: t0.Add(time.Hour)}

	require.NoError(t, s.PutArtifactMeta(ctx, first))
	require.NoError(t, s.PutArtifactMeta(ctx, second))

	got, err := s.GetArtifactMeta(ctx, sha)
	require.NoError(t, err)
	require.Equal(t, first, got, "INSERT OR IGNORE must keep the first upload")

	list, err := s.ListArtifacts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "duplicate sha256 must not create a second row")
}

func TestListArtifactsNewestFirst(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.UnixMilli(1_700_000_000_000)

	older := ArtifactMeta{SHA256: strings.Repeat("01", 32), Size: 1, Name: "older", CreatedAt: t0}
	newer := ArtifactMeta{SHA256: strings.Repeat("02", 32), Size: 2, Name: "newer", CreatedAt: t0.Add(time.Minute)}
	// Same timestamp as newer: ties must break by sha256 ascending.
	tie := ArtifactMeta{SHA256: strings.Repeat("03", 32), Size: 3, Name: "tie", CreatedAt: t0.Add(time.Minute)}

	require.NoError(t, s.PutArtifactMeta(ctx, older))
	require.NoError(t, s.PutArtifactMeta(ctx, tie))
	require.NoError(t, s.PutArtifactMeta(ctx, newer))

	list, err := s.ListArtifacts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, newer.SHA256, list[0].SHA256)
	require.Equal(t, tie.SHA256, list[1].SHA256)
	require.Equal(t, older.SHA256, list[2].SHA256)
}

func TestListArtifactsEmpty(t *testing.T) {
	s := openTestStore(t)
	list, err := s.ListArtifacts(context.Background())
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestDeleteArtifactMeta(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	m := ArtifactMeta{
		SHA256:    strings.Repeat("ab", 32),
		Size:      3,
		Name:      "abc.txt",
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}

	require.ErrorIs(t, s.DeleteArtifactMeta(ctx, m.SHA256), ErrNotFound)

	require.NoError(t, s.PutArtifactMeta(ctx, m))
	require.NoError(t, s.DeleteArtifactMeta(ctx, m.SHA256))

	_, err := s.GetArtifactMeta(ctx, m.SHA256)
	require.ErrorIs(t, err, ErrNotFound)
	has, err := s.HasArtifact(ctx, m.SHA256)
	require.NoError(t, err)
	require.False(t, has)
	require.ErrorIs(t, s.DeleteArtifactMeta(ctx, m.SHA256), ErrNotFound)
}
