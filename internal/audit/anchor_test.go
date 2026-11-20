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

package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseRetentionFloor(t *testing.T) {
	floor := 180 * 24 * time.Hour
	got, err := ParseRetention("180d")
	require.NoError(t, err)
	require.Equal(t, floor, got)
	got, err = ParseRetention("4320h")
	require.NoError(t, err)
	require.Equal(t, floor, got)
	got, err = ParseRetention("365d")
	require.NoError(t, err)
	require.Greater(t, got, floor)
	for _, raw := range []string{"90d", "179d", ""} {
		_, err = ParseRetention(raw)
		require.ErrorContains(t, err, "audit retention below 180d")
	}
}

func TestWriteAnchorReplacesHead(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "head.txt")

	head, err := ChainHead(ctx, st)
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{0}, 32), head)
	require.NoError(t, WriteAnchor(path, head))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "sha256:"+hex.EncodeToString(head)+"\n", string(body))

	require.NoError(t, Log(ctx, st, testEntry(time.UnixMilli(1_700_000_000_000), "node.adopt")))
	head, err = ChainHead(ctx, st)
	require.NoError(t, err)
	require.NotEqual(t, bytes.Repeat([]byte{0}, 32), head)
	require.NoError(t, WriteAnchor(path, head))
	body, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "sha256:"+hex.EncodeToString(head)+"\n", string(body))

	missing := filepath.Join(dir, "no-such", "head.txt")
	err = WriteAnchor(missing, bytes.Repeat([]byte{0}, 32))
	require.Error(t, err)
	_, statErr := os.Stat(missing)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	bad := filepath.Join(dir, "bad.txt")
	err = WriteAnchor(bad, []byte{1, 2, 3})
	require.Error(t, err)
	_, statErr = os.Stat(bad)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}
