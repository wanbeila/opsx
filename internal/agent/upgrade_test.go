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

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBadSignatureKeepsBinary(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "opsx-agent")
	next := filepath.Join(dir, "opsx-agent.next")
	require.NoError(t, os.WriteFile(current, []byte("current-v1"), 0o755))
	require.NoError(t, os.WriteFile(next, []byte("next-v2"), 0o755))

	now := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	_, err := Stage(context.Background(), current, next, false, now)
	require.EqualError(t, err, "agent 升级包签名无效")

	got, err := os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("current-v1"), got)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		require.NotContains(t, entry.Name(), ".prev")
	}
}

func TestStageSwapsAndKeepsPrevious(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "opsx-agent")
	next := filepath.Join(dir, "opsx-agent.next")
	require.NoError(t, os.WriteFile(current, []byte("current-v1"), 0o755))
	require.NoError(t, os.WriteFile(next, []byte("next-v2"), 0o755))

	now := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	staged, err := Stage(context.Background(), current, next, true, now)
	require.NoError(t, err)
	require.Equal(t, now, staged.At)

	got, err := os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("next-v2"), got)

	prev, err := os.ReadFile(current + ".prev")
	require.NoError(t, err)
	require.Equal(t, []byte("current-v1"), prev)
}

func TestStageAgainKeepsLatestPrevious(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "opsx-agent")
	next := filepath.Join(dir, "opsx-agent.next")
	require.NoError(t, os.WriteFile(current, []byte("v1"), 0o755))
	require.NoError(t, os.WriteFile(next, []byte("v2"), 0o755))

	now := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	_, err := Stage(context.Background(), current, next, true, now)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(next, []byte("v3"), 0o755))
	_, err = Stage(context.Background(), current, next, true, now.Add(time.Minute))
	require.NoError(t, err)

	got, err := os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("v3"), got)
	prev, err := os.ReadFile(current + ".prev")
	require.NoError(t, err)
	require.Equal(t, []byte("v2"), prev)
}

func TestRollbackAfterFiveMinutes(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "opsx-agent")
	next := filepath.Join(dir, "opsx-agent.next")
	require.NoError(t, os.WriteFile(current, []byte("current-v1"), 0o755))
	require.NoError(t, os.WriteFile(next, []byte("next-v2"), 0o755))

	replacedAt := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	staged, err := Stage(context.Background(), current, next, true, replacedAt)
	require.NoError(t, err)

	late := replacedAt.Add(5*time.Minute + time.Millisecond)
	early := late.Add(-time.Millisecond)
	reason, err := RollbackIfUnconnected(staged, false, early)
	require.NoError(t, err)
	require.Empty(t, reason)
	got, err := os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("next-v2"), got)

	reason, err = RollbackIfUnconnected(staged, false, late)
	require.NoError(t, err)
	require.Equal(t, "新版本在 5 分钟内没有连上控制面", reason)
	got, err = os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("current-v1"), got)
}
