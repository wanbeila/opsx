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

package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestRestoreWithoutApprovalKeepsData(t *testing.T) {
	src := t.TempDir()
	srcDB, err := store.Open(context.Background(), filepath.Join(src, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, srcDB.PutSetting(context.Background(), "marker", "from-backup"))
	require.NoError(t, srcDB.Close())
	backupFile, err := backup.Create(backup.BackupOptions{DataDir: src, OutputDir: t.TempDir()})
	require.NoError(t, err)

	dest := t.TempDir()
	destDB, err := store.Open(context.Background(), filepath.Join(dest, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, destDB.PutSetting(context.Background(), "marker", "original"))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "marker.txt"), []byte("keep"), 0o644))
	require.NoError(t, destDB.Close())

	_, err = runPkgCLI(t, dest, "restore", "--backup-file", backupFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "批准")
	kept, err := os.ReadFile(filepath.Join(dest, "marker.txt"))
	require.NoError(t, err)
	require.Equal(t, "keep", string(kept))
	check, err := store.Open(context.Background(), filepath.Join(dest, "opsx.db"), "")
	require.NoError(t, err)
	marker, err := check.GetSetting(context.Background(), "marker")
	require.NoError(t, err)
	require.Equal(t, "original", marker)

	now := time.Now()
	require.NoError(t, check.CreateApproval(context.Background(), "appr-1", "backup.restore", filepath.Base(backupFile), "admin", now))
	require.NoError(t, check.ApproveApproval(context.Background(), "appr-1", "other", now))
	require.NoError(t, check.Close())

	_, err = runPkgCLI(t, dest, "restore", "--backup-file", backupFile, "--approval", "appr-1")
	require.NoError(t, err)
	restored, err := store.Open(context.Background(), filepath.Join(dest, "opsx.db"), "")
	require.NoError(t, err)
	defer restored.Close()
	marker, err = restored.GetSetting(context.Background(), "marker")
	require.NoError(t, err)
	require.Equal(t, "from-backup", marker)
}

func TestRestoreMissingDatabaseDoesNotNeedApproval(t *testing.T) {
	src := t.TempDir()
	srcDB, err := store.Open(context.Background(), filepath.Join(src, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, srcDB.PutSetting(context.Background(), "marker", "from-backup"))
	require.NoError(t, srcDB.Close())
	backupFile, err := backup.Create(backup.BackupOptions{DataDir: src, OutputDir: t.TempDir()})
	require.NoError(t, err)

	dest := filepath.Join(t.TempDir(), "gone")
	_, err = runPkgCLI(t, dest, "restore", "--backup-file", backupFile)
	require.NoError(t, err)
	restored, err := store.Open(context.Background(), filepath.Join(dest, "opsx.db"), "")
	require.NoError(t, err)
	defer restored.Close()
	marker, err := restored.GetSetting(context.Background(), "marker")
	require.NoError(t, err)
	require.Equal(t, "from-backup", marker)
}

func TestRestoreUnreadableDatabaseStops(t *testing.T) {
	dest := t.TempDir()
	dbPath := filepath.Join(dest, "opsx.db")
	require.NoError(t, os.WriteFile(dbPath, []byte("not a database"), 0o644))

	_, err := runPkgCLI(t, dest, "restore", "--backup-file", filepath.Join(dest, "missing.tar.gz"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "无法读取现有数据库")
	got, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	require.Equal(t, "not a database", string(got))
}
