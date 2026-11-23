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
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestDrillRestoresAside(t *testing.T) {
	ctx := context.Background()
	live, st := setupDataDir(t)
	require.NoError(t, st.PutSetting(ctx, "marker", "live"))
	backupFile, err := Create(BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)

	isolated := filepath.Join(t.TempDir(), "isolated")
	require.NoError(t, Drill(ctx, DrillOptions{
		BackupFile:  backupFile,
		DataDir:     isolated,
		LiveDataDir: live,
	}))

	restored, err := store.Open(context.Background(), filepath.Join(isolated, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { restored.Close() })
	marker, err := restored.GetSetting(ctx, "marker")
	require.NoError(t, err)
	require.Equal(t, "live", marker)
	body, err := os.ReadFile(filepath.Join(isolated, DrillMarker))
	require.NoError(t, err)
	require.Equal(t, "isolated\n", string(body))

	liveMarker, err := st.GetSetting(ctx, "marker")
	require.NoError(t, err)
	require.Equal(t, "live", liveMarker)
	rows, err := audit.ListAction(ctx, st, "backup.drill", time.Unix(0, 0))
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	require.Equal(t, "success", rows[len(rows)-1].Result)
	require.Equal(t, "cli", rows[len(rows)-1].Actor)
}

func TestDrillRefusesLiveDir(t *testing.T) {
	ctx := context.Background()
	live, st := setupDataDir(t)
	require.NoError(t, st.PutSetting(ctx, "marker", "live"))
	backupFile, err := Create(BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)

	err = Drill(ctx, DrillOptions{BackupFile: backupFile, DataDir: live, LiveDataDir: live})
	require.ErrorContains(t, err, "drill data dir is the live data dir")
	marker, err := st.GetSetting(ctx, "marker")
	require.NoError(t, err)
	require.Equal(t, "live", marker)
	_, statErr := os.Stat(filepath.Join(live, DrillMarker))
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestDrillRefusesNonEmptyDir(t *testing.T) {
	ctx := context.Background()
	live, _ := setupDataDir(t)
	backupFile, err := Create(BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)
	isolated := t.TempDir()
	keep := filepath.Join(isolated, "keep.txt")
	require.NoError(t, os.WriteFile(keep, []byte("stay"), 0o644))

	err = Drill(ctx, DrillOptions{BackupFile: backupFile, DataDir: isolated, LiveDataDir: live})
	require.ErrorContains(t, err, "drill data dir is not empty")
	body, err := os.ReadFile(keep)
	require.NoError(t, err)
	require.Equal(t, "stay", string(body))
	_, statErr := os.Stat(filepath.Join(isolated, "opsx.db"))
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestDrillTamperedBackup(t *testing.T) {
	ctx := context.Background()
	live, st := setupDataDir(t)
	require.NoError(t, st.PutSetting(ctx, "marker", "live"))
	backupFile, err := Create(BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)
	files := extractArchive(t, backupFile)
	files["tsdb/01J0000000000000000000000/index"] = []byte("tampered-content")
	repackArchive(t, files, backupFile)

	isolated := filepath.Join(t.TempDir(), "isolated")
	err = Drill(ctx, DrillOptions{BackupFile: backupFile, DataDir: isolated, LiveDataDir: live})
	require.ErrorIs(t, err, ErrBackupTampered)
	_, statErr := os.Stat(filepath.Join(isolated, "opsx.db"))
	require.True(t, os.IsNotExist(statErr))
	_, statErr = os.Stat(filepath.Join(isolated, DrillMarker))
	require.True(t, os.IsNotExist(statErr))
	rows, err := audit.ListAction(ctx, st, "backup.drill", time.Unix(0, 0))
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	require.Equal(t, "failure", rows[len(rows)-1].Result)
}
