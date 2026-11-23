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

func TestRestoreDrillCommand(t *testing.T) {
	ctx := context.Background()
	live := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(live, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(ctx, "marker", "live"))
	require.NoError(t, st.Close())
	backupFile, err := backup.Create(backup.BackupOptions{DataDir: live, OutputDir: t.TempDir()})
	require.NoError(t, err)

	isolated := filepath.Join(t.TempDir(), "isolated")
	cmd := newRestoreCommand()
	cmd.SetArgs([]string{"--drill", "--backup-file", backupFile, "--data-dir", isolated, "--live-data-dir", live})
	require.NoError(t, cmd.Execute())
	body, err := os.ReadFile(filepath.Join(isolated, backup.DrillMarker))
	require.NoError(t, err)
	require.Equal(t, "isolated\n", string(body))

	st, err = store.Open(context.Background(), filepath.Join(live, "opsx.db"), "")
	require.NoError(t, err)
	marker, err := st.GetSetting(ctx, "marker")
	require.NoError(t, err)
	require.Equal(t, "live", marker)
	require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, "backup.restore"))
	require.NoError(t, st.Close())

	isolated2 := filepath.Join(t.TempDir(), "isolated-2")
	cmd = newRestoreCommand()
	cmd.SetArgs([]string{"--drill", "--backup-file", backupFile, "--data-dir", isolated2, "--live-data-dir", live})
	require.NoError(t, cmd.Execute())
	st, err = store.Open(context.Background(), filepath.Join(live, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	rows, err := st.ListApprovals(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestServerRefusesDrillDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, backup.DrillMarker), []byte("isolated\n"), 0o644))
	cmd := newServerRunCommand()
	cmd.SetArgs([]string{"--data-dir", dir, "--advertise", "127.0.0.1", "--listen", "127.0.0.1:0"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	start := time.Now()
	err := cmd.Execute()
	require.Less(t, time.Since(start), 1500*time.Millisecond)
	require.ErrorContains(t, err, "这是恢复演练目录")
}
