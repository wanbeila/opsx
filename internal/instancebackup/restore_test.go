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

package instancebackup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRestoreNeedsApproval(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	svc, backupID := restoredService(t, inst, func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("new"), 0o644)
	})
	err := svc.Restore(context.Background(), backupID, "", "admin")
	require.Error(t, err)
	got, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "old", string(got))
}

func TestRestoreStopsWhenPreBackupFails(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	n := 0
	svc, backupID := restoredService(t, inst, func(call int, dest string) error {
		n = call
		if n > 1 {
			return os.ErrPermission
		}
		return os.WriteFile(dest, []byte("new"), 0o644)
	})
	now := time.Now()
	require.NoError(t, svc.st.CreateApproval(context.Background(), "appr-1", "instance.restore", backupID, "admin", now))
	require.NoError(t, svc.st.ApproveApproval(context.Background(), "appr-1", "sec", now))
	err := svc.Restore(context.Background(), backupID, "appr-1", "admin")
	require.EqualError(t, err, "恢复前备份失败")
	got, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "old", string(got))
}

func TestRestoreReplacesAfterPreBackup(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	svc, backupID := restoredService(t, inst, func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("new"), 0o644)
	})
	now := time.Now()
	require.NoError(t, svc.st.CreateApproval(context.Background(), "appr-1", "instance.restore", backupID, "admin", now))
	require.NoError(t, svc.st.ApproveApproval(context.Background(), "appr-1", "sec", now))
	require.NoError(t, svc.Restore(context.Background(), backupID, "appr-1", "admin"))
	got, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "new", string(got))
}

func TestVerifyRestoresAside(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	svc, backupID := restoredService(t, inst, func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("snap"), 0o644)
	})
	root := t.TempDir()
	svc.verifyRoot = root
	require.NoError(t, svc.Verify(context.Background(), backupID))
	matches, err := filepath.Glob(filepath.Join(root, "*", "marker"))
	require.NoError(t, err)
	require.NotEmpty(t, matches)
	got, err := os.ReadFile(matches[0])
	require.NoError(t, err)
	require.Equal(t, "snap", string(got))
	live, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "old", string(live))
}

func restoredService(t *testing.T, inst string, write func(int, string) error) (*Service, string) {
	t.Helper()
	svc, dir := testService(t, pkgWithHook(), write)
	svc.instanceDir = func(string) string { return inst }
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 3,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))
	b, err := svc.Run(context.Background(), "s1", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	return svc, b.ID
}
