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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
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

func TestVerifyChecksIntegrityOnly(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	svc, backupID := restoredService(t, inst, func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("snap"), 0o644)
	})
	require.NoError(t, svc.Verify(context.Background(), backupID))
	require.NoError(t, os.WriteFile(mustBackupPath(t, svc, backupID), []byte("bad!"), 0600))
	require.Error(t, svc.Verify(context.Background(), backupID))
	live, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "old", string(live))
}

func TestRestoreKeepOneKeepsBytes(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("live"), 0o644))
	n := 0
	svc, backupID := restoredService(t, inst, func(call int, dest string) error {
		n = call
		body := "kept"
		if n > 1 {
			body = "pre"
		}
		return os.WriteFile(dest, []byte(body), 0o644)
	})
	// Shrink retention to 1 after the first copy exists.
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1,
		Dest: Dest{Kind: "local", Path: filepath.Dir(mustBackupPath(t, svc, backupID))},
	}, true))
	now := time.Now()
	require.NoError(t, svc.st.CreateApproval(context.Background(), "appr-k", "instance.restore", backupID, "admin", now))
	require.NoError(t, svc.st.ApproveApproval(context.Background(), "appr-k", "sec", now))
	require.NoError(t, svc.Restore(context.Background(), backupID, "appr-k", "admin"))
	got, err := os.ReadFile(filepath.Join(inst, "marker"))
	require.NoError(t, err)
	require.Equal(t, "kept", string(got))
}

func TestRejectedApprovalDoesNotBackup(t *testing.T) {
	inst := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(inst, "marker"), []byte("old"), 0o644))
	svc, backupID := restoredService(t, inst, func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("new"), 0o644)
	})
	now := time.Now()
	require.NoError(t, svc.st.CreateApproval(context.Background(), "appr-r", "instance.restore", backupID, "admin", now))
	require.NoError(t, svc.st.RejectApproval(context.Background(), "appr-r", now))
	err := svc.Restore(context.Background(), backupID, "appr-r", "admin")
	require.Error(t, err)
	list, err := svc.List(context.Background(), "s1")
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func mustBackupPath(t *testing.T, svc *Service, id string) string {
	t.Helper()
	list, err := svc.List(context.Background(), "s1")
	require.NoError(t, err)
	for _, b := range list {
		if b.ID == id {
			return b.Path
		}
	}
	t.Fatal("missing backup")
	return ""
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
	// Only these marker fixtures exercise the approval and pre-backup path.
	_, err = svc.db.Exec("UPDATE instance_backups SET kind='postgres_custom' WHERE id=?", b.ID)
	require.NoError(t, err)
	return svc, b.ID
}

func TestLegacyMetadataNotRestorable(t *testing.T) {
	ctx := context.Background()
	svc, dir := testService(t, pkgWithHook(), func(_ int, dest string) error {
		return os.WriteFile(dest, []byte("{}"), 0o600)
	})
	require.NoError(t, svc.SaveSchedule(ctx, Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 3,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))
	b, err := svc.Run(ctx, "s1", time.Now())
	require.NoError(t, err)
	old, err := svc.GetBackup(ctx, b.ID)
	require.NoError(t, err)
	require.Equal(t, "metadata", old.Kind)
	require.Equal(t, "local", old.DestKind)
	require.Equal(t, int64(2), old.SizeBytes)
	require.NoError(t, svc.Verify(ctx, old.ID))
	now := time.Now()
	require.NoError(t, svc.st.CreateApproval(ctx, "a", "instance.restore", old.ID, "admin", now))
	require.NoError(t, svc.st.ApproveApproval(ctx, "a", "reviewer", now))
	require.ErrorIs(t, svc.Restore(ctx, old.ID, "a", "admin"), ErrMetadataOnly)
	list, err := svc.List(ctx, "s1")
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestBackupSourceSurvivesScheduleEditAndDelete(t *testing.T) {
	ctx := context.Background()
	svc, dir := testService(t, pkgWithHook(), nil)
	sch := Schedule{ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1, Dest: Dest{Kind: "local", Path: dir}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	original := Backup{
		ID: "b1", ScheduleID: "s1", Path: "/original/pg", SHA256: "abc", CreatedAt: time.UnixMilli(123).UTC(),
		Kind: "postgres_custom", DeploymentID: "dep", NodeID: "n1", PackageID: "pg16",
		Database: "app", DestKind: "local", SizeBytes: 321,
	}
	require.NoError(t, svc.insertBackup(ctx, original))
	sch.Deployment = "new"
	sch.Dest = Dest{Kind: "s3", Path: "new", Endpoint: "https://example.invalid"}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	saved, err := svc.GetBackup(ctx, "b1")
	require.NoError(t, err)
	require.Equal(t, original, saved)
	require.Equal(t, saved, list[0])
	for _, filter := range []string{"", sch.ID} {
		all, err := svc.ListAll(ctx, filter)
		require.NoError(t, err)
		require.Equal(t, list, all)
	}
}

func TestKeepOnePinsRestoreSource(t *testing.T) {
	ctx := t.Context()
	svc, plan := postgresService(t)
	now := time.Now()
	selected, err := svc.Run(ctx, plan.ID, now)
	require.NoError(t, err)
	sch, err := svc.GetSchedule(ctx, plan.ID)
	require.NoError(t, err)
	src, err := svc.resolveSchedule(ctx, sch)
	require.NoError(t, err)
	var protection Backup
	err = svc.withInstanceTask(ctx, src, func(ctx context.Context) error {
		var err error
		protection, err = svc.runLocked(ctx, sch, src, now.Add(time.Minute), selected.ID)
		if err != nil {
			return err
		}
		_, err = svc.Run(ctx, sch.ID, now.Add(2*time.Minute))
		require.ErrorIs(t, err, store.ErrTaskLocked)
		return nil
	})
	require.NoError(t, err)
	list, err := svc.List(ctx, plan.ID)
	require.NoError(t, err)
	var retainedIDs []string
	for _, b := range list {
		retainedIDs = append(retainedIDs, b.ID)
		require.FileExists(t, b.Path)
	}
	require.ElementsMatch(t, []string{selected.ID, protection.ID}, retainedIDs)
	next, err := svc.Run(ctx, plan.ID, now.Add(3*time.Minute))
	require.NoError(t, err)
	list, err = svc.List(ctx, plan.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, next.ID, list[0].ID)
	require.NoFileExists(t, selected.Path)
	require.NoFileExists(t, protection.Path)
}

func TestVerifyFailureUnknownRemoteDestination(t *testing.T) {
	svc, _ := testService(t, pkgWithHook(), nil)
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
	}))
	defer srv.Close()
	ctx := t.Context()
	sch := Schedule{ID: "s1", Deployment: "other", Every: time.Hour, Keep: 1, Dest: Dest{Kind: "s3", Endpoint: srv.URL, Path: "bucket"}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	for _, kind := range []string{"", "s3"} {
		b := Backup{ID: "old" + kind, ScheduleID: sch.ID, Kind: KindMetadata, DestKind: kind, Path: "bucket/old"}
		require.NoError(t, svc.insertBackup(ctx, b))
		require.Error(t, svc.Verify(ctx, b.ID))
	}
	require.Zero(t, gets.Load())
}
