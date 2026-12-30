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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
	"github.com/suaniao-tech/opsx/internal/store"
)

func restoreFixture(t *testing.T) (*Service, Backup) {
	t.Helper()
	return restoreFixtureFor(t, KindPostgresCustom)
}

func restoreFixtureFor(t *testing.T, kind string) (*Service, Backup) {
	t.Helper()
	ctx := t.Context()
	svc, sch := postgresService(t)
	pkg := "pg"
	if kind == KindAppTar {
		pkg = "nginx-1.27.3-1"
		svc.resolve = func(context.Context, string) (Source, error) {
			return Source{DeploymentID: "d", NodeID: "n", PackageID: pkg, Database: "nginx_volume", Identity: "ledger", ReleaseDir: "/opt/apps/site"}, nil
		}
		svc.inspectApp = func(_ context.Context, src Source) (Source, error) {
			src.AppFingerprint = "mount"
			src.Identity += "-pinned"
			return src, nil
		}
		svc.archiveKind = func(id string) (string, error) { require.Equal(t, pkg, id); return kind, nil }
		svc.dump = func(_ context.Context, src Source, w io.Writer) error {
			require.Equal(t, "mount", src.AppFingerprint)
			_, err := w.Write(appTar(t, src.Database))
			return err
		}
		svc.restoreApp = func(context.Context, Source, Backup, string, io.Reader) error {
			t.Fatal("unexpected app restore")
			return nil
		}
	}
	if kind == KindRedisRDB {
		pkg = "redis-7.4.2-1"
		svc.resolve = func(context.Context, string) (Source, error) {
			return Source{DeploymentID: "d", NodeID: "n", PackageID: pkg, Database: RedisDatabase, Identity: "identity"}, nil
		}
		svc.archiveKind = func(id string) (string, error) { require.Equal(t, pkg, id); return kind, nil }
		svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
			_, err := io.WriteString(w, testRDB)
			return err
		}
		svc.checkDump = func(_ context.Context, _ Source, r io.Reader) error { return CheckRedisRDB(r) }
	}
	if kind == KindMySQLSQL {
		pkg = "mysql-8.0.40-1"
		svc.resolve = func(context.Context, string) (Source, error) {
			return Source{DeploymentID: "d", NodeID: "n", PackageID: pkg, Database: "app", Identity: "identity"}, nil
		}
		svc.archiveKind = func(id string) (string, error) { require.Equal(t, pkg, id); return kind, nil }
		svc.dump = func(_ context.Context, src Source, w io.Writer) error {
			m := mysqlarchive.Manifest{Database: src.Database, Charset: "utf8mb4", Collation: "utf8mb4_bin", Tables: []string{"items"}}
			return mysqlarchive.Write(m, w, func(dst io.Writer) error {
				_, err := io.WriteString(dst, "-- MySQL dump 10.13\nCREATE TABLE `items` (\n `id` int\n) ENGINE=InnoDB;\n-- Dumping data for table `items`\nINSERT INTO `items` VALUES (1);\n-- Dump completed\n")
				return err
			})
		}
		svc.checkDump = func(_ context.Context, src Source, r io.Reader) error {
			return CheckMySQLDumpFor(r, src.Database)
		}
	}
	if kind != KindPostgresCustom {
		require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
		require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	}
	svc.sameDisk = func(string) bool { return true }
	require.NoError(t, svc.st.CreateNode(ctx, store.Node{ID: "n", Hostname: "test", Group: "blue", Status: store.StatusOnline, Role: "agent"}))
	require.NoError(t, svc.st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "db", PackageID: pkg}))
	require.NoError(t, svc.st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "d", NodeID: "n"}))
	for _, user := range []string{"actor", "reviewer"} {
		require.NoError(t, svc.st.CreateUser(ctx, store.User{Username: user, PasswordHash: []byte("test"), Role: "ops"}))
	}
	b, err := svc.Run(ctx, sch.ID, time.Now())
	require.NoError(t, err)
	svc.restoreNew = func(context.Context, Source, string, io.Reader) error { t.Fatal("unexpected restore"); return nil }
	svc.restoreRedis = func(context.Context, Source, Backup, string, io.Reader) error {
		t.Fatal("unexpected Redis restore")
		return nil
	}
	return svc, b
}

func approveRestore(t *testing.T, svc *Service, id, payload string, now time.Time) {
	t.Helper()
	require.NoError(t, svc.st.CreateApproval(t.Context(), id, "instance.restore", payload, "actor", now))
	require.NoError(t, svc.st.ApproveApproval(t.Context(), id, "reviewer", now))
}

func TestRestoreApprovalAndTarget(t *testing.T) { testRestoreApprovalAndTarget(t, KindPostgresCustom) }

func TestMySQLRestoreApprovalAndTarget(t *testing.T) { testRestoreApprovalAndTarget(t, KindMySQLSQL) }

func testRestoreApprovalAndTarget(t *testing.T, kind string) {
	t.Helper()
	ctx := t.Context()
	svc, b := restoreFixtureFor(t, kind)
	payload := RestorePayload(b, "copy1")
	approveRestore(t, svc, "ok", payload, time.Now())
	approveRestore(t, svc, "old", b.ID, time.Now())
	approveRestore(t, svc, "expired", payload, time.Now().Add(-time.Hour))
	require.NoError(t, svc.st.CreateApproval(ctx, "no", "instance.restore", payload, "actor", time.Now()))
	require.NoError(t, svc.st.RejectApproval(ctx, "no", time.Now()))
	for _, id := range []string{"", "old", "expired", "no", "missing"} {
		require.ErrorIs(t, svc.RestoreTo(ctx, b.ID, "copy1", id, "actor"), ErrRestoreApproval)
	}
	require.Error(t, svc.Restore(ctx, b.ID, "ok", "actor"))
	require.ErrorIs(t, svc.RestoreTo(ctx, b.ID, "copy1", "ok", "reviewer"), ErrRestoreApproval)
	for _, target := range []string{"", b.Database, "postgres", "template0", "template1", "New", "1new", "new-db", "a;", " db", "a\n", strings.Repeat("a", 64), "changed"} {
		require.Error(t, svc.RestoreTo(ctx, b.ID, target, "ok", "actor"))
	}
	require.NoError(t, os.WriteFile(b.Path, []byte(testDump+"x"), 0600))
	require.Error(t, svc.Verify(ctx, b.ID))
	require.Error(t, svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor"))
	backups, err := svc.List(ctx, b.ScheduleID)
	require.NoError(t, err)
	require.Len(t, backups, 1)
}

func TestRestoreStopsWhenPreBackupFails(t *testing.T) {
	testRestoreStopsWhenPreBackupFails(t, KindPostgresCustom)
}

func TestRedisRestoreStopsWhenPreBackupFails(t *testing.T) {
	testRestoreStopsWhenPreBackupFails(t, KindRedisRDB)
}

func testRestoreStopsWhenPreBackupFails(t *testing.T, kind string) {
	t.Helper()
	svc, b := restoreFixtureFor(t, kind)
	approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
	svc.dump = func(context.Context, Source, io.Writer) error { return io.ErrShortWrite }
	require.ErrorContains(t, svc.RestoreTo(t.Context(), b.ID, "copy1", "ok", "actor"), "恢复前备份失败")
	rec, err := svc.st.GetApproval(t.Context(), "ok")
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
	require.NoError(t, svc.Verify(t.Context(), b.ID))
}

func TestMySQLRestoreStreamChanged(t *testing.T) {
	for _, scenario := range []string{"truncate", "rewrite"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			svc, b := restoreFixtureFor(t, KindMySQLSQL)
			b = legacyCopy(t, svc, b)
			approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
			original, err := os.ReadFile(b.Path)
			require.NoError(t, err)
			offset := strings.Index(string(original), "INSERT INTO")
			require.Positive(t, offset)
			svc.restoreNew = func(_ context.Context, _ Source, _ string, r io.Reader) error {
				// Simulate an in-place change after the importer read the schema.
				_, err := io.CopyN(io.Discard, r, int64(offset))
				require.NoError(t, err)
				if scenario == "truncate" {
					require.NoError(t, os.Truncate(b.Path, int64(offset)))
				} else {
					changed := strings.Replace(string(original), "VALUES (1)", "VALUES (2)", 1)
					require.NotEqual(t, string(original), changed)
					require.NoError(t, os.WriteFile(b.Path, []byte(changed), 0600))
				}
				_, err = io.Copy(io.Discard, r)
				require.NoError(t, err)
				// A later read of the file would see the approved bytes again.
				require.NoError(t, os.WriteFile(b.Path, original, 0600))
				return nil
			}
			err = svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor")
			require.ErrorContains(t, err, "校验失败")
			require.ErrorContains(t, err, "目标库 copy1 可能已存在或残留")
			logs, err := audit.ListAction(ctx, svc.st, "instance.restore", time.Time{})
			require.NoError(t, err)
			require.Len(t, logs, 1)
			require.Equal(t, "failed", logs[0].Result)
			require.NotContains(t, logs[0].Params, "INSERT INTO")
		})
	}
}

func TestRedisRestoreRechecksAfterBackup(t *testing.T) {
	testRestoreRechecksAfterBackup(t, KindRedisRDB)
	testRestoreAccountExpiresDuringProtection(t, KindRedisRDB)
}

func TestRestoreRechecksAfterBackup(t *testing.T) {
	testRestoreRechecksAfterBackup(t, KindPostgresCustom)
}

func TestMySQLRestoreRechecksAfterBackup(t *testing.T) {
	testRestoreRechecksAfterBackup(t, KindMySQLSQL)
}

func testRestoreRechecksAfterBackup(t *testing.T, kind string) {
	t.Helper()
	for _, scenario := range []string{"requester", "approver", "drift", "archive", "expires"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			svc, b := restoreFixtureFor(t, kind)
			approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
			dump := svc.dump
			svc.dump = func(ctx context.Context, src Source, w io.Writer) error {
				switch scenario {
				case "requester":
					require.NoError(t, svc.st.UpdateUserRole(ctx, "actor", "readonly", authz.Scope{}))
				case "approver":
					require.NoError(t, svc.st.UpdateUserRole(ctx, "reviewer", "ops", authz.Scope{Groups: []string{"red"}}))
				case "drift":
					src.Identity = "changed"
					svc.resolve = func(context.Context, string) (Source, error) { return src, nil }
				case "archive":
					require.NoError(t, os.WriteFile(b.Path, []byte(testDump+"x"), 0600))
				case "expires":
					_, err := svc.db.Exec("UPDATE approvals SET expires_at=1 WHERE id='ok'")
					require.NoError(t, err)
				}
				return dump(ctx, src, w)
			}
			require.Error(t, svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor"))
			rec, err := svc.st.GetApproval(ctx, "ok")
			require.NoError(t, err)
			require.Equal(t, "approved", rec.Status)
		})
	}
}

func TestRestoreAccountExpiresDuringProtection(t *testing.T) {
	testRestoreAccountExpiresDuringProtection(t, KindPostgresCustom)
}

func TestMySQLRestoreAccountExpiresDuringProtection(t *testing.T) {
	testRestoreAccountExpiresDuringProtection(t, KindMySQLSQL)
}

func testRestoreAccountExpiresDuringProtection(t *testing.T, kind string) {
	t.Helper()
	for _, username := range []string{"actor", "reviewer"} {
		t.Run(username, func(t *testing.T) {
			ctx := t.Context()
			svc, b := restoreFixtureFor(t, kind)
			setExpiry := func(at time.Time) {
				_, err := svc.db.ExecContext(ctx, "UPDATE users SET expires_at=? WHERE username=?", at.UnixMilli(), username)
				require.NoError(t, err)
			}
			setExpiry(time.Now().Add(time.Hour))
			payload := RestorePayload(b, "copy1")
			approveRestore(t, svc, "ok", payload, time.Now())
			dump := svc.dump
			svc.dump = func(ctx context.Context, src Source, w io.Writer) error {
				setExpiry(time.Now().Add(-time.Minute))
				return dump(ctx, src, w)
			}
			require.ErrorIs(t, svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor"), ErrForbidden)
			rec, err := svc.st.GetApproval(ctx, "ok")
			require.NoError(t, err)
			require.Equal(t, "approved", rec.Status)
			user, err := svc.st.GetUser(ctx, username)
			require.NoError(t, err)
			require.False(t, RestoreAllowed(ctx, svc.st, payload, user))
		})
	}
}

func TestRestoreAfterPlanDeletionAndPartialFailure(t *testing.T) {
	testRestoreAfterPlanDeletionAndPartialFailure(t, KindPostgresCustom)
}

func TestMySQLKeepOneAfterScheduleDeletion(t *testing.T) {
	testRestoreAfterPlanDeletionAndPartialFailure(t, KindMySQLSQL)
}

func TestRedisKeepOneAfterScheduleDeletion(t *testing.T) {
	testRestoreAfterPlanDeletionAndPartialFailure(t, KindRedisRDB)
}

func testRestoreAfterPlanDeletionAndPartialFailure(t *testing.T, kind string) {
	t.Helper()
	for _, partial := range []bool{false, true} {
		ctx := t.Context()
		svc, b := restoreFixtureFor(t, kind)
		approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
		require.NoError(t, svc.DeleteSchedule(ctx, b.ScheduleID))
		calls := 0
		restore := func(ctx context.Context, src Source, target string, r io.Reader) error {
			calls++
			require.Equal(t, "copy1", target)
			require.Equal(t, b.Database, src.Database)
			if kind == KindRedisRDB {
				require.NoError(t, CheckRedisRDB(r))
			} else if kind == KindMySQLSQL {
				require.NoError(t, CheckMySQLDumpFor(r, src.Database))
			} else {
				data, err := io.ReadAll(r)
				require.NoError(t, err)
				require.Equal(t, testDump, string(data))
			}
			rec, err := svc.st.GetApproval(ctx, "ok")
			require.NoError(t, err)
			require.Equal(t, "consumed", rec.Status)
			if partial {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if kind == KindRedisRDB {
			svc.restoreNew = nil
			var protectionDeadline time.Time
			dump := svc.dump
			svc.dump = func(ctx context.Context, src Source, w io.Writer) error {
				protectionDeadline, _ = ctx.Deadline()
				require.WithinDuration(t, time.Now().Add(time.Hour), protectionDeadline, 5*time.Second)
				return dump(ctx, src, w)
			}
			svc.restoreRedis = func(ctx context.Context, src Source, archived Backup, target string, r io.Reader) error {
				deadline, ok := ctx.Deadline()
				require.True(t, ok)
				require.Equal(t, protectionDeadline, deadline)
				require.Equal(t, b.ID, archived.ID)
				require.Equal(t, b.SizeBytes, archived.SizeBytes)
				require.Equal(t, b.SHA256, archived.SHA256)
				return restore(ctx, src, target, r)
			}
		} else {
			svc.restoreNew = restore
		}
		err := svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor")
		result := "success"
		if partial {
			require.ErrorContains(t, err, "copy1")
			result = "failed"
		} else {
			require.NoError(t, err)
		}
		_, err = svc.GetSchedule(ctx, b.ScheduleID)
		require.ErrorIs(t, err, store.ErrNotFound)
		backups, err := svc.List(ctx, b.ScheduleID)
		require.NoError(t, err)
		require.Len(t, backups, 2)
		created, err := audit.ListAction(ctx, svc.st, "instance.restore.create", time.Time{})
		require.NoError(t, err)
		require.Len(t, created, 1)
		require.Contains(t, created[0].Params, "copy1")
		if kind == KindRedisRDB {
			require.Contains(t, created[0].Params, "target_instance")
			require.NotContains(t, created[0].Params, "target_database")
		}
		logs, err := audit.ListAction(ctx, svc.st, "instance.restore", time.Time{})
		require.NoError(t, err)
		require.NotEmpty(t, logs)
		require.Equal(t, result, logs[len(logs)-1].Result)
		for _, entry := range backups {
			require.NoError(t, svc.Verify(ctx, entry.ID))
			require.Contains(t, logs[len(logs)-1].Params, entry.ID)
		}
		require.ErrorIs(t, svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor"), ErrRestoreApproval)
		require.Equal(t, 1, calls)
	}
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
		Database: "app", DestKind: "local", SizeBytes: 321, StorageFormat: StoragePlainV0,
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
		b := Backup{ID: "old" + kind, ScheduleID: sch.ID, Kind: KindMetadata, DestKind: kind, Path: "bucket/old", StorageFormat: StoragePlainV0}
		require.NoError(t, svc.insertBackup(ctx, b))
		require.Error(t, svc.Verify(ctx, b.ID))
	}
	require.Zero(t, gets.Load())
}

func TestRestoreRepointedPlanUsesOnlyArchivedSource(t *testing.T) {
	ctx := t.Context()
	svc, selected := restoreFixture(t)
	sch, err := svc.GetSchedule(ctx, selected.ScheduleID)
	require.NoError(t, err)
	sch.Keep = 2
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	second, err := svc.Run(ctx, sch.ID, time.Now())
	require.NoError(t, err)
	_, err = svc.db.Exec(`UPDATE backup_schedules SET deployment='other', deployment_id='other', node_id='red', keep=1,
		dest_kind='s3', dest_path='foreign', same_disk_ack=0 WHERE id=?`, sch.ID)
	require.NoError(t, err)
	svc.resolve = func(_ context.Context, id string) (Source, error) {
		require.Equal(t, selected.DeploymentID, id)
		return Source{DeploymentID: id, NodeID: selected.NodeID, PackageID: selected.PackageID, Database: selected.Database, Identity: selected.SourceIdentity}, nil
	}
	approveRestore(t, svc, "ok", RestorePayload(selected, "copy1"), time.Now())
	svc.restoreNew = func(ctx context.Context, src Source, _ string, in io.Reader) error {
		require.Equal(t, selected.DeploymentID, src.DeploymentID)
		_, err := io.Copy(io.Discard, in)
		return err
	}
	ctx = WithScope(ctx, func(dep, node string) bool { return dep == selected.DeploymentID && node == selected.NodeID })
	require.NoError(t, svc.RestoreTo(ctx, selected.ID, "copy1", "ok", "actor"))
	backups, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, backups, 3)
	require.NoError(t, svc.Verify(ctx, selected.ID))
	require.NoError(t, svc.Verify(ctx, second.ID))
	for _, b := range backups {
		require.True(t, b.sameSource(selected))
	}
}

func TestArchiveKindIsolationRestore(t *testing.T) {
	svc, b := restoreFixture(t)
	approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
	svc.archiveKind = func(id string) (string, error) {
		require.Equal(t, b.PackageID, id)
		return KindMySQLSQL, nil
	}
	svc.dump = func(context.Context, Source, io.Writer) error { t.Fatal("unexpected protective backup"); return nil }
	require.Error(t, svc.RestoreTo(t.Context(), b.ID, "copy1", "ok", "actor"))
	rec, err := svc.st.GetApproval(t.Context(), "ok")
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
}

func TestRedisRestoreStreamChanged(t *testing.T) {
	for _, truncate := range []bool{false, true} {
		svc, b := restoreFixtureFor(t, KindRedisRDB)
		b = legacyCopy(t, svc, b)
		approveRestore(t, svc, "ok", RestorePayload(b, "drill-01"), time.Now())
		svc.restoreRedis = func(_ context.Context, _ Source, _ Backup, _ string, r io.Reader) error {
			_, err := io.CopyN(io.Discard, r, 9)
			require.NoError(t, err)
			changed := []byte(testRDB)
			changed[9]++
			if truncate {
				changed = changed[:9]
			}
			require.NoError(t, os.WriteFile(b.Path, changed, 0600))
			_, err = io.Copy(io.Discard, r)
			require.NoError(t, err)
			return os.WriteFile(b.Path, []byte(testRDB), 0600)
		}
		err := svc.RestoreTo(t.Context(), b.ID, "drill-01", "ok", "actor")
		require.ErrorContains(t, err, "校验失败")
		require.ErrorContains(t, err, "opsx-redis-restore-drill-01")
		require.ErrorIs(t, svc.RestoreTo(t.Context(), b.ID, "drill-01", "ok", "actor"), ErrRestoreApproval)
	}
}

func TestRedisTaskDeadline(t *testing.T)  { testTaskDeadline(t, KindRedisRDB) }
func TestAppRestoreDeadline(t *testing.T) { testTaskDeadline(t, KindAppTar) }

func testTaskDeadline(t *testing.T, kind string) {
	t.Helper()
	for _, mode := range []string{"manual", "scheduled", "protection", "leader"} {
		t.Run(mode, func(t *testing.T) {
			svc, b := restoreFixtureFor(t, kind)
			ctx := t.Context()
			approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
			term, demote := context.WithCancel(ctx)
			defer demote()
			svc.leaderContext = func() context.Context { return term }
			want := context.DeadlineExceeded
			if mode == "leader" {
				want = context.Canceled
			}
			entered := false
			dump := svc.dump
			svc.dump = func(work context.Context, src Source, w io.Writer) error {
				entered = true
				deadline, ok := work.Deadline()
				require.True(t, ok)
				require.NoError(t, dump(work, src, w))
				if mode == "leader" {
					require.WithinDuration(t, time.Now().Add(time.Hour), deadline, 5*time.Second)
					demote()
				}
				select {
				case <-work.Done():
					return nil // even a successful writer cannot publish after cancellation
				case <-time.After(3 * time.Second):
					t.Fatal("task did not stop")
					return nil
				}
			}
			var err error
			if mode == "scheduled" {
				svc.dueTimeout = 200 * time.Millisecond
				err = svc.RunDue(ctx, time.Now().Add(time.Hour))
			} else if mode == "manual" {
				svc.dueTimeout = 200 * time.Millisecond
				_, err = svc.Run(ctx, b.ScheduleID, time.Now())
			} else {
				if mode == "protection" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
					defer cancel()
				}
				err = svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor")
			}
			require.ErrorIs(t, err, want)
			require.True(t, entered)
			ctx = t.Context()
			tasks, err := svc.st.ActiveTasksByNode(ctx, "n")
			require.NoError(t, err)
			require.Empty(t, tasks)
			rows, err := svc.List(ctx, b.ScheduleID)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.NoError(t, svc.Verify(ctx, b.ID))
			rec, err := svc.st.GetApproval(ctx, "ok")
			require.NoError(t, err)
			require.Equal(t, "approved", rec.Status)
		})
	}
}

type cancelRedisScan func()

func (cancel cancelRedisScan) Write(p []byte) (int, error) {
	cancel()
	return len(p), nil
}

func TestRedisLocalScanCancellationReleasesLock(t *testing.T) {
	svc, b := restoreFixtureFor(t, KindRedisRDB)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src, err := svc.resolveSource(ctx, b.DeploymentID)
	require.NoError(t, err)
	tail := strings.NewReader(testRDB[12:])
	err = svc.withInstanceTask(ctx, src, func(work context.Context) error {
		body := io.TeeReader(strings.NewReader(testRDB[9:12]), cancelRedisScan(cancel))
		err := svc.localChecker(work, b)(io.MultiReader(strings.NewReader(testRDB[:9]), body, tail))
		require.ErrorIs(t, err, context.Canceled)
		return err
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, len(testRDB)-12, tail.Len())
	tasks, err := svc.st.ActiveTasksByNode(t.Context(), src.NodeID)
	require.NoError(t, err)
	require.Empty(t, tasks)
}

func TestRedisRestoreFinalizationFailure(t *testing.T) {
	testRestoreFinalizationFailure(t, KindRedisRDB, "Redis 隔离恢复已完成", "opsx-redis-restore-drill-01", "/var/lib/opsx-redis-restores/drill-01")
}

func TestAppRestoreFinalizationFailure(t *testing.T) {
	testRestoreFinalizationFailure(t, KindAppTar, "Nginx 隔离恢复已完成", "opsx-app-restore-drill-01", "/var/lib/opsx-app-restores/drill-01")
}

func testRestoreFinalizationFailure(t *testing.T, kind, status, resource, dir string) {
	t.Helper()
	for _, phase := range []string{"task", "audit", "cancel"} {
		t.Run(phase, func(t *testing.T) {
			svc, b := restoreFixtureFor(t, kind)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			approveRestore(t, svc, "ok", RestorePayload(b, "drill-01"), time.Now())
			restore := func(work context.Context, _ Source, _ Backup, _ string, r io.Reader) error {
				require.NoError(t, svc.localChecker(work, b)(r))
				var err error
				switch phase {
				case "task":
					_, err = svc.db.Exec(`CREATE TRIGGER fail_task BEFORE UPDATE OF status ON tasks
						BEGIN SELECT RAISE(FAIL, 'task write'); END`)
				case "audit":
					_, err = svc.db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON audit_logs WHEN NEW.action='instance.restore'
						BEGIN SELECT RAISE(FAIL, 'audit write'); END`)
				case "cancel":
					cancel()
				}
				require.NoError(t, err)
				return nil
			}
			if kind == KindAppTar {
				svc.restoreApp = restore
			} else {
				svc.restoreRedis = restore
			}
			err := svc.RestoreTo(ctx, b.ID, "drill-01", "ok", "actor")
			require.ErrorContains(t, err, status)
			require.ErrorContains(t, err, resource)
			require.ErrorContains(t, err, dir)
			if phase == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.ErrorContains(t, err, phase+" write")
			}
			if phase != "audit" {
				logs, err := audit.ListAction(t.Context(), svc.st, "instance.restore", time.Time{})
				require.NoError(t, err)
				require.Len(t, logs, 1)
				require.Equal(t, "failed", logs[0].Result)
				require.Contains(t, logs[0].Params, dir)
			}
		})
	}
}

func TestAppRestoreRechecksAfterBackup(t *testing.T) {
	testRestoreStopsWhenPreBackupFails(t, KindAppTar)
	testRestoreRechecksAfterBackup(t, KindAppTar)
	testRestoreAccountExpiresDuringProtection(t, KindAppTar)
}

func requireRestoreTaskAudit(t *testing.T, svc *Service, b Backup, raw, status string) {
	t.Helper()
	tasks, err := svc.st.ListTasks(t.Context(), b.NodeID, status)
	require.NoError(t, err)
	require.Len(t, tasks, 1)
	var params map[string]string
	require.NoError(t, json.Unmarshal([]byte(raw), &params))
	require.Equal(t, b.ID, params["backup_id"])
	require.Equal(t, tasks[0].ID, params["task_id"])
}

func TestAppRestoreTaskAuditBeforeProtection(t *testing.T) {
	for _, phase := range []string{"source", "cancel"} {
		t.Run(phase, func(t *testing.T) {
			svc, b := restoreFixtureFor(t, KindAppTar)
			approveRestore(t, svc, "ok", RestorePayload(b, "demo"), time.Now())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			inspect := svc.inspectApp
			svc.inspectApp = func(probe context.Context, src Source) (Source, error) {
				live, err := inspect(probe, src)
				active, e := svc.st.ActiveTasksByNode(probe, b.NodeID)
				require.NoError(t, e)
				if len(active) > 0 {
					if phase == "cancel" {
						cancel()
					} else {
						live.AppFingerprint = "replaced"
					}
				}
				return live, err
			}
			err := svc.RestoreTo(ctx, b.ID, "demo", "ok", "actor")
			status := store.TaskStatusFailed
			if phase == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
				status = store.TaskStatusCancelled
			} else {
				require.ErrorContains(t, err, "来源已变更")
			}
			logs, err := audit.ListAction(t.Context(), svc.st, "instance.restore", time.Time{})
			require.NoError(t, err)
			require.Len(t, logs, 1)
			require.Equal(t, "failed", logs[0].Result)
			requireRestoreTaskAudit(t, svc, b, logs[0].Params, status)
		})
	}
}

func TestSealedRestore(t *testing.T) {
	for _, scenario := range []string{"replace", "directory", "demote", "revoke", "short", "success"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			svc, b := restoreFixture(t)
			require.NoError(t, svc.DeleteSchedule(ctx, b.ScheduleID))
			approveRestore(t, svc, "ok", RestorePayload(b, "copy1"), time.Now())
			term, cancel := context.WithCancel(ctx)
			defer cancel()
			svc.leaderContext = func() context.Context { return term }
			dump := svc.dump
			svc.dump = func(ctx context.Context, src Source, w io.Writer) error {
				switch scenario {
				case "replace", "directory":
					body, err := os.ReadFile(b.Path)
					require.NoError(t, err)
					if scenario == "directory" {
						require.NoError(t, os.Rename(svc.archiveRoot, svc.archiveRoot+".old"))
						require.NoError(t, os.Mkdir(svc.archiveRoot, 0700))
					} else {
						require.NoError(t, os.Rename(b.Path, b.Path+".old"))
					}
					require.NoError(t, os.WriteFile(b.Path, body, 0600))
				case "demote":
					cancel()
				case "revoke":
					require.NoError(t, svc.st.UpdateUserRole(ctx, "reviewer", "readonly", authz.Scope{}))
				}
				return dump(ctx, src, w)
			}
			if scenario == "success" || scenario == "short" {
				svc.restoreNew = func(_ context.Context, _ Source, _ string, r io.Reader) error {
					if scenario == "short" {
						_, err := io.CopyN(io.Discard, r, b.SizeBytes-1)
						return err
					}
					body, err := io.ReadAll(r)
					require.Equal(t, testDump, string(body))
					return err
				}
			}
			err := svc.RestoreTo(ctx, b.ID, "copy1", "ok", "actor")
			switch scenario {
			case "success":
				require.NoError(t, err)
				kept, err := svc.List(ctx, b.ScheduleID)
				require.NoError(t, err)
				require.Len(t, kept, 2)
				for _, entry := range kept {
					require.Equal(t, StorageSealedV1, entry.StorageFormat)
					require.NoError(t, svc.Verify(ctx, entry.ID))
				}
			case "short":
				require.ErrorContains(t, err, "目标库 copy1")
			default:
				require.Error(t, err)
				rec, err := svc.st.GetApproval(ctx, "ok")
				require.NoError(t, err)
				require.Equal(t, "approved", rec.Status)
			}
		})
	}
}
