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
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

func appTar(t *testing.T, scope string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range []struct {
		name, data string
		kind       byte
	}{
		{"opsx.scope", scope, tar.TypeReg}, {"config/default.conf", "fixture", tar.TypeReg}, {"html/", "", tar.TypeDir},
	} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: entry.name, Size: int64(len(entry.data)), Mode: 0755, Typeflag: entry.kind, Format: tar.FormatUSTAR}))
		_, err := io.WriteString(tw, entry.data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	buf.Write(make([]byte, 10240-buf.Len()))
	return buf.Bytes()
}

func TestAppArchiveIsolation(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	src := Source{DeploymentID: "d", NodeID: "n", PackageID: builtin.NginxPackageID, Identity: "identity", Database: apparchive.ScopeBind}
	svc.resolve = func(context.Context, string) (Source, error) { return src, nil }
	svc.inspectApp = func(_ context.Context, src Source) (Source, error) {
		src.AppFingerprint = "pinned"
		return src, nil
	}
	svc.archiveKind = func(id string) (string, error) {
		if id == builtin.NginxPackageID {
			return KindAppTar, nil
		}
		return KindMySQLSQL, nil
	}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := svc.Run(ctx, sch.ID, now) // PG dump and validator must not suffice.
	require.Error(t, err)
	bind, volume := appTar(t, apparchive.ScopeBind), appTar(t, apparchive.ScopeVolume)
	body := bind
	svc.checkDump = nil
	svc.dump = func(ctx context.Context, _ Source, w io.Writer) error {
		_, limited := ctx.Deadline()
		require.True(t, limited)
		_, err := w.Write(body)
		return err
	}
	first, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	require.Equal(t, "app_tar", first.Kind)
	require.Equal(t, filepath.Join(svc.archiveRoot, first.ID+".opsxbk"), first.Path)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(bind)), first.SHA256)
	for _, body = range [][]byte{volume, []byte("{}"), []byte("-- SQL"), bind[:len(bind)-1], append(bytes.Clone(bind), "warning"...)} {
		_, err := svc.Run(ctx, sch.ID, now)
		require.Error(t, err)
		require.NoError(t, svc.Verify(ctx, first.ID))
	}
	entries, err := os.ReadDir(svc.archiveRoot)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	body = bind
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Minute)))
	require.NoFileExists(t, first.Path)
	backups, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, backups, 1)
	last := backups[0]
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	svc.resolve, svc.dump = nil, nil
	require.NoError(t, svc.Verify(ctx, last.ID))
	otherPath := filepath.Join(svc.archiveRoot, last.ID+".sql")
	require.NoError(t, os.WriteFile(otherPath, bind, 0600))
	for _, change := range []struct{ field, value, original string }{
		{"path", otherPath, last.Path}, {"database_name", apparchive.ScopeVolume, last.Database},
		{"package_id", builtin.MySQLPackageID, last.PackageID},
	} {
		_, err = svc.db.Exec("UPDATE instance_backups SET "+change.field+"=? WHERE id=?", change.value, last.ID)
		require.NoError(t, err)
		require.Error(t, svc.Verify(ctx, last.ID))
		_, err = svc.db.Exec("UPDATE instance_backups SET "+change.field+"=? WHERE id=?", change.original, last.ID)
		require.NoError(t, err)
	}
	last = legacyCopy(t, svc, last)
	bind[3*512] ^= 1
	require.NoError(t, os.WriteFile(last.Path, bind, 0600))
	require.Error(t, svc.Verify(ctx, last.ID))
	bind[len(bind)-1] = 1
	require.NoError(t, os.WriteFile(last.Path, bind, 0600))
	_, err = svc.db.Exec("UPDATE instance_backups SET sha256=? WHERE id=?", fmt.Sprintf("%x", sha256.Sum256(bind)), last.ID)
	require.NoError(t, err)
	require.Error(t, svc.Verify(ctx, last.ID))
}

func TestAppSourceScope(t *testing.T) {
	svc, _ := postgresService(t)
	ctx := t.Context()
	original, err := svc.resolveSource(ctx, "d")
	require.NoError(t, err)
	svc.inspectApp = func(context.Context, Source) (Source, error) { t.Fatal("unexpected probe"); return Source{}, nil }
	for _, kind := range []string{KindPostgresCustom, KindMySQLSQL, KindRedisRDB} {
		src := original
		if kind == KindRedisRDB {
			src.Database = RedisDatabase
		}
		svc.resolve = func(context.Context, string) (Source, error) { return src, nil }
		svc.archiveKind = func(string) (string, error) { return kind, nil }
		got, err := svc.resolveSource(ctx, "d")
		require.NoError(t, err)
		require.Equal(t, src, got)
	}
	src := Source{DeploymentID: "d", NodeID: "n", PackageID: builtin.NginxPackageID, Database: apparchive.ScopeBind, Identity: "ledger"}
	svc.resolve = func(context.Context, string) (Source, error) { return src, nil }
	svc.archiveKind = func(string) (string, error) { return KindAppTar, nil }
	scoped := WithScope(ctx, func(_, node string) bool { return node != "n" })
	_, err = svc.resolveSource(scoped, "d")
	require.ErrorIs(t, err, ErrForbidden)
	svc.inspectApp = nil
	_, err = svc.resolveSource(ctx, "d")
	require.Error(t, err)
}

func TestAppKeepLastGood(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	svc.resolve = func(context.Context, string) (Source, error) {
		return Source{DeploymentID: "d", NodeID: "n", PackageID: builtin.NginxPackageID, Database: apparchive.ScopeBind, Identity: "identity"}, nil
	}
	svc.inspectApp = func(_ context.Context, src Source) (Source, error) { src.AppFingerprint = "pinned"; return src, nil }
	svc.archiveKind = func(string) (string, error) { return KindAppTar, nil }
	sch.Keep = 1
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
		_, err := w.Write(appTar(t, apparchive.ScopeBind))
		return err
	}
	now := time.Now()
	first, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
		chunk := make([]byte, 1<<20)
		for written := 0; written < apparchive.MaxArchiveBytes; written += len(chunk) {
			_, err := w.Write(chunk)
			require.NoError(t, err)
		}
		n, err := w.Write([]byte("overflow"))
		require.Error(t, err)
		require.Zero(t, n)
		return err
	}
	_, err = svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.Error(t, err)
	require.NoError(t, svc.Verify(ctx, first.ID))
	entries, err := os.ReadDir(svc.archiveRoot)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, first.ID, list[0].ID)
}

func TestAppRestoreTarget(t *testing.T) {
	for _, tc := range []struct{ scope, target, volume string }{
		{apparchive.ScopeBind, "a", ""},
		{apparchive.ScopeVolume, "demo-a", "opsx-app-restore-demo-a"},
		{apparchive.ScopeBind, "a1234567890123456789012345678901", ""},
	} {
		dir, vol, err := AppRestoreTarget(tc.scope, tc.target)
		require.NoError(t, err)
		require.Equal(t, "/var/lib/opsx-app-restores/"+tc.target, dir)
		require.Equal(t, tc.volume, vol)
	}
	for _, target := range []string{"", "../demo-a", "a/b", "A", "1a", " a", "a\n", "a_b", "a12345678901234567890123456789012"} {
		_, _, err := AppRestoreTarget(apparchive.ScopeBind, target)
		require.Error(t, err)
	}
	_, _, err := AppRestoreTarget("unknown", "demo-a")
	require.Error(t, err)
}

func TestAppProtectionAndRetention(t *testing.T) {
	ctx := t.Context()
	svc, b := restoreFixtureFor(t, KindAppTar)
	for _, target := range []string{"copy-a", "copy-b"} {
		if target == "copy-b" {
			require.NoError(t, svc.DeleteSchedule(ctx, b.ScheduleID))
		}
		approveRestore(t, svc, target, RestorePayload(b, target), time.Now())
		var taskID string
		svc.restoreApp = func(work context.Context, src Source, selected Backup, name string, r io.Reader) error {
			require.Equal(t, b.ID, selected.ID)
			require.Equal(t, target, name)
			require.Equal(t, "mount", src.AppFingerprint)
			tasks, err := svc.st.ActiveTasksByNode(work, "n")
			require.NoError(t, err)
			require.Len(t, tasks, 1)
			taskID = tasks[0].ID
			require.ErrorIs(t, svc.RestoreTo(work, b.ID, name, target, "actor"), store.ErrTaskLocked)
			return apparchive.Check(work, "nginx_volume", r)
		}
		require.NoError(t, svc.RestoreTo(ctx, b.ID, target, target, "actor"))
		require.NotEmpty(t, taskID)
		logs, err := audit.ListAction(ctx, svc.st, "instance.restore", time.Time{})
		require.NoError(t, err)
		var protection string
		for _, log := range logs {
			if log.Result != "success" {
				continue
			}
			var params map[string]string
			require.NoError(t, json.Unmarshal([]byte(log.Params), &params))
			if params["task_id"] == taskID {
				require.Equal(t, target, params["target_copy"])
				require.Equal(t, "opsx-app-restore-"+target, params["volume"])
				require.Equal(t, b.ID, params["backup_id"])
				protection = params["protection_backup_id"]
			}
		}
		require.NotEmpty(t, protection)
		require.NotEqual(t, b.ID, protection)
	}
	rows, err := svc.List(ctx, b.ScheduleID)
	require.NoError(t, err)
	require.Len(t, rows, 3)
	for _, row := range rows {
		require.NoError(t, svc.Verify(ctx, row.ID))
	}
}

func TestAppRestoreGates(t *testing.T) {
	for _, phase := range []string{"freeze", "window", "audit", "short", "changed", "interrupted"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			svc, b := restoreFixtureFor(t, KindAppTar)
			approveRestore(t, svc, "ok", RestorePayload(b, "demo"), time.Now())
			switch phase {
			case "freeze":
				require.NoError(t, svc.st.PutSetting(ctx, "change_freeze", `{"frozen":true,"reason":"维护冻结"}`))
			case "window":
				dump := svc.dump
				svc.dump = func(work context.Context, src Source, out io.Writer) error {
					require.NoError(t, svc.st.PutSetting(work, "change_window", `{"enabled":true,"start":"00:00","end":"00:00"}`))
					return dump(work, src, out)
				}
			case "audit":
				_, err := svc.db.Exec(`CREATE TRIGGER stop BEFORE INSERT ON audit_logs WHEN NEW.action='instance.restore.create'
					BEGIN SELECT RAISE(FAIL, 'audit write'); END`)
				require.NoError(t, err)
			default:
				svc.restoreApp = func(_ context.Context, _ Source, _ Backup, _ string, r io.Reader) error {
					if phase == "interrupted" {
						return fmt.Errorf("private-file: raw stderr")
					}
					if phase == "short" {
						r = io.LimitReader(r, b.SizeBytes-1)
					} else {
						body := appTar(t, b.Database)
						body[1536] ^= 1
						require.NoError(t, os.WriteFile(b.Path, body, 0600))
					}
					_, err := io.Copy(io.Discard, r)
					return err
				}
			}
			err := svc.RestoreTo(ctx, b.ID, "demo", "ok", "actor")
			require.Error(t, err)
			switch phase {
			case "freeze", "window":
				rec, e := svc.st.GetApproval(ctx, "ok")
				require.NoError(t, e)
				require.Equal(t, "approved", rec.Status)
				require.ErrorContains(t, err, map[string]string{"freeze": "维护冻结", "window": "变更窗口"}[phase])
			case "audit":
				require.ErrorContains(t, err, "audit write")
			default:
				require.ErrorContains(t, err, "opsx-app-restore-demo")
				require.NotContains(t, err.Error(), "已完成")
				require.NotContains(t, err.Error(), "private-file")
				require.ErrorIs(t, svc.RestoreTo(ctx, b.ID, "demo", "ok", "actor"), ErrRestoreApproval)
			}
			logs, e := audit.ListAction(ctx, svc.st, "instance.restore", time.Time{})
			require.NoError(t, e)
			require.NotEmpty(t, logs)
			if phase == "freeze" || phase == "window" {
				require.Len(t, logs, 1)
				requireRestoreTaskAudit(t, svc, b, logs[0].Params, store.TaskStatusFailed)
			}
			for _, log := range logs {
				require.Equal(t, "failed", log.Result)
				require.NotContains(t, log.Params, "private-file")
				require.NotContains(t, log.Params, "raw stderr")
			}
		})
	}
}

func TestAppArchiveDiagnostics(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct{ phase, want string }{{"corrupt", "应用归档"}, {"missing", "应用归档"}, {"permission", "权限"}, {"full", "空间"}, {"remote", "SSH"}} {
		t.Run(tc.phase, func(t *testing.T) {
			svc, b := restoreFixtureFor(t, KindAppTar)
			approveRestore(t, svc, "ok", RestorePayload(b, "demo"), time.Now())
			check := func(err error) {
				require.ErrorContains(t, err, tc.want)
				for _, part := range []string{"数据库", "openat", "private-file", ".tar", "raw stderr", "permission denied"} {
					require.NotContains(t, err.Error(), part)
				}
			}
			switch tc.phase {
			case "corrupt", "missing":
				if tc.phase == "corrupt" {
					require.NoError(t, os.Truncate(b.Path, 128))
				} else {
					require.NoError(t, os.Remove(b.Path))
				}
				check(svc.Verify(ctx, b.ID))
			default:
				svc.dump = func(context.Context, Source, io.Writer) error {
					if tc.phase == "remote" {
						return fmt.Errorf("private-file: raw stderr")
					}
					code := syscall.EACCES
					if tc.phase == "full" {
						code = syscall.ENOSPC
					}
					return &os.PathError{Op: "openat", Path: "private-file.tar.part", Err: code}
				}
				_, err := svc.Run(ctx, b.ScheduleID, time.Now())
				check(err)
				check(svc.RunDue(ctx, time.Now().Add(time.Hour)))
			}
			err := svc.RestoreTo(ctx, b.ID, "demo", "ok", "actor")
			check(err)
			rec, err := svc.st.GetApproval(ctx, "ok")
			require.NoError(t, err)
			require.Equal(t, "approved", rec.Status)
			for _, action := range []string{"instance.restore", "instancebackup.scheduled"} {
				logs, err := audit.ListAction(ctx, svc.st, action, time.Time{})
				require.NoError(t, err)
				for _, log := range logs {
					require.NotContains(t, log.Params, "private-file")
					require.NotContains(t, log.Params, ".tar")
					require.NotContains(t, log.Params, "raw stderr")
				}
			}
		})
	}
}

func TestAppProbeLeadership(t *testing.T) {
	for _, mode := range []string{"standby", "reelected"} {
		t.Run(mode, func(t *testing.T) {
			svc, b := restoreFixtureFor(t, KindAppTar)
			ctx := t.Context()
			term, demote := context.WithCancel(ctx)
			defer demote()
			svc.leaderContext = func() context.Context { return term }
			if mode == "standby" {
				term = nil
			}
			inspect := svc.inspectApp
			svc.inspectApp = func(probe context.Context, src Source) (Source, error) {
				if mode == "standby" {
					t.Fatal("standby attempted SSH probe")
				}
				demote()
				term = ctx
				return inspect(probe, src)
			}
			_, err := svc.Run(ctx, b.ScheduleID, time.Now())
			require.ErrorIs(t, err, context.Canceled)
			require.NoError(t, svc.Verify(ctx, b.ID))
		})
	}
}

func TestAppProtectionSkipsPruning(t *testing.T) {
	testProtectionSkipsPruning(t, KindAppTar)
}

func testProtectionSkipsPruning(t *testing.T, kind string) {
	t.Helper()
	svc, selected := restoreFixtureFor(t, kind)
	ctx := t.Context()
	sch, err := svc.GetSchedule(ctx, selected.ScheduleID)
	require.NoError(t, err)
	require.Equal(t, 1, sch.Keep)
	src, err := svc.resolveSchedule(ctx, sch)
	require.NoError(t, err)
	ids := []string{selected.ID}
	require.NoError(t, svc.withInstanceTask(ctx, src, func(work context.Context) error {
		for range 2 {
			b, err := svc.runLocked(work, sch, src, time.Now(), selected.ID)
			if err != nil {
				return err
			}
			ids = append(ids, b.ID)
		}
		return nil
	}))
	for _, id := range ids {
		require.NoError(t, svc.Verify(ctx, id))
	}
	next, err := svc.Run(ctx, sch.ID, time.Now())
	require.NoError(t, err)
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, next.ID, list[0].ID)
}
