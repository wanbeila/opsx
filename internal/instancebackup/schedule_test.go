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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestRunKeepsNamedCopies(t *testing.T) {
	svc, dir := testService(t, pkgWithHook(), func(n int, dest string) error {
		return os.WriteFile(dest, []byte("backup-body-"+string(rune('a'+n))), 0o644)
	})
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 2,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))

	var kept []Backup
	for i := 0; i < 3; i++ {
		b, err := svc.Run(context.Background(), "s1", time.Unix(int64(1_700_000_000+i), 0))
		require.NoError(t, err)
		data, err := os.ReadFile(b.Path)
		require.NoError(t, err)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), b.SHA256)
		kept = append(kept, b)
	}
	list, err := svc.List(context.Background(), "s1")
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, kept[1].ID, list[0].ID)
	require.Equal(t, kept[2].ID, list[1].ID)
	_, err = os.Stat(kept[0].Path)
	require.True(t, os.IsNotExist(err))
}

func TestFailedBackupKeepsPrevious(t *testing.T) {
	full := []byte("good-content-ok")
	sum := sha256.Sum256(full)
	declared := hex.EncodeToString(sum[:])
	svc, dir := testServiceDeclared(t, pkgWithHook(), func(n int, dest string) (string, error) {
		if err := os.WriteFile(dest, full, 0o644); err != nil {
			return "", err
		}
		if n == 2 {
			if err := os.Truncate(dest, 2); err != nil {
				return "", err
			}
		}
		return declared, nil
	})
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 2,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))
	first, err := svc.Run(context.Background(), "s1", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	_, err = svc.Run(context.Background(), "s1", time.Unix(1_700_000_001, 0))
	require.Error(t, err)
	_, statErr := os.Stat(first.Path)
	require.NoError(t, statErr)
	list, err := svc.List(context.Background(), "s1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, first.ID, list[0].ID)
}

func TestSameDiskNeedsAck(t *testing.T) {
	svc, dir := testService(t, pkgWithHook(), func(int, string) error { return nil })
	svc.sameDisk = func(string) bool { return true }
	err := svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1,
		Dest: Dest{Kind: "local", Path: dir},
	}, false)
	require.EqualError(t, err, "备份位置与业务数据同盘，需要确认")
	_, err = svc.load(context.Background(), "s1")
	require.Error(t, err)

	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))
	_, err = svc.load(context.Background(), "s1")
	require.NoError(t, err)
}

func TestNothingToBackup(t *testing.T) {
	pkg, err := pkgformat.ParsePackage([]byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: app, version: 1.0.0, revision: 1 }\n"))
	require.NoError(t, err)
	svc, dir := testService(t, pkg, func(int, string) error { return nil })
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1,
		Dest: Dest{Kind: "local", Path: dir},
	}, true))
	_, err = svc.Run(context.Background(), "s1", time.Unix(1_700_000_000, 0))
	require.EqualError(t, err, "这个实例没有可备份的内容")
}

func pkgWithHook() *pkgformat.Package {
	pkg, err := pkgformat.ParsePackage([]byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: db, version: 1.0.0, revision: 1 }\nhooks:\n  backup: { builtin: postgres.dump }\n"))
	if err != nil {
		panic(err)
	}
	return pkg
}

func testService(t *testing.T, pkg *pkgformat.Package, write func(n int, dest string) error) (*Service, string) {
	t.Helper()
	n := 0
	return testServiceDeclared(t, pkg, func(call int, dest string) (string, error) {
		n = call
		if err := write(n, dest); err != nil {
			return "", err
		}
		data, err := os.ReadFile(dest)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	})
}

func testServiceDeclared(t *testing.T, pkg *pkgformat.Package, write func(n int, dest string) (string, error)) (*Service, string) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	dir := t.TempDir()
	n := 0
	svc := New(st, Options{
		Package: func(string) (*pkgformat.Package, error) { return pkg, nil },
		Write: func(dest string) (string, error) {
			n++
			return write(n, dest)
		},
	})
	return svc, dir
}

func TestBackupStorageRoundTrip(t *testing.T) {
	svc, _ := testService(t, pkgWithHook(), nil)
	ctx := t.Context()
	native := strings.Repeat("a", 64)
	for _, kind := range []string{KindPostgresCustom, KindMySQLSQL, KindRedisRDB, KindAppTar} {
		_, err := svc.db.Exec(`INSERT INTO instance_backups (id,schedule_id,path,sha256,created_at,kind,size_bytes)
			VALUES (?, 'old', 'sample', ?, 123, ?, 5000000000)`, kind, native, kind)
		require.NoError(t, err)
		old, err := svc.GetBackup(ctx, kind)
		require.NoError(t, err)
		require.Equal(t, "plain_v0", old.StorageFormat)
		size, digest, err := old.storageStats()
		require.NoError(t, err)
		require.Equal(t, int64(5000000000), size)
		require.Equal(t, native, digest)
	}

	b := Backup{
		ID: "b", ScheduleID: "s", Kind: KindMySQLSQL, Path: "sample.opsxbk", CreatedAt: time.UnixMilli(123).UTC(),
		SHA256: native, SizeBytes: 8000000000, StorageFormat: "sealed_v1",
		StoredBytes: 5000000000, StoredSHA256: strings.Repeat("b", 64), wrappedKeyset: "d3JhcHBlZA==",
	}
	require.NoError(t, svc.insertBackup(ctx, b))
	list, err := svc.List(ctx, b.ScheduleID)
	require.NoError(t, err)
	require.Equal(t, []Backup{b}, list)
	got, err := svc.GetBackup(ctx, b.ID)
	require.NoError(t, err)
	require.True(t, got == b)
	size, digest, err := got.storageStats()
	require.NoError(t, err)
	require.Equal(t, b.StoredBytes, size)
	require.Equal(t, b.StoredSHA256, digest)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(data), b.wrappedKeyset)
	require.NotContains(t, RestorePayload(got, "copy"), b.wrappedKeyset)

	for name, corrupt := range map[string]func(*Backup){
		"empty":            func(b *Backup) { b.StorageFormat = "" },
		"unknown":          func(b *Backup) { b.StorageFormat = "future" },
		"downgrade":        func(b *Backup) { b.StorageFormat = "plain_v0" },
		"no key":           func(b *Backup) { b.wrappedKeyset = "" },
		"no size":          func(b *Backup) { b.StoredBytes = 0 },
		"no digest":        func(b *Backup) { b.StoredSHA256 = "" },
		"bad digest":       func(b *Backup) { b.StoredSHA256 = strings.Repeat("z", 64) },
		"no native size":   func(b *Backup) { b.SizeBytes = 0 },
		"no native digest": func(b *Backup) { b.SHA256 = "" },
		"metadata":         func(b *Backup) { b.Kind = KindMetadata },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			bad.ID = name
			corrupt(&bad)
			_, _, err := bad.storageStats()
			require.Error(t, err)
			require.Error(t, svc.insertBackup(ctx, bad))
		})
	}
	_, err = svc.db.Exec("UPDATE instance_backups SET wrapped_keyset='' WHERE id=?", b.ID)
	require.NoError(t, err)
	_, err = svc.GetBackup(ctx, b.ID)
	require.Error(t, err)
	_, err = svc.db.Exec("UPDATE instance_backups SET storage_format='future' WHERE id=?", b.ID)
	require.NoError(t, err)
	_, err = svc.GetBackup(ctx, b.ID)
	require.Error(t, err)
	// Unknown records remain visible without hiding the other recovery points.
	all, err := svc.ListAll(ctx, "")
	require.NoError(t, err)
	require.Len(t, all, 5)
	b.StorageFormat, b.wrappedKeyset = "future", ""
	require.Contains(t, all, b)
}

func TestBackupSourceIdentitySurvivesScheduleDeletion(t *testing.T) {
	svc, _ := testService(t, pkgWithHook(), nil)
	ctx := t.Context()
	require.NoError(t, svc.insertBackup(ctx, Backup{ID: "saved", ScheduleID: "removed", Kind: KindPostgresCustom, SourceIdentity: "pinned", StorageFormat: StoragePlainV0}))
	b, err := svc.GetBackup(ctx, "saved")
	require.NoError(t, err)
	require.Equal(t, "pinned", b.SourceIdentity)
}

const testDump = "PGDMP\x01\x0f\x00\x04\x08\x01\x00payload"

func postgresService(t *testing.T) (*Service, Schedule) {
	t.Helper()
	svc, dir := testService(t, pkgWithHook(), nil)
	svc = New(svc.st, Options{
		MasterKey:   &seal.Key{1},
		ArchiveRoot: filepath.Join(dir, PostgresDestination),
		Resolve: func(context.Context, string) (Source, error) {
			return Source{DeploymentID: "d", NodeID: "n", PackageID: "pg", Database: "app", Identity: "identity"}, nil
		},
		CheckDump: func(_ context.Context, src Source, in io.Reader) error {
			require.Equal(t, "identity", src.Identity)
			body, err := io.ReadAll(in)
			if err != nil {
				return err
			}
			if string(body) != testDump {
				return io.ErrUnexpectedEOF
			}
			return nil
		},
		Dump: func(_ context.Context, _ Source, w io.Writer) error {
			_, err := io.WriteString(w, testDump)
			return err
		},
	})
	sch := Schedule{ID: "s1", Deployment: "d", Every: time.Minute, Keep: 1, Dest: Dest{Kind: "local", Path: PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(t.Context(), sch, true))
	return svc, sch
}

func TestInterruptedDumpKeepsLastGood(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	now := time.Now()
	first, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	b, err := svc.GetBackup(ctx, first.ID)
	require.NoError(t, err)
	require.Equal(t, KindPostgresCustom, b.Kind)
	require.Equal(t, []string{"d", "n", "pg", "app", "identity", "local"}, []string{b.DeploymentID, b.NodeID, b.PackageID, b.Database, b.SourceIdentity, b.DestKind})
	require.Equal(t, int64(len(testDump)), b.SizeBytes)
	sum := sha256.Sum256([]byte(testDump))
	require.Equal(t, hex.EncodeToString(sum[:]), b.SHA256)
	require.Equal(t, svc.archiveRoot, filepath.Dir(b.Path))
	for path, mode := range map[string]os.FileMode{svc.archiveRoot: 0700, b.Path: 0600} {
		fi, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, mode, fi.Mode().Perm())
	}
	require.NoError(t, svc.Verify(ctx, b.ID))
	require.ErrorContains(t, svc.Restore(ctx, b.ID, "approval", "admin"), "未配置")
	for name, body := range map[string]string{
		"empty":                  "",
		"invalid":                "warning" + testDump,
		"partial":                "PGDMP",
		"truncated-after-header": testDump[:12],
		"warning-in-payload":     testDump[:13] + "warning" + testDump[13:],
		"interrupted":            testDump,
		"corrupt":                testDump,
		"insert":                 testDump,
	} {
		t.Run(name, func(t *testing.T) {
			svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
				_, err := io.WriteString(w, body)
				require.NoError(t, err)
				switch name {
				case "interrupted":
					return io.ErrUnexpectedEOF
				case "corrupt":
					files, err := os.ReadDir(svc.archiveRoot)
					require.NoError(t, err)
					for _, f := range files {
						if f.Name() != filepath.Base(first.Path) {
							return os.WriteFile(filepath.Join(svc.archiveRoot, f.Name()), []byte(testDump+"bad"), 0600)
						}
					}
					t.Fatal("partial file missing")
				case "insert":
					_, err = svc.db.Exec("CREATE TRIGGER fail BEFORE INSERT ON instance_backups BEGIN SELECT RAISE(FAIL,'failed'); END")
					require.NoError(t, err)
				}
				return nil
			}
			_, err = svc.Run(ctx, sch.ID, now.Add(time.Minute))
			require.Error(t, err)
			if name == "insert" {
				_, err = svc.db.Exec("DROP TRIGGER fail")
				require.NoError(t, err)
			}
			remaining, err := svc.List(ctx, sch.ID)
			require.NoError(t, err)
			require.Equal(t, []Backup{b}, remaining)
			files, err := os.ReadDir(svc.archiveRoot)
			require.NoError(t, err)
			require.Len(t, files, 1)
			data, err := os.ReadFile(b.Path)
			require.NoError(t, err)
			stored := sha256.Sum256(data)
			require.Equal(t, b.StoredSHA256, hex.EncodeToString(stored[:]))
		})
	}
}

func TestPostgresDestination(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	for _, id := range []string{"../target", "a/b", "a\\b", ".."} {
		bad := sch
		bad.ID = id
		require.Error(t, svc.SaveSchedule(ctx, bad, true))
	}
	for _, dest := range []Dest{{Path: "../outside"}, {Path: t.TempDir()}, {Kind: "s3", Path: "a", Endpoint: "https://example.invalid"}, {Path: PostgresDestination, Endpoint: "outside"}} {
		bad := sch
		bad.Dest = dest
		require.Error(t, svc.SaveSchedule(ctx, bad, true))
	}
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, svc.archiveRoot))
	_, err := svc.Run(ctx, sch.ID, time.Now())
	require.Error(t, err)
	require.NoDirExists(t, filepath.Join(outside, "instance-backups"))
	files, err := os.ReadDir(outside)
	require.NoError(t, err)
	require.Empty(t, files)
}

func TestPostgresRejectsForgedArchivePath(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	now := time.Now()
	b, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	other := filepath.Join(t.TempDir(), filepath.Base(b.Path))
	require.NoError(t, os.WriteFile(other, []byte(testDump), 0600))
	_, err = svc.db.Exec("UPDATE instance_backups SET path=? WHERE id=?", other, b.ID)
	require.NoError(t, err)
	require.Error(t, svc.Verify(ctx, b.ID))
	_, err = svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.Error(t, err)
	require.FileExists(t, other)
	require.FileExists(t, b.Path)
}

func TestInterruptedDumpRequiresFullCheck(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	svc.checkDump = nil
	_, err := svc.Run(ctx, sch.ID, time.Now())
	require.Error(t, err)
	svc.checkDump = func(context.Context, Source, io.Reader) error { return nil }
	_, err = svc.Run(ctx, sch.ID, time.Now())
	require.Error(t, err)
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestManualAndScheduledShareLock(t *testing.T) {
	svc, sch := postgresService(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var active, peak atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	dump := svc.dump
	svc.dump = func(ctx context.Context, src Source, out io.Writer) error {
		n := active.Add(1)
		defer active.Add(-1)
		peak.Store(n)
		if n == 1 {
			close(entered)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
			}
		}
		return dump(ctx, src, out)
	}
	now := time.Now()
	done := make(chan error, 1)
	go func() { _, err := svc.Run(ctx, sch.ID, now); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("manual backup did not start: %v", err)
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	err := svc.RunDue(ctx, now)
	close(release)
	require.NoError(t, <-done)
	require.EqualValues(t, 1, peak.Load())
	require.ErrorIs(t, err, store.ErrTaskLocked)
	require.NoError(t, svc.RunDue(ctx, now))
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestVerifyFailurePreservesPrevious(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	now := time.Now()
	previous, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	svc.checkDump = func(context.Context, Source, io.Reader) error { return io.ErrUnexpectedEOF }
	_, verifyErr := svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.ErrorIs(t, verifyErr, io.ErrUnexpectedEOF)
	require.FileExists(t, previous.Path)
	require.NoError(t, svc.Verify(ctx, previous.ID))
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestScheduledFailureAuditedAndContinues(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	sch.ID = "s2"
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	_, err := svc.db.Exec("UPDATE backup_schedules SET source_identity='changed' WHERE id='s1'")
	require.NoError(t, err)
	now := time.Now()
	err = svc.RunDue(ctx, now)
	require.ErrorContains(t, err, "s1")
	require.ErrorContains(t, err, "node n")
	bs, err := svc.List(ctx, "s2")
	require.NoError(t, err)
	require.Len(t, bs, 1)
	logs, err := audit.ListAction(ctx, svc.st, "instancebackup.scheduled", time.Time{})
	require.NoError(t, err)
	require.Len(t, logs, 2)
	require.Equal(t, "s1", logs[0].TargetID)
	require.Contains(t, logs[0].Params, `"node_id":"n"`)
	require.Contains(t, logs[0].Params, "来源")
	require.Equal(t, "failed", logs[0].Result)
	require.Equal(t, "success", logs[1].Result)
	require.Contains(t, logs[1].Params, bs[0].ID)
	require.NoError(t, audit.VerifyChain(ctx, svc.st))
}

func TestPruneFailureKeepsRecord(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	now := time.Now()
	old, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	require.NoError(t, os.Remove(old.Path))
	require.NoError(t, os.Mkdir(old.Path, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(old.Path, "obstruction"), []byte("not empty"), 0600))
	_, err = svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.Error(t, err)
	_, err = svc.GetBackup(ctx, old.ID)
	require.NoError(t, err)
}

func TestScheduledAndPruneMatchOriginalSourceAndFormat(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	now := time.Now()
	first, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	_, err = svc.db.Exec("UPDATE instance_backups SET source_identity='previous' WHERE id=?", first.ID)
	require.NoError(t, err)
	metadata := first
	metadata.StorageFormat, metadata.StoredBytes, metadata.StoredSHA256, metadata.wrappedKeyset = StoragePlainV0, 0, "", ""
	metadata.ID, metadata.Kind, metadata.Path = "metadata", KindMetadata, filepath.Join(t.TempDir(), "old.json")
	require.NoError(t, os.WriteFile(metadata.Path, []byte("{}"), 0600))
	require.NoError(t, svc.insertBackup(ctx, metadata))
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Second)))
	backups, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, backups, 3)
	require.NoError(t, svc.RunDue(ctx, now.Add(2*time.Second)))
	unchanged, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Equal(t, backups, unchanged)
	require.FileExists(t, first.Path)
	require.FileExists(t, metadata.Path)
}

func TestPruneRetriesRecordAfterDeleteFailure(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	now := time.Now()
	old, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	_, err = svc.db.Exec("CREATE TRIGGER fail_cleanup BEFORE DELETE ON instance_backups BEGIN SELECT RAISE(FAIL,'cannot delete record'); END")
	require.NoError(t, err)
	_, err = svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.ErrorContains(t, err, "cannot delete record")
	require.NoFileExists(t, old.Path)
	_, err = svc.GetBackup(ctx, old.ID)
	require.NoError(t, err)
	_, err = svc.db.Exec("DROP TRIGGER fail_cleanup")
	require.NoError(t, err)
	next, err := svc.Run(ctx, sch.ID, now.Add(2*time.Minute))
	require.NoError(t, err)
	backups, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, backups, 1)
	require.Equal(t, next.ID, backups[0].ID)
	require.FileExists(t, next.Path)
	files, err := os.ReadDir(svc.archiveRoot)
	require.NoError(t, err)
	require.Len(t, files, 1)
}

func TestPruneCompletesRecordAfterCancellation(t *testing.T) {
	svc, sch := postgresService(t)
	old, err := svc.Run(t.Context(), sch.ID, time.Now())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	require.NoError(t, os.Remove(old.Path))
	cancel()
	require.NoError(t, svc.finishPrune(ctx, old.ID))
	_, err = svc.GetBackup(t.Context(), old.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestPruneMissingOnNewLeaderKeepsRecord(t *testing.T) {
	svc, sch := postgresService(t)
	ctx := t.Context()
	now := time.Now()
	old, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)

	// Same path on a different leader, with the same metadata store but
	// a fresh local filesystem. The original dump still exists elsewhere.
	previousRoot := svc.archiveRoot + "-previous"
	require.NoError(t, os.Rename(svc.archiveRoot, previousRoot))
	next, err := svc.Run(ctx, sch.ID, now.Add(time.Minute))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.FileExists(t, next.Path)
	require.FileExists(t, filepath.Join(previousRoot, filepath.Base(old.Path)))
	_, err = svc.GetBackup(ctx, old.ID)
	require.NoError(t, err)
}

func TestScheduledBackupDeadline(t *testing.T) {
	svc, _ := postgresService(t)
	dump := svc.dump
	svc.dump = func(ctx context.Context, src Source, out io.Writer) error {
		deadline, ok := ctx.Deadline()
		require.True(t, ok, "a blocked dump needs a deadline")
		require.WithinDuration(t, time.Now().Add(time.Hour), deadline, 5*time.Second)
		return dump(ctx, src, out)
	}
	require.NoError(t, svc.RunDue(t.Context(), time.Now()))
}

func TestScheduledTimeoutCleansUpAndContinues(t *testing.T) {
	svc, sch := postgresService(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	now := time.Now()
	previous, err := svc.Run(ctx, sch.ID, now.Add(-time.Hour))
	require.NoError(t, err)
	sch.ID = "s2"
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	svc.dueTimeout = 200 * time.Millisecond
	dump := svc.dump
	svc.dump = func(work context.Context, src Source, out io.Writer) error {
		svc.dump = dump
		_, err := io.WriteString(out, "partial")
		require.NoError(t, err)
		<-work.Done()
		return work.Err()
	}
	err = svc.RunDue(ctx, now)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, ctx.Err())
	require.NoError(t, svc.Verify(ctx, previous.ID))
	rows, err := svc.List(ctx, "s2")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	files, err := os.ReadDir(svc.archiveRoot)
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.NoError(t, svc.Verify(ctx, rows[0].ID))
	tasks, err := svc.st.ActiveTasksByNode(ctx, "n")
	require.NoError(t, err)
	require.Empty(t, tasks)
	logs, err := audit.ListAction(ctx, svc.st, "instancebackup.scheduled", time.Time{})
	require.NoError(t, err)
	require.Len(t, logs, 2)
	require.Equal(t, "s1", logs[0].TargetID)
	require.Equal(t, "failed", logs[0].Result)
	require.Contains(t, logs[0].Params, context.DeadlineExceeded.Error())
	require.Equal(t, "s2", logs[1].TargetID)
	require.Equal(t, "success", logs[1].Result)
	require.NoError(t, audit.VerifyChain(ctx, svc.st))
}

func TestArchiveKindIsolation(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	now := time.Now().Truncate(time.Millisecond)
	pg, err := svc.Run(ctx, sch.ID, now)
	require.NoError(t, err)
	metadata := pg
	metadata.StorageFormat, metadata.StoredBytes, metadata.StoredSHA256, metadata.wrappedKeyset = StoragePlainV0, 0, "", ""
	metadata.ID, metadata.Kind, metadata.Path = "legacy", KindMetadata, filepath.Join(t.TempDir(), "metadata")
	require.NoError(t, os.WriteFile(metadata.Path, []byte("{}"), 0600))
	require.NoError(t, svc.insertBackup(ctx, metadata))
	previous := metadata
	previous.ID, previous.Kind, previous.Path, previous.SourceIdentity = "previous", KindMySQLSQL, filepath.Join(t.TempDir(), "previous.sql"), "previous"
	require.NoError(t, os.WriteFile(previous.Path, []byte("previous"), 0600))
	require.NoError(t, svc.insertBackup(ctx, previous))
	// Change only the binding, keeping the entire pinned source identical.
	svc.archiveKind = func(id string) (string, error) {
		require.Equal(t, pg.PackageID, id)
		return KindMySQLSQL, nil
	}
	const dump = "-- begin\nbody\n-- end\n"
	svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
		_, err := io.WriteString(w, dump)
		return err
	}
	svc.checkDump = func(_ context.Context, src Source, r io.Reader) error {
		require.Equal(t, pg.PackageID, src.PackageID)
		body, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if string(body) != dump {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Second)))
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 4)
	first := list[3]
	require.Equal(t, KindMySQLSQL, first.Kind)
	require.Equal(t, ".opsxbk", filepath.Ext(first.Path))
	require.NoError(t, svc.Verify(ctx, first.ID))
	require.NoError(t, svc.Verify(ctx, pg.ID))
	require.NoError(t, svc.RunDue(ctx, now.Add(2*time.Second)))
	require.FileExists(t, first.Path)
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Minute+time.Second)))
	require.NoFileExists(t, first.Path)
	list, err = svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, 4)
	for _, saved := range []Backup{metadata, previous, pg} {
		require.FileExists(t, saved.Path)
		require.Contains(t, list, saved)
	}

	// A valid checksum alone cannot establish the format. The checker
	// must also read every byte, including the trailer.
	last := legacyCopy(t, svc, list[3])
	bad := []byte("-- begin\nbody\n-- bad\n")
	require.NoError(t, os.WriteFile(last.Path, bad, 0600))
	hash := sha256.Sum256(bad)
	_, err = svc.db.Exec("UPDATE instance_backups SET sha256=? WHERE id=?", hex.EncodeToString(hash[:]), last.ID)
	require.NoError(t, err)
	require.ErrorIs(t, svc.Verify(ctx, last.ID), io.ErrUnexpectedEOF)
	svc.checkDump = func(context.Context, Source, io.Reader) error { return nil }
	require.Error(t, svc.Verify(ctx, last.ID))
	_, err = svc.Run(ctx, sch.ID, now.Add(2*time.Minute))
	require.Error(t, err)
	require.FileExists(t, last.Path)
	svc.checkDump = nil
	require.Error(t, svc.Verify(ctx, last.ID))
	_, err = svc.Run(ctx, sch.ID, now.Add(3*time.Minute))
	require.Error(t, err)
	require.FileExists(t, last.Path)
}

func TestArchiveKindIsolationUnknownPackage(t *testing.T) {
	svc, sch := postgresService(t)
	for _, kind := range []string{KindMetadata, "", "unknown"} {
		svc.archiveKind = func(string) (string, error) { return kind, nil }
		require.Error(t, svc.SaveSchedule(t.Context(), sch, true))
		require.Error(t, svc.RunDue(t.Context(), time.Now()))
		_, err := svc.Run(t.Context(), sch.ID, time.Now())
		require.Error(t, err)
	}
	list, err := svc.List(t.Context(), sch.ID)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestArchiveKindIsolationRejectsPostgresExporterForMySQL(t *testing.T) {
	svc, sch := postgresService(t)
	// Switching just the binding must not publish a PostgreSQL dump as SQL,
	// even when the still-configured PostgreSQL validator accepts it.
	svc.archiveKind = func(string) (string, error) { return KindMySQLSQL, nil }
	_, err := svc.Run(t.Context(), sch.ID, time.Now())
	require.Error(t, err)
	list, err := svc.List(t.Context(), sch.ID)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestRedisArchiveIsolation(t *testing.T) {
	ctx := t.Context()
	svc, sch := postgresService(t)
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	src := Source{DeploymentID: "d", NodeID: "n", PackageID: "redis", Identity: "identity", Database: "0"}
	svc.resolve = func(context.Context, string) (Source, error) { return src, nil }
	svc.archiveKind = func(string) (string, error) { return KindRedisRDB, nil }
	require.Error(t, svc.SaveSchedule(ctx, sch, true))
	src.Database = RedisDatabase
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))

	now := time.Now().UTC().Truncate(time.Millisecond)
	other := []Backup{
		{ID: "legacy", Kind: KindMetadata, SourceIdentity: src.Identity},
		{ID: "pg", Kind: KindPostgresCustom, SourceIdentity: src.Identity},
		{ID: "mysql", Kind: KindMySQLSQL, SourceIdentity: src.Identity},
		{ID: "previous", Kind: KindRedisRDB, SourceIdentity: "previous"},
	}
	for i := range other {
		b := &other[i]
		b.ScheduleID, b.CreatedAt, b.DestKind, b.StorageFormat = sch.ID, now, "local", StoragePlainV0
		b.DeploymentID, b.NodeID, b.PackageID, b.Database = src.DeploymentID, src.NodeID, src.PackageID, src.Database
		b.Path = filepath.Join(t.TempDir(), b.ID)
		require.NoError(t, os.WriteFile(b.Path, []byte("old"), 0600))
		require.NoError(t, svc.insertBackup(ctx, *b))
	}
	// A mismatched exporter and its matching validator must not publish a PG dump.
	_, err := svc.Run(ctx, sch.ID, now)
	require.Error(t, err)
	body := testRDB
	svc.dump = func(_ context.Context, _ Source, w io.Writer) error {
		_, err := io.WriteString(w, body)
		return err
	}
	svc.checkDump = func(_ context.Context, _ Source, r io.Reader) error { return CheckRedisRDB(r) }
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Second)))
	list, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, len(other)+1)
	first := list[len(other)]
	require.Equal(t, "redis_rdb", first.Kind)
	require.Equal(t, "all", first.Database)
	require.Equal(t, filepath.Join(svc.archiveRoot, first.ID+".opsxbk"), first.Path)
	require.NoError(t, svc.RunDue(ctx, now.Add(2*time.Second)))
	require.FileExists(t, first.Path)

	for _, invalid := range []string{testRDB[:len(testRDB)-1], testRDB + "warning\n"} {
		body = invalid
		_, err = svc.Run(ctx, sch.ID, now.Add(3*time.Second))
		require.Error(t, err)
		require.NoError(t, svc.Verify(ctx, first.ID))
	}
	body = testRDB
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Minute+time.Second)))
	require.NoFileExists(t, first.Path)
	list, err = svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Len(t, list, len(other)+1)
	for _, saved := range other {
		require.Contains(t, list, saved)
		require.FileExists(t, saved.Path)
	}

	last := list[len(other)]
	// Verify must work after plan deletion with no live resolver or source checker.
	require.NoError(t, svc.DeleteSchedule(ctx, sch.ID))
	svc.resolve, svc.checkDump = nil, nil
	require.NoError(t, svc.Verify(ctx, last.ID))
	otherPath := filepath.Join(t.TempDir(), last.ID+".rdb")
	require.NoError(t, os.WriteFile(otherPath, []byte(testRDB), 0600))
	_, err = svc.db.Exec("UPDATE instance_backups SET path=? WHERE id=?", otherPath, last.ID)
	require.NoError(t, err)
	require.Error(t, svc.Verify(ctx, last.ID))
	_, err = svc.db.Exec("UPDATE instance_backups SET path=? WHERE id=?", last.Path, last.ID)
	require.NoError(t, err)
	last = legacyCopy(t, svc, last)
	changed := []byte(testRDB)
	changed[9]++
	require.NoError(t, os.WriteFile(last.Path, changed, 0600))
	require.Error(t, svc.Verify(ctx, last.ID))
	// A matching ledger digest cannot make a malformed RDB valid.
	changed[len(changed)-9] = 0
	require.NoError(t, os.WriteFile(last.Path, changed, 0600))
	hash := sha256.Sum256(changed)
	_, err = svc.db.Exec("UPDATE instance_backups SET sha256=? WHERE id=?", hex.EncodeToString(hash[:]), last.ID)
	require.NoError(t, err)
	require.Error(t, svc.Verify(ctx, last.ID))
}

func TestSealedPublish(t *testing.T) {
	for _, scenario := range []string{"success", "no-key", "full", "collision", "substitute", "insert"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			svc, sch := postgresService(t)
			now := time.Now()
			first, err := svc.Run(ctx, sch.ID, now)
			require.NoError(t, err)
			var foreign string
			switch scenario {
			case "no-key":
				svc.masterKey = nil
				svc.dump = func(context.Context, Source, io.Writer) error { t.Fatal("dump without key"); return nil }
			case "full":
				svc.dump = func(context.Context, Source, io.Writer) error { return syscall.ENOSPC }
			case "insert":
				_, err = svc.db.Exec("CREATE TRIGGER fail BEFORE INSERT ON instance_backups BEGIN SELECT RAISE(FAIL,'failed'); END")
				require.NoError(t, err)
			case "collision", "substitute":
				check := svc.checkDump
				svc.checkDump = func(ctx context.Context, src Source, r io.Reader) error {
					files, err := filepath.Glob(filepath.Join(svc.archiveRoot, "*.part"))
					require.NoError(t, err)
					require.Len(t, files, 1)
					foreign = strings.TrimSuffix(files[0], ".part")
					if scenario == "substitute" {
						foreign = files[0]
						require.NoError(t, os.Remove(foreign))
					}
					require.NoError(t, os.WriteFile(foreign, []byte("foreign"), 0600))
					return check(ctx, src, r)
				}
			}
			next, err := svc.Run(ctx, sch.ID, now.Add(time.Minute))
			if scenario == "success" {
				require.NoError(t, err)
				require.Equal(t, StorageSealedV1, next.StorageFormat)
				require.Equal(t, next.ID+".opsxbk", filepath.Base(next.Path))
				body, err := os.ReadFile(next.Path)
				require.NoError(t, err)
				require.NotContains(t, string(body), testDump)
				require.Equal(t, int64(len(body)), next.StoredBytes)
				sum := sha256.Sum256(body)
				require.Equal(t, hex.EncodeToString(sum[:]), next.StoredSHA256)
				require.NoError(t, svc.Verify(ctx, next.ID))
				return
			}
			require.Error(t, err)
			require.FileExists(t, first.Path)
			kept, err := svc.List(ctx, sch.ID)
			require.NoError(t, err)
			require.Len(t, kept, 1)
			require.Equal(t, first.ID, kept[0].ID)
			files, err := os.ReadDir(svc.archiveRoot)
			require.NoError(t, err)
			if foreign != "" {
				require.Len(t, files, 2)
				body, err := os.ReadFile(foreign)
				require.NoError(t, err)
				require.Equal(t, "foreign", string(body))
			} else {
				require.Len(t, files, 1)
			}
		})
	}
}

func TestSealedPublishDuringInsert(t *testing.T) {
	for _, scenario := range []string{"success", "moved", "truncated protection"} {
		t.Run(scenario, func(t *testing.T) { testSealedPublishDuringInsert(t, scenario) })
	}
}

func testSealedPublishDuringInsert(t *testing.T, scenario string) {
	ctx := t.Context()
	svc, plan := postgresService(t)
	sch, err := svc.GetSchedule(ctx, plan.ID)
	require.NoError(t, err)
	src, err := svc.resolveSchedule(ctx, sch)
	require.NoError(t, err)
	now := time.Now()
	first, err := svc.Run(ctx, sch.ID, now.Add(-sch.Every))
	require.NoError(t, err)
	var protectedID string
	if scenario == "truncated protection" {
		protectedID = first.ID
	}
	svc.db.SetMaxOpenConns(1)
	require.NoError(t, svc.withInstanceTask(ctx, src, func(work context.Context) error {
		// Hold the only connection so the INSERT must wait after publication.
		conn, err := svc.db.Conn(work)
		require.NoError(t, err)
		defer conn.Close()
		waits := svc.db.Stats().WaitCount
		done := make(chan error, 1)
		var next Backup
		go func() {
			var runErr error
			next, runErr = svc.runLocked(work, sch, src, now, protectedID)
			done <- runErr
		}()
		require.Eventually(t, func() bool { return svc.db.Stats().WaitCount > waits }, 3*time.Second, time.Millisecond)
		files, err := os.ReadDir(svc.archiveRoot)
		require.NoError(t, err)
		require.Len(t, files, 2, "only the old and new final names should remain")
		path := filepath.Join(svc.archiveRoot, files[0].Name())
		if path == first.Path {
			path = filepath.Join(svc.archiveRoot, files[1].Name())
		}
		require.Equal(t, ".opsxbk", filepath.Ext(path))
		switch scenario {
		case "moved":
			require.NoError(t, os.Rename(path, path+".moved"))
			require.NoError(t, os.WriteFile(path, []byte("foreign"), 0600))
		case "truncated protection":
			require.NoError(t, os.Truncate(path, 0))
		}
		require.NoError(t, conn.Close())
		err = <-done
		if scenario == "success" {
			return err
		}
		require.ErrorIs(t, err, errArchiveIntegrity)
		require.Equal(t, path, next.Path)
		require.NoError(t, svc.Verify(work, first.ID))
		due, err := svc.due(work, sch, now)
		require.NoError(t, err)
		require.True(t, due)
		if scenario == "moved" {
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, "foreign", string(body))
		}
		return nil
	}))
}

func TestSealedRetention(t *testing.T) {
	for _, kind := range []string{KindPostgresCustom, KindMySQLSQL, KindRedisRDB} {
		t.Run(kind, func(t *testing.T) { testProtectionSkipsPruning(t, kind) })
	}
	for _, scenario := range []string{"replaced", "unknown"} {
		t.Run(scenario, func(t *testing.T) {
			svc, sch := postgresService(t)
			ctx := t.Context()
			now := time.Now()
			first, err := svc.Run(ctx, sch.ID, now)
			require.NoError(t, err)
			if scenario == "replaced" {
				body, err := os.ReadFile(first.Path)
				require.NoError(t, err)
				body[0] ^= 1
				require.NoError(t, os.WriteFile(first.Path, body, 0600))
			} else {
				_, err := svc.db.Exec("UPDATE instance_backups SET storage_format='unknown' WHERE id=?", first.ID)
				require.NoError(t, err)
			}
			next, err := svc.Run(ctx, sch.ID, now.Add(time.Minute))
			require.Error(t, err)
			require.NoError(t, svc.Verify(ctx, next.ID))
			require.FileExists(t, first.Path)
			kept, err := svc.List(ctx, sch.ID)
			require.NoError(t, err)
			require.Len(t, kept, 2)
		})
	}
}

// Recreate a pre-upgrade file and row without a production plaintext writer.
func legacyCopy(t *testing.T, svc *Service, b Backup) Backup {
	t.Helper()
	ctx := t.Context()
	f, err := os.Open(b.Path)
	require.NoError(t, err)
	var data bytes.Buffer
	require.NoError(t, svc.consumeArchive(ctx, f, b, func(r io.Reader) error {
		_, err := io.Copy(&data, r)
		return err
	}))
	require.NoError(t, f.Close())
	require.NoError(t, os.Remove(b.Path))
	path := filepath.Join(svc.archiveRoot, b.ID+archiveExtension(b.Kind))
	require.NoError(t, os.WriteFile(path, data.Bytes(), 0600))
	_, err = svc.db.Exec("UPDATE instance_backups SET path=?,storage_format='plain_v0',stored_sha256='',stored_bytes=0,wrapped_keyset='' WHERE id=?", path, b.ID)
	require.NoError(t, err)
	legacy, err := svc.GetBackup(ctx, b.ID)
	require.NoError(t, err)
	return legacy
}

func TestPausedBackupScheduler(t *testing.T) {
	ctx := t.Context()
	svc, selected := restoreFixture(t)
	old := legacyCopy(t, svc, selected)
	payload := `{"backup_id":"` + old.ID + `","sha256":"` + old.SHA256 + `","deployment_id":"d","node_id":"n","target_database":"copy1"}`
	approveRestore(t, svc, "old", payload, time.Now())
	require.NoError(t, svc.RunDue(ctx, old.CreatedAt.Add(59*time.Second)))
	svc.pauseInstanceBackups = true
	now := old.CreatedAt.Add(time.Minute)
	require.NoError(t, svc.RunDue(ctx, now))
	list, err := svc.List(ctx, old.ScheduleID)
	require.NoError(t, err)
	require.Equal(t, []Backup{old}, list)
	first, err := svc.Run(ctx, old.ScheduleID, now)
	require.NoError(t, err)
	require.Equal(t, StorageSealedV1, first.StorageFormat)
	require.NoError(t, svc.Verify(ctx, old.ID))
	require.NoError(t, svc.Verify(ctx, first.ID))
	svc.restoreNew = func(_ context.Context, _ Source, _ string, r io.Reader) error {
		data, err := io.ReadAll(r)
		require.Equal(t, testDump, string(data))
		return err
	}
	require.NoError(t, svc.RestoreTo(ctx, old.ID, "copy1", "old", "actor"))
	svc.pauseInstanceBackups = false
	require.NoError(t, svc.RunDue(ctx, now.Add(59*time.Second)))
	list, err = svc.List(ctx, old.ScheduleID)
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, StorageSealedV1, list[1].StorageFormat)
	require.NoError(t, svc.RunDue(ctx, now.Add(time.Minute)))
	kept, err := svc.List(ctx, old.ScheduleID)
	require.NoError(t, err)
	require.Len(t, kept, 1)
	require.Equal(t, StorageSealedV1, kept[0].StorageFormat)
	require.NoError(t, svc.Verify(ctx, kept[0].ID))
	for _, b := range list {
		require.NoFileExists(t, b.Path)
	}
}
