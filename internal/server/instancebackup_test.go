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

package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func backupTestServer(t *testing.T) *Server {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	require.NoError(t, builtin.Register(ctx, st))
	key := seal.Key{1}
	secret, err := seal.Seal(key, []byte(`{"password":"synthetic","jump_password":"via"}`), []byte("node-ssh:n1"))
	require.NoError(t, err)
	require.NoError(t, st.CreateNode(ctx, store.Node{
		ID: "n1", AccessMode: store.AccessModeSSH, Status: store.StatusOnline,
		SSH: store.NodeSSHConfig{Host: "localhost", User: "test", AuthType: "password", CredentialMode: store.SSHCredentialStored, HostKeyFP: "SHA256:test", SecretSealed: secret, DeployRoot: "/srv/apps",
			JumpHost: "localhost", JumpAuthType: "password", JumpHostKeyFP: "SHA256:jump"},
	}))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "d1", Name: "pg-main", PackageID: builtin.PostgresPackageID, Runtime: "compose", Replicas: 1,
		Targets: `{"nodes":["n1"]}`, Values: `{"database":"app","image":"postgres:16-alpine","data_dir":"/srv/data/pg"}`,
	}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID: "d1", NodeID: "n1", Status: store.DeploymentNodeStatusRunning, CurrentVersion: "16.6.0", ReleaseDir: "/srv/apps/pg-main",
	}))
	s := &Server{store: st, masterKey: key, ctx: ctx, tasks: task.NewService(st, nil, nil)}
	s.setLeader(true)
	s.opts.DataDir = t.TempDir()
	return s
}

func TestPostgresBackupSource(t *testing.T) {
	s := backupTestServer(t)
	ctx := t.Context()
	node, err := s.store.GetNode(ctx, "n1")
	require.NoError(t, err)
	conn, err := api.StoredSSHConnParams(node, s.masterKey)
	require.NoError(t, err)
	require.Equal(t, "synthetic", conn.Password)
	require.Equal(t, "SHA256:test", conn.HostKeyFP)
	require.NotNil(t, conn.Jump)
	require.Equal(t, "via", conn.Jump.Password)
	require.Equal(t, "SHA256:jump", conn.Jump.HostKeyFP)

	src, err := s.instanceBackupOptions().Resolve(ctx, "d1")
	require.NoError(t, err)
	require.NotEmpty(t, src.Identity)
	require.Equal(t, instancebackup.Source{Environment: "default", Identity: src.Identity, DataDir: "/srv/data/pg", DeploymentID: "d1", NodeID: "n1", PackageID: builtin.PostgresPackageID, Database: "app", ReleaseDir: "/srv/apps/pg-main"}, src)
	svc := s.newInstanceBackupService()
	sch := instancebackup.Schedule{ID: "nightly", Deployment: "pg-main", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	saved, err := svc.GetSchedule(ctx, "nightly")
	require.NoError(t, err)
	require.Equal(t, "d1", saved.Deployment)
	require.Equal(t, "d1", saved.DeploymentID)
	require.Equal(t, "n1", saved.NodeID)
	require.Equal(t, builtin.PostgresPackageID, saved.PackageID)
	require.Equal(t, "app", saved.Database)
	require.Equal(t, src.Identity, saved.SourceIdentity)

	require.NoError(t, s.store.UpdateDeploymentValues(ctx, "d1", `{"database":"changed","data_dir":"/srv/data/pg"}`))
	_, err = svc.Run(ctx, "nightly", time.Now())
	require.ErrorContains(t, err, "来源")
	require.NoError(t, s.store.DeleteDeployment(ctx, "d1"))
	require.NoError(t, s.store.CreateDeployment(ctx, store.DeploymentRecord{ID: "replacement", Name: "d1", PackageID: builtin.PostgresPackageID, Runtime: "compose"}))
	_, err = svc.Run(ctx, "nightly", time.Now())
	require.ErrorContains(t, err, "部署")
	_, err = s.store.DB().Exec("UPDATE backup_schedules SET deployment_id='', deployment='d1'")
	require.NoError(t, err)
	require.ErrorContains(t, svc.RunDue(ctx, time.Now()), "重新确认")
	backups, err := svc.ListAll(ctx, "")
	require.NoError(t, err)
	require.Empty(t, backups)
}

func TestBackupUnsupportedSource(t *testing.T) {
	// Both SSH hops point to a loopback sentinel to catch premature dials.
	sentinel, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer sentinel.Close()
	var dials atomic.Int32
	go func() {
		for {
			c, err := sentinel.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			c.Close()
		}
	}()
	port := sentinel.Addr().(*net.TCPAddr).Port
	for name, stmt := range map[string]string{
		"multiple":         `INSERT INTO deployment_nodes(deployment_id,node_id,status,updated_at) VALUES('d1','n2','running',1)`,
		"external":         `DELETE FROM deployments`,
		"ephemeral":        `UPDATE nodes SET ssh_credential_mode='ephemeral'`,
		"agent":            `UPDATE nodes SET access_mode='agent'`,
		"pushed":           `UPDATE deployment_nodes SET status='pushed'`,
		"unconfirmed":      `UPDATE nodes SET ssh_host_key_fp=''`,
		"jump":             `UPDATE nodes SET ssh_jump_host_key_fp=''`,
		"wrong_auth":       `UPDATE nodes SET ssh_auth_type='key'`,
		"wrong_jump_auth":  `UPDATE nodes SET ssh_jump_auth_type='key'`,
		"credentials":      `UPDATE nodes SET ssh_secret_sealed=X'00'`,
		"release":          `UPDATE deployment_nodes SET release_dir='/srv/apps/other'`,
		"version":          `UPDATE deployment_nodes SET current_version='15.1'`,
		"custom":           `UPDATE packages SET trust='signed'`,
		"missing_hooks":    `UPDATE packages SET manifest=replace(CAST(manifest AS TEXT),'postgres.restore','other')`,
		"invalid_database": `UPDATE deployments SET "values"='{"database":"host=remote"}'`,
		"image":            `UPDATE deployments SET "values"='{"image":"postgres:15","database":"app","data_dir":"/srv/data/pg"}'`,
		"invalid_data_dir": `UPDATE deployments SET "values"='{"database":"app","data_dir":"../pg"}'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := backupTestServer(t)
			_, err := s.store.DB().Exec("UPDATE nodes SET ssh_host='127.0.0.1',ssh_jump_host='127.0.0.1',ssh_port=?,ssh_jump_port=?", port, port)
			require.NoError(t, err)
			_, err = s.store.DB().Exec(stmt)
			require.NoError(t, err)
			sch := instancebackup.Schedule{ID: "daily", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
			require.Error(t, s.newInstanceBackupService().SaveSchedule(t.Context(), sch, true))
			require.Zero(t, dials.Load())
		})
	}
}

func TestBackupSourceInPlaceRedeploy(t *testing.T) {
	for name, stmt := range map[string]string{
		"data":     `UPDATE deployments SET "values"='{"database":"app","image":"postgres:16-alpine","data_dir":"/srv/data/other"}'`,
		"release":  `UPDATE nodes SET deploy_root='/srv/new'; UPDATE deployment_nodes SET release_dir='/srv/new/pg-main'`,
		"host_key": `UPDATE nodes SET ssh_host_key_fp='SHA256:new'`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := backupTestServer(t)
			svc := s.newInstanceBackupService()
			sch := instancebackup.Schedule{ID: "nightly", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
			require.NoError(t, svc.SaveSchedule(ctx, sch, true))
			_, err := s.store.DB().Exec(stmt)
			require.NoError(t, err)
			_, err = s.instanceBackupOptions().Resolve(ctx, "d1")
			require.NoError(t, err)
			require.ErrorContains(t, svc.RunDue(ctx, time.Now()), "来源")
			sch.Keep = 2
			require.ErrorContains(t, svc.SaveSchedule(ctx, sch, true), "来源")
		})
	}
}

func TestBackupSourceEditDoesNotRebindMissingID(t *testing.T) {
	ctx := t.Context()
	s := backupTestServer(t)
	svc := s.newInstanceBackupService()
	sch := instancebackup.Schedule{ID: "nightly", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	dep, err := s.store.GetDeployment(ctx, "d1")
	require.NoError(t, err)
	dn, err := s.store.GetDeploymentNode(ctx, "d1", "n1")
	require.NoError(t, err)
	require.NoError(t, s.store.DeleteDeployment(ctx, "d1"))
	dep.ID, dep.Name = "replacement", "d1"
	dn.DeploymentID, dn.ReleaseDir = dep.ID, "/srv/apps/d1"
	require.NoError(t, s.store.CreateDeployment(ctx, dep))
	require.NoError(t, s.store.UpsertDeploymentNode(ctx, dn))
	sch.Keep = 2
	require.Error(t, svc.SaveSchedule(ctx, sch, true))
	saved, err := svc.GetSchedule(ctx, "nightly")
	require.NoError(t, err)
	require.Equal(t, "d1", saved.DeploymentID)
	require.Equal(t, 1, saved.Keep)
	sch.Deployment = "replacement"
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	saved, err = svc.GetSchedule(ctx, "nightly")
	require.NoError(t, err)
	require.Equal(t, "replacement", saved.DeploymentID)
}

func TestPostgresBackupDestination(t *testing.T) {
	s := backupTestServer(t)
	ctx := t.Context()
	svc := s.newInstanceBackupService()
	sch := instancebackup.Schedule{ID: "pg", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: t.TempDir()}}
	require.Error(t, svc.SaveSchedule(ctx, sch, true))
	sch.Dest.Path = instancebackup.PostgresDestination
	require.ErrorIs(t, svc.SaveSchedule(ctx, sch, false), instancebackup.ErrSameDiskAckRequired)
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	src, err := s.instanceBackupOptions().Resolve(ctx, "d1")
	require.NoError(t, err)
	_, err = s.store.DB().Exec("UPDATE nodes SET ssh_host_key_fp='SHA256:other'")
	require.NoError(t, err)
	_, err = s.dialPostgres(ctx, src)
	require.ErrorContains(t, err, "身份")
}

func TestStandbySkipsDueBackup(t *testing.T) {
	s := backupTestServer(t)
	ctx := t.Context()
	s.opts.Standby = true
	s.setLeader(false)
	opts := s.instanceBackupOptions()
	var dumps atomic.Int32
	entered := make(chan struct{})
	opts.Dump = func(ctx context.Context, _ instancebackup.Source, _ io.Writer) error {
		dumps.Add(1)
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	svc := instancebackup.New(s.store, opts)
	sch := instancebackup.Schedule{ID: "pg", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	now := time.Now()
	require.NoError(t, svc.RunDue(ctx, now))
	require.Zero(t, dumps.Load())
	s.setLeader(true)
	require.NoError(t, s.store.PutSetting(ctx, "change_freeze", `{"frozen":true,"reason":"frozen"}`))
	require.ErrorContains(t, svc.RunDue(ctx, now), "frozen")
	require.NoError(t, s.store.DeleteSetting(ctx, "change_freeze"))
	require.Zero(t, dumps.Load())
	work, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- svc.RunDue(work, now) }()
	select {
	case err := <-done:
		t.Fatalf("did not start: %v", err)
	case <-entered:
	case <-work.Done():
		t.Fatal(work.Err())
	}
	task := store.Task{ID: "deploy", NodeID: "n1", Instance: "pg-main", CreatedAt: now, UpdatedAt: now}
	require.ErrorIs(t, s.store.CreateTask(ctx, task), store.ErrTaskLocked)
	s.setLeader(false)
	require.ErrorIs(t, <-done, context.Canceled)
	require.NoError(t, s.store.CreateTask(ctx, task))
	s.setLeader(true)
	_, err := svc.Run(ctx, sch.ID, now)
	require.ErrorIs(t, err, store.ErrTaskLocked)
	require.EqualValues(t, 1, dumps.Load())
	tasks, err := s.store.ListTasks(ctx, "n1", store.TaskStatusCancelled)
	require.NoError(t, err)
	require.Len(t, tasks, 1)
}

func TestBackupTaskCancelHoldsLockUntilExit(t *testing.T) {
	t.Run("cancel", func(t *testing.T) { testBackupCancellation(t, false) })
	t.Run("reelect", func(t *testing.T) { testBackupCancellation(t, true) })
}

func testBackupCancellation(t *testing.T, reelect bool) {
	s := backupTestServer(t)
	s.logger = slog.Default()
	s.leaseDB, s.instanceID = s.store.DB(), "backup-test"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, stopping, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	opts := s.instanceBackupOptions()
	opts.Dump = func(work context.Context, _ instancebackup.Source, _ io.Writer) error {
		close(entered)
		<-work.Done()
		close(stopping)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return work.Err()
	}
	svc := instancebackup.New(s.store, opts)
	sch := instancebackup.Schedule{ID: "pg", Deployment: "d1", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	done := make(chan error, 1)
	go func() { _, err := svc.Run(ctx, sch.ID, time.Now()); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("did not start: %v", err)
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	active, err := s.store.ListTasks(ctx, "n1", store.TaskStatusRunning)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, "pg-main", active[0].Instance)
	if reelect {
		require.ErrorIs(t, s.refreshLeadership(time.Now().Add(-time.Minute)), context.DeadlineExceeded)
	} else {
		require.NoError(t, s.tasks.Cancel(ctx, active[0].ID))
	}
	select {
	case <-stopping:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if reelect {
		require.NoError(t, s.store.CreateTask(ctx, store.Task{ID: "orphan", NodeID: "n1", Instance: "unrelated"}))
		require.NoError(t, s.refreshLeadership(time.Now()))
		require.True(t, s.leader.Load())
		orphan, err := s.store.GetTask(ctx, "orphan")
		require.NoError(t, err)
		require.Equal(t, store.TaskStatusFailed, orphan.Status)
	}
	deploy := store.Task{ID: "deploy", NodeID: "n1", Instance: "pg-main"}
	require.ErrorIs(t, s.store.CreateTask(ctx, deploy), store.ErrTaskLocked)
	close(release)
	require.ErrorIs(t, <-done, context.Canceled)
	require.NoError(t, s.store.CreateTask(ctx, deploy))
	archives, err := svc.List(ctx, sch.ID)
	require.NoError(t, err)
	require.Empty(t, archives)
}

func TestBackupLeaderRenewAndDemote(t *testing.T) {
	s := backupTestServer(t)
	s.setLeader(false)
	s.leaseDB, s.instanceID = s.store.DB(), "backup-test"
	now := time.Now()
	require.NoError(t, s.refreshLeadership(now))
	term := s.backupLeaderContext()
	require.NotNil(t, term)
	require.NoError(t, s.refreshLeadership(now))
	require.Same(t, term, s.backupLeaderContext())
	require.ErrorIs(t, s.refreshLeadership(now.Add(-time.Minute)), context.DeadlineExceeded)
	require.ErrorIs(t, term.Err(), context.Canceled)
	require.Nil(t, s.backupLeaderContext())
}

func mysqlBackupTestServer(t *testing.T) *Server {
	t.Helper()
	s := backupTestServer(t)
	require.NoError(t, s.store.CreateDeployment(t.Context(), store.DeploymentRecord{
		ID: "d2", Name: "mysql-main", PackageID: builtin.MySQLPackageID, Runtime: "compose", Replicas: 1,
		Targets: `{"nodes":["n1"]}`, Values: `{"database":"sales_1","image":"mysql:8.0.40","data_dir":"/srv/data/mysql","root_password":"synthetic"}`,
	}))
	require.NoError(t, s.store.UpsertDeploymentNode(t.Context(), store.DeploymentNode{
		DeploymentID: "d2", NodeID: "n1", Status: store.DeploymentNodeStatusRunning, CurrentVersion: "8.0.40", ReleaseDir: "/srv/apps/mysql-main",
	}))
	return s
}

func TestMySQLBackupSource(t *testing.T) {
	ctx := t.Context()
	s := mysqlBackupTestServer(t)
	opts := s.instanceBackupOptions()
	require.NotNil(t, opts.ArchiveKind)
	kind, err := opts.ArchiveKind(builtin.MySQLPackageID)
	require.NoError(t, err)
	require.Equal(t, instancebackup.KindMySQLSQL, kind)
	kind, err = opts.ArchiveKind(builtin.PostgresPackageID)
	require.NoError(t, err)
	require.Equal(t, instancebackup.KindPostgresCustom, kind)
	_, err = opts.ArchiveKind("custom-mysql-8.0.40-1")
	require.Error(t, err)
	src, err := opts.Resolve(ctx, "d2")
	require.NoError(t, err)
	require.NotEmpty(t, src.Identity)
	require.Equal(t, instancebackup.Source{Environment: "default", Identity: src.Identity, DataDir: "/srv/data/mysql", DeploymentID: "d2", NodeID: "n1", PackageID: builtin.MySQLPackageID, Database: "sales_1", ReleaseDir: "/srv/apps/mysql-main"}, src)
	svc := instancebackup.New(s.store, opts)
	candidates, err := svc.ListSources(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, []instancebackup.Candidate{
		{DeploymentID: "d1", Name: "pg-main", NodeID: "n1", PackageID: builtin.PostgresPackageID, Database: "app"},
		{DeploymentID: "d2", Name: "mysql-main", NodeID: "n1", PackageID: builtin.MySQLPackageID, Database: "sales_1"},
	}, candidates)

	for _, image := range []string{"mirror/mysql:8.0.40", "registry.example:5000/library/mysql:8.0.40"} {
		require.NoError(t, s.store.UpdateDeploymentValues(ctx, "d2", `{"database":"sales_1","data_dir":"/srv/data/mysql","image":"`+image+`"}`))
		viaMirror, err := opts.Resolve(ctx, "d2")
		require.NoError(t, err)
		require.Equal(t, src, viaMirror)
	}
	for name, stmt := range map[string]string{
		"systemd":          `UPDATE deployments SET runtime='systemd'`,
		"multiple":         `INSERT INTO deployment_nodes(deployment_id,node_id,status,updated_at) VALUES('d2','n2','running',1)`,
		"replicas":         `UPDATE deployments SET replicas=2`,
		"group":            `UPDATE deployments SET targets='{"group":"prod"}'`,
		"pushed":           `UPDATE deployment_nodes SET status='pushed'`,
		"agent":            `UPDATE nodes SET access_mode='agent'`,
		"ephemeral":        `UPDATE nodes SET ssh_credential_mode='ephemeral'`,
		"unknown_key":      `UPDATE nodes SET ssh_host_key_fp=''`,
		"unknown_jump":     `UPDATE nodes SET ssh_jump_host_key_fp=''`,
		"credentials":      `UPDATE nodes SET ssh_secret_sealed=X'00'`,
		"release":          `UPDATE deployment_nodes SET release_dir='/srv/apps/other'`,
		"version":          `UPDATE deployment_nodes SET current_version='8.0.41'`,
		"foreign":          `UPDATE deployments SET package_id='custom-mysql-8.0.40-1'`,
		"trust":            `UPDATE packages SET trust='signed'`,
		"signer":           `UPDATE packages SET signer_key_id='other'`,
		"missing_hook":     `UPDATE packages SET manifest=replace(CAST(manifest AS TEXT),'mysql.dump','other')`,
		"system_db":        `UPDATE deployments SET "values"='{"database":"MySQL","image":"mysql:8.0.40","data_dir":"/data"}'`,
		"invalid_db":       `UPDATE deployments SET "values"='{"database":"--all","image":"mysql:8.0.40","data_dir":"/data"}'`,
		"wrong_image":      `UPDATE deployments SET "values"='{"database":"app","image":"mysql:8.0.4","data_dir":"/data"}'`,
		"invalid_registry": `UPDATE deployments SET "values"='{"database":"app","image":"../mysql:8.0.40","data_dir":"/data"}'`,
		"mariadb":          `UPDATE deployments SET "values"='{"database":"app","image":"mariadb:8.0.40","data_dir":"/data"}'`,
		"invalid_dir":      `UPDATE deployments SET "values"='{"database":"app","image":"mysql:8.0.40","data_dir":"/srv/../data"}'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := mysqlBackupTestServer(t)
			_, err := s.store.DB().Exec(stmt)
			require.NoError(t, err)
			_, err = s.resolveBackupSource(ctx, "d2")
			require.Error(t, err)
			require.NotContains(t, err.Error(), "synthetic")
			svc := instancebackup.New(s.store, instancebackup.Options{Resolve: s.resolveBackupSource, ArchiveKind: backupArchiveKind})
			candidates, err := svc.ListSources(ctx)
			require.NoError(t, err)
			for _, candidate := range candidates {
				require.NotEqual(t, "d2", candidate.DeploymentID)
			}
		})
	}
}

func TestAppBackupDispatch(t *testing.T) {
	ctx, s := t.Context(), appTestServer(t)
	opts := s.instanceBackupOptions()
	kind, err := opts.ArchiveKind(builtin.NginxPackageID)
	require.NoError(t, err)
	require.Equal(t, "app_tar", kind)
	src, err := opts.Resolve(ctx, "web")
	require.NoError(t, err)
	require.Equal(t, "nginx_bind", src.Database)
	require.Empty(t, src.AppFingerprint)
	require.ErrorContains(t, opts.CheckDump(ctx, src, strings.NewReader("private-file")), "应用归档")
	require.Error(t, opts.RestoreNew(ctx, src, "copy", strings.NewReader("")))
	require.Error(t, opts.RestoreRedis(ctx, src, instancebackup.Backup{}, "copy", strings.NewReader("")))
	src.Identity = "changed"
	_, err = opts.InspectApp(ctx, src)
	require.ErrorIs(t, err, errAppSource)
	src.AppFingerprint = strings.Repeat("a", 64)
	require.ErrorIs(t, opts.Dump(ctx, src, io.Discard), errAppSource)
	require.ErrorIs(t, opts.RestoreApp(ctx, src, instancebackup.Backup{Kind: kind, Database: src.Database, PackageID: src.PackageID, DeploymentID: src.DeploymentID, NodeID: src.NodeID, SourceIdentity: src.Identity}, "copy", strings.NewReader("")), errAppSource)
}

func TestMySQLBackupDispatch(t *testing.T) {
	ctx := t.Context()
	s := mysqlBackupTestServer(t)
	opts := s.instanceBackupOptions()
	src, err := opts.Resolve(ctx, "d2")
	require.NoError(t, err)
	// Guard against accidental PostgreSQL dials and distinguish the
	// local archive check from the live deployment recheck.
	src.Identity = "other"
	src.Database = "changed"
	require.ErrorContains(t, opts.CheckDump(ctx, src, strings.NewReader("")), "MySQL 归档")
	require.ErrorContains(t, opts.Dump(ctx, src, io.Discard), "MySQL 部署参数")
	require.ErrorContains(t, opts.RestoreNew(ctx, src, "copy1", strings.NewReader("")), "MySQL 部署参数")
}

func TestRedisBackupRejectsSQLDispatch(t *testing.T) {
	ctx, s := t.Context(), redisBackupTestServer(t)
	src, err := s.redisBackupSource(ctx, "d3")
	require.NoError(t, err)
	// SQL restore must never infer a database from a Redis instance name.
	opts := s.instanceBackupOptions()
	require.ErrorContains(t, opts.RestoreNew(ctx, src, "copy", strings.NewReader("")), "不支持")
}

func TestMySQLBackupSourceDrift(t *testing.T) {
	for name, stmt := range map[string]string{
		"data":     `UPDATE deployments SET "values"='{"database":"sales_1","image":"mysql:8.0.40","data_dir":"/srv/data/new"}' WHERE id='d2'`,
		"release":  `UPDATE nodes SET deploy_root='/srv/new'; UPDATE deployment_nodes SET release_dir='/srv/new/mysql-main' WHERE deployment_id='d2'`,
		"host_key": `UPDATE nodes SET ssh_host_key_fp='SHA256:new'`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := mysqlBackupTestServer(t)
			opts := s.instanceBackupOptions()
			require.NotNil(t, opts.ArchiveKind)
			opts.Dump = func(context.Context, instancebackup.Source, io.Writer) error {
				t.Fatal("attempted dump after identity change")
				return nil
			}
			svc := instancebackup.New(s.store, opts)
			sch := instancebackup.Schedule{ID: "daily", Deployment: "d2", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
			require.NoError(t, svc.SaveSchedule(ctx, sch, true))
			// Change the ledger only when the task acquires the instance lock.
			_, err := s.store.DB().Exec("CREATE TRIGGER drift AFTER INSERT ON tasks BEGIN " + stmt + "; END")
			require.NoError(t, err)
			_, err = svc.Run(ctx, sch.ID, time.Now())
			require.ErrorContains(t, err, "来源")
			_, err = opts.Resolve(ctx, "d2")
			require.NoError(t, err, "replacement must itself be a valid candidate")
		})
	}
}

func TestPausedBackupScheduler(t *testing.T) {
	s := backupTestServer(t)
	require.False(t, s.newInstanceBackupService().SchedulerPaused())
	s.opts.PauseInstanceBackups = true
	require.True(t, s.newInstanceBackupService().SchedulerPaused())
}
