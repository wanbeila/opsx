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
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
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
	s := &Server{store: st, masterKey: key}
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

	src, err := s.resolvePostgresBackupSource(ctx, "d1")
	require.NoError(t, err)
	require.NotEmpty(t, src.Identity)
	require.Equal(t, instancebackup.Source{Identity: src.Identity, DataDir: "/srv/data/pg", DeploymentID: "d1", NodeID: "n1", PackageID: builtin.PostgresPackageID, Database: "app", ReleaseDir: "/srv/apps/pg-main"}, src)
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
			_, err = s.resolvePostgresBackupSource(ctx, "d1")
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
	src, err := s.resolvePostgresBackupSource(ctx, "d1")
	require.NoError(t, err)
	_, err = s.store.DB().Exec("UPDATE nodes SET ssh_host_key_fp='SHA256:other'")
	require.NoError(t, err)
	_, err = s.dialPostgres(ctx, src)
	require.ErrorContains(t, err, "身份")
}
