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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

func redisBackupTestServer(t *testing.T) *Server {
	t.Helper()
	ctx, s := t.Context(), backupTestServer(t)
	require.NoError(t, s.store.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "d3", Name: "cache", PackageID: builtin.RedisPackageID, Runtime: "compose", Replicas: 1,
		Targets: `{"nodes":["n1"]}`, Values: `{"image":"redis:7.4-alpine","data_dir":"/srv/data/redis"}`,
	}))
	require.NoError(t, s.store.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID: "d3", NodeID: "n1", Status: store.DeploymentNodeStatusRunning, CurrentVersion: "7.4.2", ReleaseDir: "/srv/apps/cache",
	}))
	require.NoError(t, sitesecret.NewService(s.store, s.masterKey).SetUserValue(ctx, sitesecret.Scope{DeploymentID: "d3", Param: "password"}, pkgformat.ParamSpec{}, "synthetic"))
	return s
}

func TestRedisBackupSource(t *testing.T) {
	ctx, s := t.Context(), redisBackupTestServer(t)
	src, err := s.redisBackupSource(ctx, "d3")
	require.NoError(t, err)
	require.Equal(t, instancebackup.Source{DeploymentID: "d3", Environment: "default", NodeID: "n1", PackageID: builtin.RedisPackageID, Database: instancebackup.RedisDatabase,
		ReleaseDir: "/srv/apps/cache", DataDir: "/srv/data/redis", Identity: backupSourceIdentity("/srv/apps/cache", "/srv/data/redis", "SHA256:test")}, src)
	_, err = s.redisBackupSource(ctx, "d1")
	require.Error(t, err)

	opts := s.instanceBackupOptions()
	opts.Resolve = s.redisBackupSource
	svc := instancebackup.New(s.store, opts)
	scoped := instancebackup.WithScope(ctx, func(_, node string) bool { return node != "n1" })
	got, err := svc.ListSources(scoped)
	require.NoError(t, err)
	require.Empty(t, got)
	sch := instancebackup.Schedule{ID: "redis", Deployment: "d3", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	require.ErrorIs(t, svc.SaveSchedule(scoped, sch, true), instancebackup.ErrForbidden)

	// A damaged value cannot be opened at execution time. Listing only checks presence.
	require.NoError(t, s.store.PutSecret(ctx, "dep:d3:password", []byte("corrupted")))
	got, err = svc.ListSources(ctx)
	require.NoError(t, err)
	require.Equal(t, []instancebackup.Candidate{{DeploymentID: "d3", Name: "cache", NodeID: "n1", PackageID: builtin.RedisPackageID, Database: instancebackup.RedisDatabase}}, got)
	_, err = s.redisBackupPassword(ctx, "d3")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "corrupted")

	for name, stmt := range map[string]string{
		"hook":        `UPDATE packages SET manifest=replace(CAST(manifest AS TEXT),'redis.dump','mysql.dump')`,
		"restore":     `UPDATE packages SET manifest=replace(CAST(manifest AS TEXT),'redis.restore','other')`,
		"signer":      `UPDATE packages SET signer_key_id='other'`,
		"trust":       `UPDATE packages SET trust='signed'`,
		"version":     `UPDATE deployment_nodes SET current_version='7.4.0'`,
		"runtime":     `UPDATE deployments SET runtime='systemd'`,
		"replicas":    `UPDATE deployments SET replicas=2`,
		"group":       `UPDATE deployments SET targets='{"group":"cache"}'`,
		"multiple":    `INSERT INTO deployment_nodes(deployment_id,node_id,status,updated_at) VALUES('d3','n2','running',1)`,
		"agent":       `UPDATE nodes SET access_mode='agent'`,
		"ephemeral":   `UPDATE nodes SET ssh_credential_mode='ephemeral'`,
		"unconfirmed": `UPDATE nodes SET ssh_host_key_fp=''`,
		"release":     `UPDATE deployment_nodes SET release_dir='/srv/other'`,
		"legacy":      `UPDATE secrets SET name='dep:d3:password_old'`,
		"selector":    `UPDATE deployments SET "values"='{"database":"0","image":"redis:7.4-alpine","data_dir":"/srv/data/redis"}'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := redisBackupTestServer(t)
			_, err := s.store.DB().Exec(stmt)
			require.NoError(t, err)
			_, err = s.redisBackupSource(ctx, "d3")
			require.Error(t, err)
		})
	}
}

func TestRedisBackupImage(t *testing.T) {
	ctx, s := t.Context(), redisBackupTestServer(t)
	require.NoError(t, s.store.PutContainerRegistry(ctx, store.ContainerRegistry{ID: "mirror", Name: "mirror", Server: "reg.example:5000", Prefix: "reg.example:5000/team"}))
	resolve := func(image string) error {
		require.NoError(t, s.store.UpdateDeploymentValues(ctx, "d3", `{"image":"`+image+`","data_dir":"/srv/data/redis"}`))
		_, err := s.redisBackupSource(ctx, "d3")
		return err
	}
	for _, image := range []string{"redis:7.4-alpine", "redis:7.4.12-alpine", "docker.io/library/redis:7.4-alpine", "reg.example:5000/team/library/redis:7.4.2-alpine"} {
		require.NoError(t, resolve(image), image)
	}
	for _, image := range []string{"redis:7.4", "redis:7.40-alpine", "redis:7.4.-alpine", "redis:7.4.2-alpine-x", "redis:7.4-alpine@sha256:abc", "evilredis:7.4-alpine", "evil.example/redis:7.4-alpine", "docker.io/evil/redis:7.4-alpine", "reg.example:5000/team2/redis:7.4-alpine", "reg.example:5000/team/../redis:7.4-alpine", "reg.example:5000/team//redis:7.4-alpine"} {
		require.Error(t, resolve(image), image)
	}
}

func TestRedisSourceDrift(t *testing.T) {
	for name, stmt := range map[string]string{
		"data":        `UPDATE deployments SET "values"='{"image":"redis:7.4-alpine","data_dir":"/srv/data/new"}' WHERE id='d3'`,
		"release":     `UPDATE nodes SET deploy_root='/srv/new'; UPDATE deployment_nodes SET release_dir='/srv/new/cache' WHERE deployment_id='d3'`,
		"fingerprint": `UPDATE nodes SET ssh_host_key_fp='SHA256:new'`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, s := t.Context(), redisBackupTestServer(t)
			opts := s.instanceBackupOptions()
			opts.Resolve = s.redisBackupSource
			opts.Dump = func(context.Context, instancebackup.Source, io.Writer) error {
				t.Fatal("dump after identity change")
				return nil
			}
			svc := instancebackup.New(s.store, opts)
			sch := instancebackup.Schedule{ID: "redis", Deployment: "d3", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
			require.NoError(t, svc.SaveSchedule(ctx, sch, true))
			_, err := s.store.DB().Exec("CREATE TRIGGER drift AFTER INSERT ON tasks BEGIN " + stmt + "; END")
			require.NoError(t, err)
			_, err = svc.Run(ctx, sch.ID, time.Now())
			require.ErrorContains(t, err, "来源")
			_, err = s.redisBackupSource(ctx, "d3")
			require.NoError(t, err)
		})
	}
	ctx, s := t.Context(), redisBackupTestServer(t)
	before, err := s.redisBackupSource(ctx, "d3")
	require.NoError(t, err)
	secrets := sitesecret.NewService(s.store, s.masterKey)
	for _, value := range []string{"rotated", "", "******", "***"} {
		require.NoError(t, secrets.SetUserValue(ctx, sitesecret.Scope{DeploymentID: "d3", Param: "password"}, pkgformat.ParamSpec{}, value))
		got, err := s.redisBackupPassword(ctx, "d3")
		if value == "rotated" {
			require.NoError(t, err)
			require.Equal(t, value, got)
			after, err := s.redisBackupSource(ctx, "d3")
			require.NoError(t, err)
			require.Equal(t, before, after)
		} else {
			require.Error(t, err)
			require.Empty(t, got)
		}
	}
}

func TestRedisDumpSource(t *testing.T) {
	ctx, s := t.Context(), redisBackupTestServer(t)
	src, err := s.redisBackupSource(ctx, "d3")
	require.NoError(t, err)
	wrong := src
	wrong.Identity = "other"
	require.ErrorContains(t, s.dumpRedis(ctx, wrong, io.Discard), "来源")
	require.NoError(t, s.store.PutSecret(ctx, "dep:d3:password", []byte("corrupted")))
	err = s.dumpRedis(ctx, src, io.Discard)
	require.ErrorContains(t, err, "托管密码")
	require.NotContains(t, err.Error(), "corrupted")

	// Local checks don't need access to a live source or managed credentials.
	const empty = "REDIS0012\xff12345678"
	require.NoError(t, s.checkRedisDump(ctx, src, strings.NewReader(empty)))
	require.Error(t, s.checkRedisDump(ctx, src, strings.NewReader(empty+"warning")))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, s.checkRedisDump(cancelled, src, strings.NewReader(empty)), context.Canceled)
}

func TestRedisBackupDispatch(t *testing.T) {
	ctx, s := t.Context(), redisBackupTestServer(t)
	opts := s.instanceBackupOptions()
	src, err := opts.Resolve(ctx, "d3")
	require.NoError(t, err)
	require.Equal(t, instancebackup.RedisDatabase, src.Database)
	require.NoError(t, opts.CheckDump(ctx, src, strings.NewReader("REDIS0012\xff12345678")))
	require.ErrorContains(t, opts.CheckDump(ctx, src, strings.NewReader("private")), "Redis RDB")
	require.NoError(t, s.store.PutSecret(ctx, "dep:d3:password", []byte("corrupted")))
	require.ErrorContains(t, opts.Dump(ctx, src, io.Discard), "Redis 托管密码")
	require.NotNil(t, opts.RestoreRedis)
	b := instancebackup.Backup{Kind: instancebackup.KindRedisRDB, PackageID: src.PackageID, Database: src.Database}
	require.ErrorContains(t, opts.RestoreRedis(ctx, src, b, "copy", strings.NewReader("")), "Redis 托管密码")
}

type cancelRedisCheck func()

func (cancel cancelRedisCheck) Write(p []byte) (int, error) {
	cancel()
	return len(p), nil
}

func TestRedisDumpScanCancellation(t *testing.T) {
	s := redisBackupTestServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src, err := s.resolveBackupSource(ctx, "d3")
	require.NoError(t, err)
	body := io.TeeReader(strings.NewReader("body"), cancelRedisCheck(cancel))
	tail := strings.NewReader("\xff12345678")
	err = s.checkBackupDump(ctx, src, io.MultiReader(strings.NewReader("REDIS0012"), body, tail))
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 9, tail.Len())
}
