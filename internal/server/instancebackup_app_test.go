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
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

func appTestServer(t *testing.T) *Server {
	t.Helper()
	ctx, s := t.Context(), backupTestServer(t)
	require.NoError(t, s.store.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "web", Name: "site", PackageID: builtin.NginxPackageID, Runtime: "compose", Replicas: 1,
		Targets: `{"nodes":["n1"]}`, Values: `{"image":"nginx:1.27-alpine","server_name":"_","data_dir":"/data/opsx-nginx"}`,
	}))
	require.NoError(t, s.store.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "web", NodeID: "n1", Status: store.DeploymentNodeStatusRunning, CurrentVersion: "1.27.3", ReleaseDir: "/srv/apps/site"}))
	return s
}

func TestAppSourceScope(t *testing.T) {
	ctx, s := t.Context(), appTestServer(t)
	opts := s.instanceBackupOptions()
	require.NotNil(t, opts.InspectApp)
	ctx = instancebackup.WithScope(ctx, func(id, _ string) bool { return id == "web" })
	calls := 0
	fingerprint := strings.Repeat("a", 64)
	opts.InspectApp = func(ctx context.Context, src instancebackup.Source) (instancebackup.Source, error) {
		calls++
		deadline, limited := ctx.Deadline()
		require.True(t, limited)
		require.LessOrEqual(t, time.Until(deadline), 15*time.Second)
		return pinAppSource(src, fingerprint), nil
	}
	svc := instancebackup.New(s.store, opts)
	sch := instancebackup.Schedule{ID: "web-copy", Deployment: "site", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Path: instancebackup.PostgresDestination}}
	got, err := svc.ListSources(ctx)
	require.NoError(t, err)
	require.Equal(t, []instancebackup.Candidate{{DeploymentID: "web", Name: "site", NodeID: "n1", PackageID: builtin.NginxPackageID, Database: apparchive.ScopeBind}}, got)
	for _, deny := range []func(string, string) bool{func(id, _ string) bool { return id != "web" }, func(_, n string) bool { return n != "n1" }} {
		scoped := instancebackup.WithScope(ctx, deny)
		got, err = svc.ListSources(scoped)
		require.NoError(t, err)
		for _, candidate := range got {
			require.NotEqual(t, "web", candidate.DeploymentID)
		}
		require.ErrorIs(t, svc.SaveSchedule(scoped, sch, true), instancebackup.ErrForbidden)
	}
	require.Zero(t, calls)
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	require.Equal(t, 1, calls)
	fingerprint = strings.Repeat("b", 64)
	require.ErrorContains(t, svc.SaveSchedule(ctx, sch, true), "来源")
	_, err = svc.Run(ctx, sch.ID, time.Now())
	require.ErrorContains(t, err, "来源")
	require.Equal(t, 3, calls)
}

func TestAppSourceDrift(t *testing.T) {
	ctx, s := t.Context(), appTestServer(t)
	before, err := s.appBackupSource(ctx, "web")
	require.NoError(t, err)
	require.Equal(t, apparchive.ScopeBind, before.Database)
	_, err = s.store.DB().Exec("UPDATE nodes SET ssh_host_key_fp='SHA256:new'")
	require.NoError(t, err)
	after, err := s.appBackupSource(ctx, "web")
	require.NoError(t, err)
	require.NotEqual(t, before.Identity, after.Identity)
	_, _, err = s.dialApp(ctx, pinAppSource(before, strings.Repeat("a", 64)))
	require.ErrorContains(t, err, "来源")
	for name, stmt := range map[string]string{
		"agent":       `UPDATE nodes SET access_mode='agent'`,
		"fingerprint": `UPDATE nodes SET ssh_host_key_fp=''`,
		"target":      `UPDATE deployments SET targets='{"group":"xxx"}'`,
		"version":     `UPDATE deployment_nodes SET current_version='1.27.4'`,
		"stopped":     `UPDATE deployment_nodes SET status='stopped'`,
		"multiple":    `INSERT INTO deployment_nodes(deployment_id,node_id,status,updated_at) VALUES('web','n2','running',1)`,
		"manifest":    `UPDATE packages SET manifest=replace(CAST(manifest AS TEXT),'site_config','other')`,
		"release":     `UPDATE deployment_nodes SET release_dir='/srv/apps/other'`,
		"shared":      `UPDATE deployments SET "values"='{"data_dir":"/data/opsx-nginx/html"}' WHERE id='d1'`,
		"overlap":     `UPDATE nodes SET deploy_root='/data/opsx-nginx';UPDATE deployment_nodes SET release_dir='/data/opsx-nginx/site' WHERE deployment_id='web'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := appTestServer(t)
			_, err := s.store.DB().Exec(stmt)
			require.NoError(t, err)
			_, err = s.appBackupSource(ctx, "web")
			require.Error(t, err)
		})
	}
}

// The three pre-existing engines share the original fixed-order JSON digest.
func TestAppSourceLegacyIdentity(t *testing.T) {
	mysql := mysqlBackupTestServer(t)
	for _, tc := range []struct {
		s           *Server
		id, literal string
	}{
		{mysql, "d1", `["/srv/apps/pg-main","/srv/data/pg","SHA256:test"]`},
		{mysql, "d2", `["/srv/apps/mysql-main","/srv/data/mysql","SHA256:test"]`},
		{redisBackupTestServer(t), "d3", `["/srv/apps/cache","/srv/data/redis","SHA256:test"]`},
	} {
		src, err := tc.s.resolveBackupSource(t.Context(), tc.id)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.literal))), src.Identity)
		require.Empty(t, src.AppFingerprint)
	}
}

func TestAppSourceParameters(t *testing.T) {
	ctx, s := t.Context(), appTestServer(t)
	require.NoError(t, s.store.PutContainerRegistry(ctx, store.ContainerRegistry{ID: "mirror", Name: "mirror", Server: "reg.example:5000", Prefix: "reg.example:5000/team"}))
	const params = `{"image":"reg.example:5000/team/library/nginx:1.27-alpine","server_name":"static.example","data_dir":"/data/opsx-sites/site","html_storage":"volume"}`
	require.NoError(t, s.store.UpdateDeploymentValues(ctx, "web", params))
	src, app, err := s.appLedger(ctx, "web")
	require.NoError(t, err)
	require.Equal(t, apparchive.ScopeVolume, src.Database)
	want := strings.ReplaceAll(builtin.TemplatesFor(builtin.NginxPackageID)["templates/nginx.conf.tmpl"], "{{ .Params.server_name }}", "static.example")
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(want))), app.ConfigSHA256)
	for from, bads := range map[string][]string{
		"team/":             {"team2/", "team/../", "other/"},
		"nginx:1.27-alpine": {"nginx:latest", "notnginx:1.27-alpine"},
		"static.example":    {"foo; include secret", "*.test", "a b", "a\u0000b", "", "foo..bar", "-bad"},
		"volume":            {"", "auto"},
	} {
		for _, bad := range bads {
			require.NoError(t, s.store.UpdateDeploymentValues(ctx, "web", strings.Replace(params, from, bad, 1)))
			_, err = s.appBackupSource(ctx, "web")
			require.Error(t, err, bad)
		}
	}
	bind := strings.Replace(params, "volume", "bind", 1)
	for _, dir := range []string{"/etc", "/", "/data/opsx-sites/other", "/data//opsx-nginx", "/data/opsx-sites/site/..", "/var/lib/opsx-app-restores/other"} {
		require.NoError(t, s.store.UpdateDeploymentValues(ctx, "web", strings.Replace(bind, "/data/opsx-sites/site", dir, 1)))
		_, err = s.appBackupSource(ctx, "web")
		require.Error(t, err, dir)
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
