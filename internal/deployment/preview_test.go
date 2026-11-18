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

package deployment

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
)

// previewModules lists the module names of a plan's step summaries.
func previewModules(plan *DeployPlan) []string {
	out := make([]string, 0, len(plan.Steps))
	for _, s := range plan.Steps {
		out = append(out, s.Module)
	}
	return out
}

func TestPreviewRendersFiles(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
		Values:  `{"greeting":"howdy"}`,
	}))

	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)

	// Every template is rendered with the deployment values; the unit
	// references the current symlink.
	require.Len(t, plan.Files, 2)
	byPath := map[string]string{}
	for _, f := range plan.Files {
		require.NotContains(t, f.Content, "{{", "file %s", f.Path)
		byPath[f.Path] = f.Content
	}
	require.Equal(t, "greeting=howdy\nversion=1.0.0\n", byPath["/opt/opsx/apps/myapp/shared/app.conf"])
	unit := byPath["/opt/opsx/apps/myapp/releases/1.0.0-1/units/opsx-testapp.service"]
	require.Contains(t, unit, "ExecStart=/opt/opsx/apps/myapp/current/bin/app")

	// The full step sequence is summarized with JSON args.
	require.Equal(t, []string{
		"artifact.fetch", "file.extract",
		"file.write", "file.write",
		"release.switch",
		"systemd.install", "systemd.start",
		"health.wait",
	}, previewModules(plan))
	for _, s := range plan.Steps {
		require.NotEmpty(t, s.ID)
		require.True(t, json.Valid(s.Args), "step %s args must be JSON", s.ID)
	}

	// Preflight comes from the package declaration.
	require.Len(t, plan.Preflight, 1)
	require.Equal(t, "clock", plan.Preflight[0].Type)
}

func TestPreviewListsChanges(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))

	// Before any deploy: a first install.
	plan, err := svc.Preview(ctx, "dep-1", v1)
	require.NoError(t, err)
	require.Contains(t, plan.Changes, "首次部署 1.0.0")

	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	// Cross-version: an upgrade description plus every rendered file as a
	// new/changed file candidate; artifact steps are kept.
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	plan, err = svc.Preview(ctx, "dep-1", v2)
	require.NoError(t, err)
	require.Contains(t, plan.Changes, "升级到 2.0.0")
	require.Contains(t, plan.Changes, "新文件/变更文件: /opt/opsx/apps/myapp/shared/app.conf")
	require.Contains(t, plan.Changes, "新文件/变更文件: /opt/opsx/apps/myapp/releases/2.0.0-1/units/opsx-testapp.service")
	require.Contains(t, previewModules(plan), "artifact.fetch")
	require.Contains(t, previewModules(plan), "file.extract")
}

func TestPreviewConfigOnlySkipsArtifacts(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	// Same version: config-only. Artifact delivery steps are skipped, the
	// switch/restart/health flow and the rendered files remain.
	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)
	for _, m := range previewModules(plan) {
		require.NotContains(t, []string{"artifact.fetch", "file.extract", "docker.load"}, m)
	}
	require.Equal(t, []string{
		"file.write", "file.write",
		"release.switch",
		"systemd.install", "systemd.start",
		"health.wait",
	}, previewModules(plan))
	require.Contains(t, plan.Changes, "仅配置变更（版本 1.0.0 不变）")
	require.NotContains(t, plan.Changes, "升级到 1.0.0")
	require.Len(t, plan.Files, 2, "config files are still rendered")
}

func TestPreviewCompose(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putComposePackage(t, st, arts, "testcache")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "cache", PackageID: v1, Runtime: "compose",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	t.Run("config only skips image delivery", func(t *testing.T) {
		plan, err := svc.Preview(ctx, "dep-1", v1)
		require.NoError(t, err)
		for _, m := range previewModules(plan) {
			require.NotContains(t, []string{"artifact.fetch", "docker.load"}, m)
		}
		require.Equal(t, []string{"file.write", "release.switch", "compose.up", "health.wait"}, previewModules(plan))
		require.Contains(t, plan.Changes, "仅配置变更（版本 1.0.0 不变）")
	})

	t.Run("cross version lists images", func(t *testing.T) {
		v2 := putComposePackageOpts(t, st, arts, "testcache", "2.0.0", "switch", "true")
		plan, err := svc.Preview(ctx, "dep-1", v2)
		require.NoError(t, err)
		require.Contains(t, previewModules(plan), "artifact.fetch")
		require.Contains(t, previewModules(plan), "docker.load")
		require.Contains(t, plan.Changes, "升级到 2.0.0")
		require.Contains(t, plan.Changes, "新镜像: redis:7")
		require.Contains(t, plan.Changes, "新文件/变更文件: /opt/opsx/apps/cache/releases/2.0.0-1/docker-compose.yml")
	})
}

func TestPreviewNoNodesUsesFallbackPlatform(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{})
	ctx := context.Background()
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"group":"empty"}`,
	}))

	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)
	require.Contains(t, plan.Changes, "首次部署 1.0.0")
	require.NotEmpty(t, plan.Steps)
	require.NotEmpty(t, plan.Files)
}

func TestPreviewErrors(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{})
	ctx := context.Background()
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))

	_, err := svc.Preview(ctx, "missing", pkgID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.Preview(ctx, "dep-1", "missing-pkg")
	require.Error(t, err)
}
