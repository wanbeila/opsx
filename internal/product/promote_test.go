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

package product

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

const promoBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 1.0.0
components:
  server: { package: server, version: 1.0.0 }
stages:
  - name: app
    components: [server]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
`

const promoBundleNext = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 1.1.0
components:
  server: { package: server, version: 1.1.0 }
stages:
  - name: app
    components: [server]
upgrade:
  from: [">=1.0.0"]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
`

func TestPromotionOffByDefault(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod"}))
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.0.0", stubOpts{})
	putBundle(t, st, "agora", "1.0.0", promoBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	prod, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "prod"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "prod", deploymentByName(t, st, "agora-server@prod").Environment)
}

func TestPromotionRequiresSource(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod", PromoteFrom: "test"}))
	before, err := st.ListDeployments(ctx)
	require.NoError(t, err)

	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	_, err = svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "prod"})
	require.EqualError(t, err, "版本尚未在 test 成功部署")
	after, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, after, len(before))

	require.NoError(t, st.RecordEnvironmentRelease(ctx, "test", "agora", "1.0.0"))
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.0.0", stubOpts{})
	putBundle(t, st, "agora", "1.0.0", promoBundle)
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	prod, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "prod"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	after, err = st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Greater(t, len(after), len(before))
	require.Equal(t, "prod", deploymentByName(t, st, "agora-server@prod").Environment)
}

// TestSameBundleInstallsInSourceAndTarget installs one bundle into the
// source environment and then into the target. Promotion is satisfied by
// the source install, and that install must not occupy the target's
// product or deployment name.
func TestSameBundleInstallsInSourceAndTarget(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod", PromoteFrom: "test"}))
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.0.0", stubOpts{})
	putBundle(t, st, "agora", "1.0.0", promoBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	src, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "test"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, src.Status)

	dst, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "prod"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, dst.Status)

	deps, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	envs := map[string]int{}
	for _, d := range deps {
		envs[d.Environment]++
	}
	require.Equal(t, map[string]int{"test": 1, "prod": 1}, envs)
}

// TestScopedInstallUpgradesByBundleName installs agora into test, where
// the stored id is agora@test, then upgrades that install. The bundle row
// stays agora, so the upgrade must not look the bundle up by the stored id.
// Prod can still install the same 1.0.0 bundle afterwards.
func TestScopedInstallUpgradesByBundleName(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod", PromoteFrom: "test"}))
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.0.0", stubOpts{})
	putStubPackage(t, st, arts, "server", "1.1.0", stubOpts{})
	putBundle(t, st, "agora", "1.0.0", promoBundle)
	putBundle(t, st, "agora", "1.1.0", promoBundleNext)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	src, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "test"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, src.Status)

	require.NoError(t, svc.Upgrade(ctx, src.Name, "1.1.0"))
	upgraded, err := st.GetInstalledProduct(ctx, src.Name)
	require.NoError(t, err)
	require.Equal(t, "1.1.0", upgraded.BundleVersion)

	dst, err := svc.Install(ctx, "agora", "1.0.0", InstallOptions{Topology: "single", Environment: "prod"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, dst.Status)
}
