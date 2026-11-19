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
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
)

// --- upgrade test helpers ---

// agentSpecs returns every spec the fake agent received, in dispatch order.
func agentSpecs(f *fakeAgent) []*agentv1.TaskSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*agentv1.TaskSpec{}, f.specs...)
}

// specUnit returns the systemd unit a spec starts or restarts ("" when
// absent): deploy/upgrade tasks use systemd.start, rollback tasks use
// systemd.restart.
func specUnit(spec *agentv1.TaskSpec) string {
	for _, s := range spec.GetSteps() {
		if s.GetModule() != "systemd.start" && s.GetModule() != "systemd.restart" {
			continue
		}
		var args struct {
			Unit string `json:"unit"`
		}
		if json.Unmarshal(s.GetArgs(), &args) == nil {
			return args.Unit
		}
	}
	return ""
}

// countUnit counts the dispatched specs restarting the given unit.
func countUnit(specs []*agentv1.TaskSpec, unit string) int {
	n := 0
	for _, spec := range specs {
		if specUnit(spec) == unit {
			n++
		}
	}
	return n
}

// isRollbackSpec reports whether the spec is a rollback task: rollback
// builds switch+restart+readiness only, without artifact delivery.
func isRollbackSpec(spec *agentv1.TaskSpec) bool {
	for _, s := range spec.GetSteps() {
		if s.GetModule() == "artifact.fetch" {
			return false
		}
	}
	return true
}

// specRelease returns the release.switch target release of a spec.
func specRelease(spec *agentv1.TaskSpec) string {
	for _, s := range spec.GetSteps() {
		if s.GetModule() != "release.switch" {
			continue
		}
		var args struct {
			Release string `json:"release"`
		}
		if json.Unmarshal(s.GetArgs(), &args) == nil {
			return args.Release
		}
	}
	return ""
}

// stageRecorder wraps a fakeAgent and records the product's CurrentStage
// at every task dispatch, exposing the stage progression of a rollout.
type stageRecorder struct {
	*fakeAgent
	st      *store.Store
	product string
	mu      sync.Mutex
	stages  []string
}

func (r *stageRecorder) RunTask(ctx context.Context, in *agentv1.TaskSpec, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	if p, err := r.st.GetInstalledProduct(ctx, r.product); err == nil {
		r.mu.Lock()
		r.stages = append(r.stages, p.CurrentStage)
		r.mu.Unlock()
	}
	return r.fakeAgent.RunTask(ctx, in, opts...)
}

func (r *stageRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.stages...)
}

func (r *stageRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stages = nil
}

// stubPkg names one component package to register for a test product.
type stubPkg struct {
	name    string
	version string
	opts    stubOpts
}

// setupProduct registers the component packages and the bundle manifest,
// installs it on node-1 through the given sessions and returns the service.
func setupProduct(t *testing.T, st *store.Store, arts *artifact.Service, sessions fakeSessions, manifest, version string, pkgs []stubPkg) *Service {
	t.Helper()
	for _, p := range pkgs {
		putStubPackage(t, st, arts, p.name, p.version, p.opts)
	}
	putBundle(t, st, "agora", version, manifest)
	svc := newTestService(t, st, sessions)
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")
	_, err := svc.Install(context.Background(), "agora", version, InstallOptions{Topology: "single"})
	require.NoError(t, err)
	return svc
}

// bundleWithVersion rewrites the metadata.version of a bundle manifest.
func bundleWithVersion(manifest, version string) string {
	return strings.Replace(manifest, "  version: 2.3.0\n", "  version: "+version+"\n", 1)
}

// --- bundle fixtures ---

// upgradeBundleV1: three components, two stages, no boundary declared.
const upgradeBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0, independent_rollback: true }
  edge:   { package: edge, version: 2.3.0, independent_rollback: true }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web, edge]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
      edge:   { count: 1 }
`

// upgradeBundleV2: from is an OR list (2.3.0 matches the second term only);
// the rollback boundary sits after the backend stage.
const upgradeBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  server: { package: server, version: 1.5.0 }
  web:    { package: web, version: 2.4.0, independent_rollback: true }
  edge:   { package: edge, version: 2.4.0, independent_rollback: true }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web, edge]
upgrade:
  from: [">=2.5.0", ">=2.1.0 <2.4.0"]
  rollback_boundary: after_stage backend
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
      edge:   { count: 1 }
`

// middlewareBundleV1: four components, three stages; the boundary (v2)
// sits after backend so a backend failure is still before the boundary.
const middlewareBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0 }
  redis:    { package: redis, version: 6.2.14 }
  server:   { package: server, version: 1.4.0 }
  web:      { package: web, version: 2.3.0, independent_rollback: true }
stages:
  - name: middleware
    components: [postgres, redis]
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      postgres: { count: 1 }
      redis:    { count: 1 }
      server:   { count: 1 }
      web:      { count: 1 }
`

const middlewareBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  postgres: { package: postgres, version: 17.6.0 }
  redis:    { package: redis, version: 6.2.15 }
  server:   { package: server, version: 1.5.0 }
  web:      { package: web, version: 2.4.0, independent_rollback: true }
stages:
  - name: middleware
    components: [postgres, redis]
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
upgrade:
  from: [">=2.1.0"]
  rollback_boundary: after_stage backend
topologies:
  single:
    nodes: 1
    place:
      postgres: { count: 1 }
      redis:    { count: 1 }
      server:   { count: 1 }
      web:      { count: 1 }
`

// v1Packages / v2Packages register the agora three-component library sets.
func v1Packages() []stubPkg {
	return []stubPkg{
		{"server", "1.4.0", stubOpts{}},
		{"web", "2.3.0", stubOpts{rollback: "switch"}},
		{"edge", "2.3.0", stubOpts{rollback: "switch"}},
	}
}

func v2Packages(edgeReady string) []stubPkg {
	return []stubPkg{
		{"server", "1.5.0", stubOpts{}},
		{"web", "2.4.0", stubOpts{rollback: "switch"}},
		{"edge", "2.4.0", stubOpts{rollback: "switch", readyCmd: edgeReady}},
	}
}

func registerV2(t *testing.T, st *store.Store, arts *artifact.Service, pkgs []stubPkg) {
	t.Helper()
	putBundle(t, st, "agora", "2.4.0", upgradeBundleV2)
	for _, p := range pkgs {
		putStubPackage(t, st, arts, p.name, p.version, p.opts)
	}
}

// --- tests ---

func TestUpgradeStagesOrder(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	rec := &stageRecorder{fakeAgent: agent, st: st, product: "agora"}
	sessions := fakeSessions{"node-1": rec}
	svc := setupProduct(t, st, arts, sessions, upgradeBundleV1, "2.3.0", v1Packages())
	registerV2(t, st, arts, v2Packages("true"))
	ctx := context.Background()

	rec.reset()
	require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))

	// One upgrade task per component, dispatched in stage order while
	// CurrentStage advances backend -> frontend (specs[0:3] are the
	// install tasks).
	require.Equal(t, []string{"backend", "frontend", "frontend"}, rec.recorded())
	specs := agentSpecs(agent)
	require.Len(t, specs, 6)
	require.Equal(t, "opsx-server.service", specUnit(specs[3]))
	require.Equal(t, "opsx-web.service", specUnit(specs[4]))
	require.Equal(t, "opsx-edge.service", specUnit(specs[5]))

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.4.0", prod.BundleVersion)
	require.Empty(t, prod.CurrentStage)
	require.Empty(t, prod.Error)

	// Components run the new version and remember the previous one.
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	require.Equal(t, "1.5.0", sc.CurrentVersion)
	require.Equal(t, "1.4.0", sc.PreviousVersion)
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, "2.4.0", wc.CurrentVersion)
	require.Equal(t, "2.3.0", wc.PreviousVersion)

	// The deployment record is rebound to the new package.
	serverDep := deploymentByName(t, st, "agora-server")
	require.Equal(t, "server-1.5.0-1", serverDep.PackageID)
}

func TestUpgradeFromConstraint(t *testing.T) {
	ctx := context.Background()

	t.Run("rejected below from range", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		agent := &fakeAgent{}
		svc := setupProduct(t, st, arts, fakeSessions{"node-1": agent},
			bundleWithVersion(upgradeBundleV1, "2.0.0"), "2.0.0", v1Packages())
		registerV2(t, st, arts, v2Packages("true"))

		err := svc.Upgrade(ctx, "agora", "2.4.0")
		require.Error(t, err)
		require.Contains(t, err.Error(), "upgrade.from")
		require.Contains(t, err.Error(), "2.0.0")

		// Preflight failure leaves the product untouched.
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.0.0", prod.BundleVersion)
		require.Len(t, agentSpecs(agent), 3, "no upgrade task may be dispatched")
	})

	t.Run("any from term satisfied passes", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		// 2.2.0 fails the first term (>=2.5.0) but satisfies the second
		// (>=2.1.0 <2.4.0): the from list is OR.
		svc := setupProduct(t, st, arts, fakeSessions{"node-1": &fakeAgent{}},
			bundleWithVersion(upgradeBundleV1, "2.2.0"), "2.2.0", v1Packages())
		registerV2(t, st, arts, v2Packages("true"))

		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.4.0", prod.BundleVersion)
	})
}

func TestUpgradeFailureBeforeBoundaryRollsAll(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{failIf: healthFalseSpec}
	sessions := fakeSessions{"node-1": agent}
	svc := setupProduct(t, st, arts, sessions, middlewareBundleV1, "2.3.0", []stubPkg{
		{"postgres", "17.5.0", stubOpts{}},
		{"redis", "6.2.14", stubOpts{}},
		{"server", "1.4.0", stubOpts{}},
		{"web", "2.3.0", stubOpts{rollback: "switch"}},
	})
	putBundle(t, st, "agora", "2.4.0", middlewareBundleV2)
	putStubPackage(t, st, arts, "postgres", "17.6.0", stubOpts{})
	putStubPackage(t, st, arts, "redis", "6.2.15", stubOpts{})
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{readyCmd: "false"})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
	ctx := context.Background()

	err := svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusFailed, prod.Status)
	require.Equal(t, "backend", prod.CurrentStage)
	require.NotEmpty(t, prod.Error)
	require.Equal(t, "2.3.0", prod.BundleVersion, "bundle version only advances on full success")

	// The failed server component auto-rolled back inside deployment.Upgrade.
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRolledBack, sc.Status)
	require.Equal(t, "1.4.0", sc.CurrentVersion)

	// Both middleware components were upgraded before the failure and are
	// rolled back by the product layer (before the boundary).
	pc := componentState(t, st, "agora", "postgres")
	require.Equal(t, store.ProductComponentStatusRolledBack, pc.Status)
	require.Equal(t, "17.5.0", pc.CurrentVersion)
	require.Empty(t, pc.PreviousVersion)
	rc := componentState(t, st, "agora", "redis")
	require.Equal(t, store.ProductComponentStatusRolledBack, rc.Status)
	require.Equal(t, "6.2.14", rc.CurrentVersion)

	// The untouched frontend component keeps its old version.
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRunning, wc.Status)
	require.Equal(t, "2.3.0", wc.CurrentVersion)
	require.Empty(t, wc.PreviousVersion)

	// Task order: 4 installs, postgres upgrade, redis upgrade, failed
	// server upgrade, server auto rollback, then the product-layer
	// rollback in REVERSE upgrade order (redis before postgres).
	specs := agentSpecs(agent)
	require.Len(t, specs, 10)
	require.True(t, isRollbackSpec(specs[7]), "server auto rollback")
	require.Equal(t, "opsx-server.service", specUnit(specs[7]))
	require.True(t, isRollbackSpec(specs[8]))
	require.Equal(t, "opsx-redis.service", specUnit(specs[8]), "reverse order: redis first")
	require.True(t, isRollbackSpec(specs[9]))
	require.Equal(t, "opsx-postgres.service", specUnit(specs[9]), "reverse order: postgres last")
	require.Contains(t, specRelease(specs[9]), "17.5.0-1", "rollback switches to the old release")
}

// failAfterBoundary installs the three-component product and fails the
// edge upgrade in the frontend stage (past the backend boundary): server
// stays on the new version, web is rolled back by the product layer
// (independent), edge auto-rolls back inside deployment.Upgrade.
func failAfterBoundary(t *testing.T) (*store.Store, *Service, fakeSessions, *fakeAgent) {
	t.Helper()
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{failIf: healthFalseSpec}
	sessions := fakeSessions{"node-1": agent}
	svc := setupProduct(t, st, arts, sessions, upgradeBundleV1, "2.3.0", v1Packages())
	registerV2(t, st, arts, v2Packages("false"))
	require.Error(t, svc.Upgrade(context.Background(), "agora", "2.4.0"))
	return st, svc, sessions, agent
}

func TestUpgradeFailureAfterBoundaryOnlyIndependent(t *testing.T) {
	st, _, _, agent := failAfterBoundary(t)
	ctx := context.Background()

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusFailed, prod.Status)
	require.Equal(t, "frontend", prod.CurrentStage)
	require.Equal(t, "2.3.0", prod.BundleVersion)

	// Non-independent server keeps the new version, running untouched.
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	require.Equal(t, "1.5.0", sc.CurrentVersion)
	require.Equal(t, "1.4.0", sc.PreviousVersion)

	// Independent web was upgraded before the failure: the product layer
	// rolls it back past the boundary.
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRolledBack, wc.Status)
	require.Equal(t, "2.3.0", wc.CurrentVersion)
	require.Empty(t, wc.PreviousVersion)

	// Failed edge auto-rolled back inside deployment.Upgrade (switch).
	ec := componentState(t, st, "agora", "edge")
	require.Equal(t, store.ProductComponentStatusRolledBack, ec.Status)
	require.Equal(t, "2.3.0", ec.CurrentVersion)

	// No rollback task may touch the non-independent server.
	specs := agentSpecs(agent)
	require.Equal(t, 2, countUnit(specs, "opsx-server.service"), "install + upgrade only")
	require.Equal(t, 3, countUnit(specs, "opsx-web.service"), "install + upgrade + product rollback")
	require.Equal(t, 3, countUnit(specs, "opsx-edge.service"), "install + failed upgrade + auto rollback")

	// The server node still runs the new release.
	serverDep := deploymentByName(t, st, "agora-server")
	nodes, err := st.ListDeploymentNodes(ctx, serverDep.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, store.DeploymentNodeStatusRunning, nodes[0].Status)
	require.Equal(t, "1.5.0", nodes[0].CurrentVersion)
}

func TestBoundaryRollbackGating(t *testing.T) {
	st, svc, sessions, _ := failAfterBoundary(t)
	ctx := context.Background()

	// Past the boundary a non-independent component must not be rolled
	// back: old data formats against new libraries would corrupt state.
	err := svc.RollbackComponent(ctx, "agora", "server")
	require.Error(t, err)
	require.Contains(t, err.Error(), "越过回滚边界，只能修复后继续或恢复备份")
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, "1.5.0", sc.CurrentVersion, "server must stay on the new version")

	// Repair (healthy agent) and resume to a fully running product.
	sessions["node-1"] = &fakeAgent{}
	require.NoError(t, svc.Resume(ctx, "agora"))
	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.4.0", prod.BundleVersion)

	// A completed product is past every boundary: the gate still applies.
	err = svc.RollbackComponent(ctx, "agora", "server")
	require.Error(t, err)
	require.Contains(t, err.Error(), "越过回滚边界，只能修复后继续或恢复备份")

	// Independent components may be rolled back individually.
	require.NoError(t, svc.RollbackComponent(ctx, "agora", "web"))
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRolledBack, wc.Status)
	require.Equal(t, "2.3.0", wc.CurrentVersion)
	require.Empty(t, wc.PreviousVersion)

	// A component without a previous version cannot be rolled back.
	err = svc.RollbackComponent(ctx, "agora", "web")
	require.Error(t, err)
}

func TestRollbackComponentBeforeBoundaryRetry(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	// Fail the server upgrade (readiness "false") AND the product-layer
	// rollback of redis (a rollback task restarting opsx-redis).
	agent := &fakeAgent{failIf: func(spec *agentv1.TaskSpec) bool {
		return healthFalseSpec(spec) || (isRollbackSpec(spec) && specUnit(spec) == "opsx-redis.service")
	}}
	sessions := fakeSessions{"node-1": agent}
	svc := setupProduct(t, st, arts, sessions, middlewareBundleV1, "2.3.0", []stubPkg{
		{"postgres", "17.5.0", stubOpts{}},
		{"redis", "6.2.14", stubOpts{}},
		{"server", "1.4.0", stubOpts{}},
		{"web", "2.3.0", stubOpts{rollback: "switch"}},
	})
	putBundle(t, st, "agora", "2.4.0", middlewareBundleV2)
	putStubPackage(t, st, arts, "postgres", "17.6.0", stubOpts{})
	putStubPackage(t, st, arts, "redis", "6.2.15", stubOpts{})
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{readyCmd: "false"})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
	ctx := context.Background()

	require.Error(t, svc.Upgrade(ctx, "agora", "2.4.0"))

	// redis's automatic rollback failed: it stays failed on the new
	// version with the previous one remembered for a manual retry.
	rc := componentState(t, st, "agora", "redis")
	require.Equal(t, store.ProductComponentStatusFailed, rc.Status)
	require.Equal(t, "6.2.15", rc.CurrentVersion)
	require.Equal(t, "6.2.14", rc.PreviousVersion)
	// postgres rolled back fine.
	pc := componentState(t, st, "agora", "postgres")
	require.Equal(t, store.ProductComponentStatusRolledBack, pc.Status)

	// Before the boundary a failed product may roll back any upgraded
	// component: retry redis with a healthy agent.
	sessions["node-1"] = &fakeAgent{}
	require.NoError(t, svc.RollbackComponent(ctx, "agora", "redis"))
	rc = componentState(t, st, "agora", "redis")
	require.Equal(t, store.ProductComponentStatusRolledBack, rc.Status)
	require.Equal(t, "6.2.14", rc.CurrentVersion)
	require.Empty(t, rc.PreviousVersion)
}

func TestResumeSkipsSucceededStages(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{failIf: healthFalseSpec}
	sessions := fakeSessions{"node-1": agent}
	svc := setupProduct(t, st, arts, sessions, upgradeBundleV1, "2.3.0", v1Packages())
	registerV2(t, st, arts, v2Packages("false"))
	ctx := context.Background()

	require.Error(t, svc.Upgrade(ctx, "agora", "2.4.0"))
	serverTasks := countUnit(agentSpecs(agent), "opsx-server.service")
	require.Equal(t, 2, serverTasks, "install + upgrade before the failure")

	// Repair: a healthy agent takes over; the recorder observes the
	// stages the resume actually dispatches.
	healthy := &fakeAgent{}
	rec := &stageRecorder{fakeAgent: healthy, st: st, product: "agora"}
	sessions["node-1"] = rec
	require.NoError(t, svc.Resume(ctx, "agora"))

	// The succeeded backend stage is not replayed: no new server task.
	require.Equal(t, serverTasks, countUnit(agentSpecs(agent), "opsx-server.service"))
	require.Equal(t, 0, countUnit(agentSpecs(healthy), "opsx-server.service"))
	// Only the failed frontend stage reruns (web + edge).
	require.Equal(t, []string{"frontend", "frontend"}, rec.recorded())
	require.Equal(t, 2, len(agentSpecs(healthy)))

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.4.0", prod.BundleVersion)
	require.Empty(t, prod.CurrentStage)
	for _, comp := range []string{"server", "web", "edge"} {
		cs := componentState(t, st, "agora", comp)
		require.Equal(t, store.ProductComponentStatusRunning, cs.Status, comp)
	}

	// Resume is only valid on failed products.
	err = svc.Resume(ctx, "agora")
	require.Error(t, err)

	// awaiting_backup is owned by the backup-confirmation flow (Task 7):
	// Resume must refuse it.
	prod.Status = store.ProductStatusAwaitingBackup
	require.NoError(t, st.UpdateInstalledProduct(ctx, prod))
	err = svc.Resume(ctx, "agora")
	require.Error(t, err)
	require.Contains(t, err.Error(), "备份")
}

func TestResumeWithoutUpgradeSignals(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	// Install fails in the frontend stage: no component was ever
	// upgraded, so there is no upgrade target to resume.
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{rollback: "switch"})
	putStubPackage(t, st, arts, "edge", "2.3.0", stubOpts{rollback: "switch", readyCmd: "false"})
	putBundle(t, st, "agora", "2.3.0", upgradeBundleV1)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{failIf: healthFalseSpec}})
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)
	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusFailed, prod.Status)

	err = svc.Resume(ctx, "agora")
	require.Error(t, err)
	require.Contains(t, err.Error(), "Upgrade")
}

func TestIndependentRollbackRequiresSwitch(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupProduct(t, st, arts, fakeSessions{"node-1": agent}, upgradeBundleV1, "2.3.0", v1Packages())
	// The v2 web package declares restore_required while the bundle
	// marks web independent_rollback: the upgrade preflight must reject.
	putBundle(t, st, "agora", "2.4.0", upgradeBundleV2)
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "restore_required"})
	putStubPackage(t, st, arts, "edge", "2.4.0", stubOpts{rollback: "switch"})
	ctx := context.Background()

	err := svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)
	require.Contains(t, err.Error(), "independent_rollback")
	require.Contains(t, err.Error(), "switch")

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.3.0", prod.BundleVersion)
	require.Len(t, agentSpecs(agent), 3, "no upgrade task may be dispatched")
}

func TestUpgradeRouteConflictBlocks(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupProduct(t, st, arts, fakeSessions{"node-1": agent}, upgradeBundleV1, "2.3.0", v1Packages())
	putBundle(t, st, "agora", "2.4.0", upgradeBundleV2)
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{routes: []string{"/system-api/"}})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
	putStubPackage(t, st, arts, "edge", "2.4.0", stubOpts{rollback: "switch"})
	ctx := context.Background()

	// A customer route registered after the install collides with the
	// new server package's route: the upgrade preflight must block.
	require.NoError(t, st.CreateGatewayRoute(ctx, store.GatewayRouteRecord{
		Name: "legacy-api", Host: "", Path: "/system-api/", Port: 8080, Upstream: "legacy",
	}))

	err := svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)
	require.Contains(t, err.Error(), "conflict")

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.3.0", prod.BundleVersion)
	require.Len(t, agentSpecs(agent), 3, "no upgrade task may be dispatched")
}

func TestUpgradeStatusGates(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	svc := setupProduct(t, st, arts, fakeSessions{"node-1": &fakeAgent{}}, upgradeBundleV1, "2.3.0", v1Packages())
	registerV2(t, st, arts, v2Packages("true"))
	ctx := context.Background()

	for _, status := range []string{store.ProductStatusInstalling, store.ProductStatusUpgrading, store.ProductStatusAwaitingBackup} {
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		prod.Status = status
		require.NoError(t, st.UpdateInstalledProduct(ctx, prod))
		err = svc.Upgrade(ctx, "agora", "2.4.0")
		require.Error(t, err, status)
		err = svc.RollbackComponent(ctx, "agora", "server")
		require.Error(t, err, status)
	}
}
