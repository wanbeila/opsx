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
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
)

// --- backup test helpers ---

// putExternalOutputs registers an external service with a custom outputs
// JSON section (putExternal hardcodes "{}").
func putExternalOutputs(t *testing.T, st *store.Store, name, provides, version, outputs string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, st.CreateExternalService(context.Background(), store.ExternalServiceRecord{
		Name: name, Provides: provides, Version: version, Outputs: outputs, Health: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
}

// setupBackupProduct installs the agora product with the postgres component
// replaced by the customer-pg external service: server and web both bind
// db -> customer-pg through the replacement rewrite. Only server and web
// dispatch install tasks (postgres is external).
func setupBackupProduct(t *testing.T, st *store.Store, arts *artifact.Service, sessions fakeSessions, outputs string) *Service {
	t.Helper()
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{rollback: "switch"})
	putBundle(t, st, "agora", "2.3.0", backupBundleV1)
	putExternalOutputs(t, st, "customer-pg", "postgres", "17.5", outputs)
	svc := newTestService(t, st, sessions)
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")
	_, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{
		Topology:     "single",
		Replacements: map[string]string{"postgres": "customer-pg"},
	})
	require.NoError(t, err)
	return svc
}

// registerBackupV2 registers the 2.4.0 bundle whose server package declares
// upgrade.before: [backup] while bound to the external postgres.
func registerBackupV2(t *testing.T, st *store.Store, arts *artifact.Service) {
	t.Helper()
	putBundle(t, st, "agora", "2.4.0", backupBundleV2)
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{before: []string{"backup"}})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
}

// --- bundle fixtures ---

// backupBundleV1: postgres is replaceable_by_external; server and web bind
// db -> postgres (rewritten to the external service at install).
const backupBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0, replaceable_by_external: true }
  server:   { package: server, version: 1.4.0 }
  web:      { package: web, version: 2.3.0, independent_rollback: true }
bindings:
  server:
    db: postgres
  web:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      postgres: { count: 1 }
      server:   { count: 1 }
      web:      { count: 1 }
`

const backupBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  postgres: { package: postgres, version: 17.6.0, replaceable_by_external: true }
  server:   { package: server, version: 1.5.0 }
  web:      { package: web, version: 2.4.0, independent_rollback: true }
bindings:
  server:
    db: postgres
  web:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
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
      server:   { count: 1 }
      web:      { count: 1 }
`

// multiBackupBundleV1/V2: two components in ONE stage, each bound to its own
// external service, both declaring upgrade.before: [backup] in v2.
const multiBackupBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  pg1:    { package: pg1, version: 17.5.0, replaceable_by_external: true }
  pg2:    { package: pg2, version: 17.5.0, replaceable_by_external: true }
  server: { package: server, version: 1.4.0 }
  worker: { package: worker, version: 1.4.0 }
bindings:
  server:
    db: pg1
  worker:
    db: pg2
stages:
  - name: middleware
    components: [pg1, pg2]
  - name: backend
    components: [server, worker]
topologies:
  single:
    nodes: 1
    place:
      pg1:    { count: 1 }
      pg2:    { count: 1 }
      server: { count: 1 }
      worker: { count: 1 }
`

const multiBackupBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  pg1:    { package: pg1, version: 17.6.0, replaceable_by_external: true }
  pg2:    { package: pg2, version: 17.6.0, replaceable_by_external: true }
  server: { package: server, version: 1.5.0 }
  worker: { package: worker, version: 1.5.0 }
bindings:
  server:
    db: pg1
  worker:
    db: pg2
stages:
  - name: middleware
    components: [pg1, pg2]
  - name: backend
    components: [server, worker]
upgrade:
  from: [">=2.1.0"]
topologies:
  single:
    nodes: 1
    place:
      pg1:    { count: 1 }
      pg2:    { count: 1 }
      server: { count: 1 }
      worker: { count: 1 }
`

// --- tests ---

func TestAwaitingBackupBlocksUntilConfirmed(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{"database":"agora_prod"}`)
	registerBackupV2(t, st, arts)
	ctx := context.Background()

	// The upgrade pauses (nil error, not a failure): server needs an
	// external backup before its package may run.
	require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
	require.Equal(t, "backend", prod.CurrentStage)
	require.Equal(t, "2.3.0", prod.BundleVersion, "bundle version only advances on full success")
	require.Empty(t, prod.Error)

	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusAwaitingBackup, sc.Status)
	require.Equal(t, "1.4.0", sc.CurrentVersion)
	require.Empty(t, sc.PreviousVersion)
	// The later-stage component is untouched; the replaced one is skipped.
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRunning, wc.Status)
	require.Equal(t, "2.3.0", wc.CurrentVersion)
	pc := componentState(t, st, "agora", "postgres")
	require.Equal(t, store.ProductComponentStatusRunning, pc.Status)
	require.Equal(t, "17.5", pc.CurrentVersion)
	require.Len(t, agentSpecs(agent), 2, "only the install tasks; no upgrade dispatched while paused")

	// Resume refuses the awaiting_backup state: backups must be confirmed.
	err = svc.Resume(ctx, "agora")
	require.Error(t, err)
	require.Contains(t, err.Error(), "备份")
	// Upgrade refuses it too (status gate).
	require.Error(t, svc.Upgrade(ctx, "agora", "2.4.0"))

	// Confirming with an empty backup ID or operator is rejected.
	require.Error(t, svc.ConfirmBackup(ctx, "agora", "server", "", "dba-zhang"))
	require.Error(t, svc.ConfirmBackup(ctx, "agora", "server", "agora-20261119.dump", ""))
	// A component that is not awaiting backup cannot be confirmed.
	require.Error(t, svc.ConfirmBackup(ctx, "agora", "web", "agora-20261119.dump", "dba-zhang"))
	prod, err = st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
	require.Len(t, agentSpecs(agent), 2, "rejected confirmations dispatch nothing")

	// A valid confirmation continues the upgrade to a running product.
	require.NoError(t, svc.ConfirmBackup(ctx, "agora", "server", "agora-20261119.dump", "dba-zhang"))
	prod, err = st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.4.0", prod.BundleVersion)
	require.Empty(t, prod.CurrentStage)
	require.Empty(t, prod.Error)
	sc = componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	require.Equal(t, "1.5.0", sc.CurrentVersion)
	require.Equal(t, "1.4.0", sc.PreviousVersion)
	wc = componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRunning, wc.Status)
	require.Equal(t, "2.4.0", wc.CurrentVersion)
	require.Equal(t, "2.3.0", wc.PreviousVersion)

	specs := agentSpecs(agent)
	require.Len(t, specs, 4, "install x2 + upgrade x2")
	require.Equal(t, "opsx-server.service", specUnit(specs[2]))
	require.Equal(t, "opsx-web.service", specUnit(specs[3]))

	// Once running, further confirmations are rejected.
	require.Error(t, svc.ConfirmBackup(ctx, "agora", "server", "agora-20261119.dump", "dba-zhang"))
}

func TestConfirmBackupRequiresID(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{}`)
	registerBackupV2(t, st, arts)
	ctx := context.Background()
	require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))

	// Empty (or whitespace-only) backup ID and operator are rejected
	// before any state change.
	for _, tc := range []struct{ backupID, operator string }{
		{"", "dba-zhang"},
		{"   ", "dba-zhang"},
		{"agora-20261119.dump", ""},
		{"agora-20261119.dump", "  "},
	} {
		err := svc.ConfirmBackup(ctx, "agora", "server", tc.backupID, tc.operator)
		require.Error(t, err, "backupID=%q operator=%q", tc.backupID, tc.operator)
	}
	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
	require.Equal(t, store.ProductComponentStatusAwaitingBackup, componentState(t, st, "agora", "server").Status)
	require.Len(t, agentSpecs(agent), 2)

	// Unknown product / component surface store errors.
	require.Error(t, svc.ConfirmBackup(ctx, "missing", "server", "bk", "dba"))
	require.Error(t, svc.ConfirmBackup(ctx, "agora", "missing", "bk", "dba"))

	// The minimal valid confirmation succeeds.
	require.NoError(t, svc.ConfirmBackup(ctx, "agora", "server", "bk-001", "dba"))
	prod, err = st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
}

func TestPendingBackupsListsDatabase(t *testing.T) {
	ctx := context.Background()

	t.Run("outputs database", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": &fakeAgent{}},
			`{"host":"10.20.0.15","port":5432,"database":"agora_prod"}`)
		registerBackupV2(t, st, arts)

		// Not paused yet: listing pending backups is rejected.
		_, err := svc.PendingBackups(ctx, "agora")
		require.Error(t, err)

		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
		reqs, err := svc.PendingBackups(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, []BackupRequest{
			{Component: "server", ExternalService: "customer-pg", Database: "agora_prod"},
		}, reqs)
	})

	t.Run("missing database falls back to component name", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": &fakeAgent{}}, `{"host":"10.20.0.15"}`)
		registerBackupV2(t, st, arts)
		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))

		reqs, err := svc.PendingBackups(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, []BackupRequest{
			{Component: "server", ExternalService: "customer-pg", Database: "server"},
		}, reqs)
	})
}

func TestConfirmBackupContinuesStage(t *testing.T) {
	ctx := context.Background()

	t.Run("all stage components marked before pause", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		agent := &fakeAgent{}
		rec := &stageRecorder{fakeAgent: agent, st: st, product: "agora"}
		putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
		putStubPackage(t, st, arts, "worker", "1.4.0", stubOpts{})
		putBundle(t, st, "agora", "2.3.0", multiBackupBundleV1)
		putExternalOutputs(t, st, "ext-pg1", "postgres", "17.5", `{"database":"db1"}`)
		putExternalOutputs(t, st, "ext-pg2", "postgres", "17.5", `{}`)
		svc := newTestService(t, st, fakeSessions{"node-1": rec})
		createNode(t, st, "node-1")
		saveFacts(t, st, "node-1")
		_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
			Topology:     "single",
			Replacements: map[string]string{"pg1": "ext-pg1", "pg2": "ext-pg2"},
		})
		require.NoError(t, err)
		putBundle(t, st, "agora", "2.4.0", multiBackupBundleV2)
		putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{before: []string{"backup"}})
		putStubPackage(t, st, arts, "worker", "1.5.0", stubOpts{before: []string{"backup"}})

		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
		require.Equal(t, "backend", prod.CurrentStage)
		// BOTH components of the stage are marked before the pause.
		require.Equal(t, store.ProductComponentStatusAwaitingBackup, componentState(t, st, "agora", "server").Status)
		require.Equal(t, store.ProductComponentStatusAwaitingBackup, componentState(t, st, "agora", "worker").Status)
		require.Len(t, agentSpecs(agent), 2, "no upgrade task before every backup is confirmed")

		reqs, err := svc.PendingBackups(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, []BackupRequest{
			{Component: "server", ExternalService: "ext-pg1", Database: "db1"},
			{Component: "worker", ExternalService: "ext-pg2", Database: "worker"},
		}, reqs)

		// Confirming one component keeps the product paused.
		require.NoError(t, svc.ConfirmBackup(ctx, "agora", "server", "bk-server", "dba"))
		prod, err = st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
		require.Equal(t, store.ProductComponentStatusAwaitingBackup, componentState(t, st, "agora", "worker").Status)
		require.Error(t, svc.Resume(ctx, "agora"))
		require.Len(t, agentSpecs(agent), 2, "still nothing dispatched")

		// The last confirmation runs the whole stage.
		rec.reset()
		require.NoError(t, svc.ConfirmBackup(ctx, "agora", "worker", "bk-worker", "dba"))
		require.Equal(t, []string{"backend", "backend"}, rec.recorded())
		specs := agentSpecs(agent)
		require.Len(t, specs, 4)
		require.Equal(t, "opsx-server.service", specUnit(specs[2]))
		require.Equal(t, "opsx-worker.service", specUnit(specs[3]))
		prod, err = st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.4.0", prod.BundleVersion)
		for _, comp := range []string{"server", "worker"} {
			cs := componentState(t, st, "agora", comp)
			require.Equal(t, store.ProductComponentStatusRunning, cs.Status, comp)
			require.Equal(t, "1.5.0", cs.CurrentVersion, comp)
			require.Equal(t, "1.4.0", cs.PreviousVersion, comp)
		}
	})

	t.Run("pause after a succeeded stage recovers the target", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		agent := &fakeAgent{}
		svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{"database":"agora_prod"}`)
		// This time the WEB package (frontend stage) declares the backup
		// requirement: the backend stage succeeds first, so the target
		// version must be recovered from the upgraded server's state.
		putBundle(t, st, "agora", "2.4.0", backupBundleV2)
		putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{})
		putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch", before: []string{"backup"}})

		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusAwaitingBackup, prod.Status)
		require.Equal(t, "frontend", prod.CurrentStage)
		sc := componentState(t, st, "agora", "server")
		require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
		require.Equal(t, "1.5.0", sc.CurrentVersion, "backend stage already upgraded")
		require.Equal(t, "1.4.0", sc.PreviousVersion)
		require.Equal(t, store.ProductComponentStatusAwaitingBackup, componentState(t, st, "agora", "web").Status)
		require.Equal(t, 2, countUnit(agentSpecs(agent), "opsx-server.service"), "install + upgrade")
		require.Equal(t, 1, countUnit(agentSpecs(agent), "opsx-web.service"), "install only")

		reqs, err := svc.PendingBackups(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, []BackupRequest{
			{Component: "web", ExternalService: "customer-pg", Database: "agora_prod"},
		}, reqs)

		require.NoError(t, svc.ConfirmBackup(ctx, "agora", "web", "bk-web", "dba"))
		prod, err = st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.4.0", prod.BundleVersion)
		// The succeeded backend stage is not replayed.
		require.Equal(t, 2, countUnit(agentSpecs(agent), "opsx-server.service"))
		require.Equal(t, 2, countUnit(agentSpecs(agent), "opsx-web.service"), "install + upgrade after confirmation")
	})
}
