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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestPlanTimeline(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{"database":"agora_prod"}`)
	registerBackupV2(t, st, arts)
	ctx := context.Background()

	plan, err := svc.Plan(ctx, "agora", "2.4.0")
	require.NoError(t, err)
	require.Equal(t, "agora", plan.Product)
	require.Equal(t, "2.3.0", plan.FromVersion)
	require.Equal(t, "2.4.0", plan.ToVersion)
	require.Empty(t, plan.RouteConflicts)

	require.Len(t, plan.Stages, 3)
	require.Equal(t, "middleware", plan.Stages[0].Name)
	require.Equal(t, "backend", plan.Stages[1].Name)
	require.Equal(t, "frontend", plan.Stages[2].Name)
	// The rollback boundary sits after the backend stage (D-31 timeline).
	require.False(t, plan.Stages[0].BoundaryAfter)
	require.True(t, plan.Stages[1].BoundaryAfter)
	require.False(t, plan.Stages[2].BoundaryAfter)

	// The replaced component is not upgraded: its version stays external.
	require.Len(t, plan.Stages[0].Components, 1)
	pg := plan.Stages[0].Components[0]
	require.Equal(t, "postgres", pg.Component)
	require.Equal(t, "17.5", pg.FromVersion)
	require.Equal(t, "17.5", pg.ToVersion)
	require.Empty(t, pg.Rollback)
	require.Empty(t, pg.NewRequiredParams)
	require.Empty(t, pg.Backups)

	// The backup-requiring component lists its external database.
	require.Len(t, plan.Stages[1].Components, 1)
	sc := plan.Stages[1].Components[0]
	require.Equal(t, PlanComponent{
		Component:   "server",
		FromVersion: "1.4.0",
		ToVersion:   "1.5.0",
		Rollback:    "switch", // omitted upgrade.rollback defaults to switch
		Backups: []BackupRequest{
			{Component: "server", ExternalService: "customer-pg", Database: "agora_prod"},
		},
	}, sc)

	require.Len(t, plan.Stages[2].Components, 1)
	wc := plan.Stages[2].Components[0]
	require.Equal(t, "web", wc.Component)
	require.Equal(t, "2.3.0", wc.FromVersion)
	require.Equal(t, "2.4.0", wc.ToVersion)
	require.True(t, wc.IndependentRollback)
	require.Equal(t, "switch", wc.Rollback)
	require.Empty(t, wc.Backups, "web declares no upgrade.before backup")

	t.Run("no boundary declared", func(t *testing.T) {
		// Re-register 2.4.0 without the boundary: no stage is marked.
		putBundle(t, st, "agora", "2.4.0", strings.Replace(backupBundleV2, "  rollback_boundary: after_stage backend\n", "", 1))
		plan, err := svc.Plan(ctx, "agora", "2.4.0")
		require.NoError(t, err)
		for _, stage := range plan.Stages {
			require.False(t, stage.BoundaryAfter, stage.Name)
		}
	})

	t.Run("from constraint enforced", func(t *testing.T) {
		st2 := openStore(t)
		arts2 := newArts(t, st2)
		putStubPackage(t, st2, arts2, "server", "1.4.0", stubOpts{})
		putStubPackage(t, st2, arts2, "web", "2.3.0", stubOpts{rollback: "switch"})
		putBundle(t, st2, "agora", "2.0.0", bundleWithVersion(backupBundleV1, "2.0.0"))
		putExternalOutputs(t, st2, "customer-pg", "postgres", "17.5", `{}`)
		svc2 := newTestService(t, st2, fakeSessions{"node-1": &fakeAgent{}})
		createNode(t, st2, "node-1")
		saveFacts(t, st2, "node-1")
		_, err := svc2.Install(ctx, "agora", "2.0.0", InstallOptions{
			Topology:     "single",
			Replacements: map[string]string{"postgres": "customer-pg"},
		})
		require.NoError(t, err)
		registerBackupV2(t, st2, arts2)

		_, err = svc2.Plan(ctx, "agora", "2.4.0")
		require.Error(t, err)
		require.Contains(t, err.Error(), "upgrade.from")
	})
}

func TestPlanNewRequiredParams(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	v1Params := "params:\n  type: object\n  properties:\n" +
		"    greeting: { type: string, default: hello }\n" +
		"    legacy_key: { type: string }\n" +
		"  required: [legacy_key]"
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{paramsYAML: v1Params})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{rollback: "switch"})
	putBundle(t, st, "agora", "2.3.0", backupBundleV1)
	putExternalOutputs(t, st, "customer-pg", "postgres", "17.5", `{}`)
	svc := newTestService(t, st, fakeSessions{"node-1": agent})
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
		Topology:     "single",
		Replacements: map[string]string{"postgres": "customer-pg"},
		Values:       map[string]map[string]any{"server": {"legacy_key": "old"}},
	})
	require.NoError(t, err)

	// The new server package adds four required parameters: only
	// admin_token has neither a default nor a generator nor a current value.
	v2Params := "params:\n  type: object\n  properties:\n" +
		"    greeting: { type: string, default: hello }\n" +
		"    legacy_key: { type: string }\n" +
		"    admin_token: { type: string }\n" +
		"    gen_secret: { type: string, generate: random32 }\n" +
		"    defaulted: { type: string, default: fallback }\n" +
		"  required: [legacy_key, admin_token, gen_secret, defaulted]"
	putBundle(t, st, "agora", "2.4.0", backupBundleV2)
	putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{paramsYAML: v2Params, before: []string{"backup"}})
	putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})

	plan, err := svc.Plan(ctx, "agora", "2.4.0")
	require.NoError(t, err)
	var server PlanComponent
	for _, stage := range plan.Stages {
		for _, comp := range stage.Components {
			if comp.Component == "server" {
				server = comp
			}
		}
	}
	require.Equal(t, []string{"admin_token"}, server.NewRequiredParams,
		"legacy_key has a value, gen_secret generates, defaulted has a default")
	require.Len(t, server.Backups, 1)
}

func TestPlanRouteConflicts(t *testing.T) {
	ctx := context.Background()

	t.Run("identical paths reported and upgrade blocked", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		agent := &fakeAgent{}
		svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{}`)
		putBundle(t, st, "agora", "2.4.0", backupBundleV2)
		putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{before: []string{"backup"}, routes: []string{"/system-api/"}})
		putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
		require.NoError(t, st.CreateGatewayRoute(ctx, store.GatewayRouteRecord{
			Name: "legacy-api", Host: "", Path: "/system-api/", Port: 8080, Upstream: "legacy",
		}))

		// The plan surfaces the conflict instead of failing...
		plan, err := svc.Plan(ctx, "agora", "2.4.0")
		require.NoError(t, err)
		require.Equal(t, []pkgformat.RouteConflict{
			{A: "legacy-api", B: "server", Nested: false},
		}, plan.RouteConflicts)

		// ...while the upgrade itself stays blocked by it.
		err = svc.Upgrade(ctx, "agora", "2.4.0")
		require.Error(t, err)
		require.Contains(t, err.Error(), "conflict")
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.3.0", prod.BundleVersion)
		require.Len(t, agentSpecs(agent), 2)
	})

	t.Run("nested paths reported without blocking", func(t *testing.T) {
		st := openStore(t)
		arts := newArts(t, st)
		svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": &fakeAgent{}}, `{}`)
		putBundle(t, st, "agora", "2.4.0", backupBundleV2)
		putStubPackage(t, st, arts, "server", "1.5.0", stubOpts{routes: []string{"/system-api/"}})
		putStubPackage(t, st, arts, "web", "2.4.0", stubOpts{rollback: "switch"})
		require.NoError(t, st.CreateGatewayRoute(ctx, store.GatewayRouteRecord{
			Name: "legacy-api", Host: "", Path: "/system-api/v2/", Port: 8080, Upstream: "legacy",
		}))

		plan, err := svc.Plan(ctx, "agora", "2.4.0")
		require.NoError(t, err)
		require.Equal(t, []pkgformat.RouteConflict{
			{A: "legacy-api", B: "server", Nested: true},
		}, plan.RouteConflicts)

		// Nesting only warns: the upgrade proceeds.
		require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
		prod, err := st.GetInstalledProduct(ctx, "agora")
		require.NoError(t, err)
		require.Equal(t, store.ProductStatusRunning, prod.Status)
		require.Equal(t, "2.4.0", prod.BundleVersion)
	})
}

func TestPlanZeroSideEffects(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	agent := &fakeAgent{}
	svc := setupBackupProduct(t, st, arts, fakeSessions{"node-1": agent}, `{"database":"agora_prod"}`)
	registerBackupV2(t, st, arts)
	ctx := context.Background()

	plan, err := svc.Plan(ctx, "agora", "2.4.0")
	require.NoError(t, err)
	require.NotNil(t, plan)

	// No task dispatched, no state moved.
	require.Len(t, agentSpecs(agent), 2, "plan must not dispatch tasks")
	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.3.0", prod.BundleVersion)
	require.Empty(t, prod.CurrentStage)
	require.Empty(t, prod.Error)
	for _, comp := range []string{"server", "web"} {
		cs := componentState(t, st, "agora", comp)
		require.Equal(t, store.ProductComponentStatusRunning, cs.Status, comp)
		require.Empty(t, cs.PreviousVersion, comp)
	}
	require.Equal(t, "1.4.0", componentState(t, st, "agora", "server").CurrentVersion)
	require.Equal(t, "server-1.4.0-1", deploymentByName(t, st, "agora-server").PackageID)

	// Failed preflights leave no trace either.
	_, err = svc.Plan(ctx, "agora", "9.9.9")
	require.Error(t, err)
	_, err = svc.Plan(ctx, "missing", "2.4.0")
	require.Error(t, err)
	require.Len(t, agentSpecs(agent), 2)
	prod, err = st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.3.0", prod.BundleVersion)
}
