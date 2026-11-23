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

package adoption

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestAdoptRejectsWrongCapability(t *testing.T) {
	st := openAdoptStore(t)
	ctx := context.Background()
	putExternal(t, st, "customer-pg", "postgres")
	putPackage(t, st, "pkg-redis", "redis", "redis")
	svc := NewService(st, deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default()))

	_, err := svc.Create(ctx, CreateRequest{
		ExternalName: "customer-pg",
		PackageID:    "pkg-redis",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
	})
	require.Error(t, err)
	plans, err := st.ListAdoptions(ctx)
	require.NoError(t, err)
	require.Empty(t, plans)
}

func TestDeployFailureStaysDraft(t *testing.T) {
	st := openAdoptStore(t)
	ctx := context.Background()
	putExternal(t, st, "customer-pg", "postgres")
	putPackage(t, st, "pkg-pg", "postgres", "postgres")
	svc := NewService(st, deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default()))

	_, err := svc.Create(ctx, CreateRequest{
		ExternalName: "customer-pg",
		PackageID:    "pkg-pg",
		Runtime:      "systemd",
		NodeIDs:      []string{"missing-node"},
	})
	require.NoError(t, err)

	_, err = svc.Advance(ctx, "customer-pg")
	require.Error(t, err)
	got, err := st.GetAdoption(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, StateDraft, got.State)
	require.Equal(t, "adopt-customer-pg", got.DeploymentID)

	_, err = svc.Advance(ctx, "customer-pg")
	require.Error(t, err)
	deps, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, deps, 1)
	got, err = st.GetAdoption(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, StateDraft, got.State)
}

func TestRetireKeepsExternalRecord(t *testing.T) {
	st := openAdoptStore(t)
	ctx := context.Background()
	now := time.Now()
	putExternal(t, st, "customer-pg", "postgres")
	require.NoError(t, st.CreateAdoption(ctx, store.AdoptionPlan{
		ExternalName: "customer-pg",
		PackageID:    "pkg-pg",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
		State:        StateAwaitingRetire,
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	svc := NewService(st, deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default()))

	got, err := svc.Advance(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, StateDone, got.State)
	es, err := st.GetExternalService(ctx, "customer-pg")
	require.NoError(t, err)
	require.True(t, es.Retired)
}

func openAdoptStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func putExternal(t *testing.T, st *store.Store, name, provides string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, st.CreateExternalService(context.Background(), store.ExternalServiceRecord{
		Name: name, Provides: provides, Version: "16.4", Outputs: "{}", Health: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
}

func putPackage(t *testing.T, st *store.Store, id, name, provides string) {
	t.Helper()
	manifest := "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata:\n  name: " + name + "\n  version: \"16.4\"\nprovides:\n  - " + provides + "\nplatforms:\n  - linux/amd64\nruntimes:\n  systemd: {}\n"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: "16.4", Manifest: []byte(manifest),
		Lock: []byte("artifacts: {}\n"), Trust: "unsigned", CreatedAt: time.Now(),
	}))
}
