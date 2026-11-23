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

package env

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestExistingDeploymentsLandInDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	applyMigrationsBefore(t, path, 28)
	insertLegacyDeployment(t, path, "dep-old")

	st := openStoreAt(t, path)
	ctx := context.Background()
	got, err := st.GetDeployment(ctx, "dep-old")
	require.NoError(t, err)
	require.Equal(t, "default", got.Environment)

	envs, err := st.ListEnvironments(ctx)
	require.NoError(t, err)
	var seeded *store.Environment
	for i := range envs {
		if envs[i].Name == "default" {
			seeded = &envs[i]
			break
		}
	}
	require.NotNil(t, seeded, "migration seeds the default environment")
	require.Empty(t, seeded.PromoteFrom)
	require.Empty(t, seeded.WindowJSON)
	require.Empty(t, seeded.FreezeJSON)
}

func TestEnvironmentScopeHidesOthers(t *testing.T) {
	st := openStoreAt(t, filepath.Join(t.TempDir(), "test.db"))
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod"}))
	require.NoError(t, st.CreateDeployment(ctx, deploymentIn("dep-test", "test-app", "test")))
	require.NoError(t, st.CreateDeployment(ctx, deploymentIn("dep-prod", "prod-app", "prod")))

	all, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	scoped := VisibleDeployments("ops", authz.Scope{Envs: []string{"test"}}, all)
	require.Len(t, scoped, 1)
	require.Equal(t, "dep-test", scoped[0].ID)
	require.Equal(t, "test", scoped[0].Environment)

	open := VisibleDeployments("ops", authz.Scope{}, all)
	require.Len(t, open, 2)
	seen := map[string]bool{}
	for _, d := range open {
		seen[d.Environment] = true
	}
	require.True(t, seen["test"])
	require.True(t, seen["prod"])

	err = st.CreateDeployment(ctx, deploymentIn("dep-nope", "nope-app", "staging"))
	require.ErrorContains(t, err, "环境不存在")
	left, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, left, 2)
}

func deploymentIn(id, name, environment string) store.DeploymentRecord {
	now := time.UnixMilli(1_700_000_000_000)
	return store.DeploymentRecord{
		ID: id, Name: name, PackageID: "pkg", Runtime: "systemd",
		Targets: "{}", Values: "{}", Bind: "{}", Rollout: "{}",
		Environment: environment,
		CreatedAt:   now, UpdatedAt: now,
	}
}

func openStoreAt(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), path, "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func migrationsDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "store", "migrations")
}

func applyMigrationsBefore(t *testing.T, path string, next int) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(off)")
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)`)
	require.NoError(t, err)

	entries, err := os.ReadDir(migrationsDir(t))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	applied := 0
	for _, name := range names {
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		require.NoError(t, err)
		if version >= next {
			continue
		}
		body, err := os.ReadFile(filepath.Join(migrationsDir(t), name))
		require.NoError(t, err)
		tx, err := db.Begin()
		require.NoError(t, err)
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			t.Fatalf("apply %s: %v", name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (?)`, version); err != nil {
			tx.Rollback()
			t.Fatalf("record %s: %v", name, err)
		}
		require.NoError(t, tx.Commit())
		applied++
	}
	require.NotZero(t, applied)
}

func insertLegacyDeployment(t *testing.T, path, id string) {
	t.Helper()
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(off)")
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec(
		`INSERT INTO deployments (id, name, package_id, runtime, targets, "values", bind, rollout, replicas, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, "legacy", "pkg", "systemd", "{}", "{}", "{}", "{}", 1, int64(1_700_000_000_000), int64(1_700_000_000_000))
	require.NoError(t, err)
}
