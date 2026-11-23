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

package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMigrationsCreateDeploymentsTables(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "deployments")
	requireTable(t, s, "deployment_nodes")

	cols := tableColumns(t, s, "deployments")
	for _, name := range []string{
		"id", "name", "package_id", "runtime", "targets", "values",
		"bind", "rollout", "replicas", "created_at", "updated_at",
	} {
		require.Contains(t, cols, name, "deployments must have column %s", name)
	}
	require.Equal(t, 1, cols["id"].pk, "id must be the primary key")
	require.Equal(t, "INTEGER", cols["replicas"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", cols["updated_at"].typ, "updated_at must store Unix milliseconds")
	for _, name := range []string{
		"name", "package_id", "runtime", "targets", "values",
		"bind", "rollout", "replicas", "created_at", "updated_at",
	} {
		require.True(t, cols[name].notNull, "deployments.%s must be NOT NULL", name)
	}

	// name must be UNIQUE: a second row with the same name is rejected.
	insert := `INSERT INTO deployments (id, name, package_id, runtime, targets, "values", bind, rollout, replicas, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	args := []any{"dep-1", "web", "nginx-1.4.0-1", "systemd", "{}", "{}", "{}", "{}", 1, int64(1_700_000_000_000), int64(1_700_000_000_000)}
	_, err := s.db.Exec(insert, args...)
	require.NoError(t, err)
	args[0] = "dep-2"
	_, err = s.db.Exec(insert, args...)
	require.Error(t, err, "deployments.name must be UNIQUE")

	nodeCols := tableColumns(t, s, "deployment_nodes")
	for _, name := range []string{
		"deployment_id", "node_id", "current_version", "previous_version",
		"status", "release_dir", "previous_release_dir", "updated_at",
	} {
		require.Contains(t, nodeCols, name, "deployment_nodes must have column %s", name)
	}
	require.Equal(t, 1, nodeCols["deployment_id"].pk, "deployment_id must be part of the composite primary key")
	require.Equal(t, 2, nodeCols["node_id"].pk, "node_id must be part of the composite primary key")
	require.Equal(t, "INTEGER", nodeCols["updated_at"].typ, "updated_at must store Unix milliseconds")
	for _, name := range []string{"deployment_id", "node_id", "current_version", "previous_version", "status", "release_dir", "previous_release_dir", "updated_at"} {
		require.True(t, nodeCols[name].notNull, "deployment_nodes.%s must be NOT NULL", name)
	}
}

func TestDeploymentCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetDeployment(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	d := DeploymentRecord{
		ID:        "dep-1",
		Name:      "web",
		PackageID: "nginx-1.4.0-1",
		Runtime:   "systemd",
		Targets:   `{"group":"default","nodes":["n1","n2"]}`,
		Values:    `{"port":8080}`,
		Bind:      `{"http":"8080"}`,
		Rollout:   `{"batch":1,"max_failures":0}`,
		Replicas:  2,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateDeployment(ctx, d))
	got, err := s.GetDeployment(ctx, d.ID)
	require.NoError(t, err)
	d.Environment = "default"
	require.Equal(t, d, got, "all deployment fields must round-trip; an empty environment is default")

	d2 := DeploymentRecord{
		ID:        "dep-2",
		Name:      "api",
		PackageID: "api-0.1.0-1",
		Runtime:   "compose",
		Targets:   `{"nodes":["n3"]}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{"batch":2,"max_failures":1}`,
		Replicas:  1,
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	}
	require.NoError(t, s.CreateDeployment(ctx, d2))

	list, err := s.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "dep-2", list[0].ID, "list must be ordered newest first")
	require.Equal(t, "dep-1", list[1].ID)

	// Deleting a deployment also removes its per-node state.
	require.NoError(t, s.UpsertDeploymentNode(ctx, DeploymentNode{
		DeploymentID: d.ID,
		NodeID:       "n1",
		Status:       DeploymentNodeStatusPending,
		UpdatedAt:    now,
	}))
	require.NoError(t, s.UpsertExpectedFile(ctx, ExpectedFile{
		DeploymentID: d.ID, NodeID: "n1", Path: "/opt/opsx/apps/web/shared/app.conf",
		SHA256: "abc", UpdatedAt: now,
	}))
	require.NoError(t, s.CreateDriftRecord(ctx, DriftRecord{
		ID: "drift-1", DeploymentID: d.ID, NodeID: "n1", Path: "/opt/opsx/apps/web/shared/app.conf",
		ExpectedSHA: "abc", ActualSHA: "def", ActualContent: "edited",
		Status: DriftStatusOpen, DetectedAt: now,
	}))
	require.NoError(t, s.UpsertFilePatch(ctx, FilePatch{
		DeploymentID: d.ID, Path: "/opt/opsx/apps/web/shared/app.conf",
		Content: "edited", AcceptedBy: "op", CreatedAt: now,
	}))
	require.NoError(t, s.DeleteDeployment(ctx, d.ID))
	_, err = s.GetDeployment(ctx, d.ID)
	require.ErrorIs(t, err, ErrNotFound)
	nodes, err := s.ListDeploymentNodes(ctx, d.ID)
	require.NoError(t, err)
	require.Empty(t, nodes, "node state must be deleted with the deployment")
	files, err := s.ListExpectedFiles(ctx, d.ID, "")
	require.NoError(t, err)
	require.Empty(t, files, "expected files must be deleted with the deployment")
	drifts, err := s.ListDriftRecords(ctx, DriftFilter{DeploymentID: d.ID})
	require.NoError(t, err)
	require.Empty(t, drifts, "drift records must be deleted with the deployment")
	_, err = s.GetFilePatch(ctx, d.ID, "/opt/opsx/apps/web/shared/app.conf")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteDeployment(ctx, d.ID), ErrNotFound)

	list, err = s.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "dep-2", list[0].ID)
}

func TestDeploymentNameUnique(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	d := DeploymentRecord{
		ID:        "dep-1",
		Name:      "web",
		PackageID: "nginx-1.4.0-1",
		Runtime:   "systemd",
		Targets:   `{}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateDeployment(ctx, d))

	// A different id with the same name is rejected, not inserted.
	dup := d
	dup.ID = "dep-2"
	err := s.CreateDeployment(ctx, dup)
	require.ErrorIs(t, err, ErrDeploymentExists)
	_, err = s.GetDeployment(ctx, dup.ID)
	require.ErrorIs(t, err, ErrNotFound)
	list, err := s.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// A different name is accepted.
	other := d
	other.ID = "dep-3"
	other.Name = "api"
	require.NoError(t, s.CreateDeployment(ctx, other))
	list, err = s.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
}

func TestDeploymentNodeUpsert(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID:        "dep-1",
		Name:      "web",
		PackageID: "nginx-1.4.0-1",
		Runtime:   "systemd",
		Targets:   `{}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{}`,
		Replicas:  2,
		CreatedAt: now,
		UpdatedAt: now,
	}))

	_, err := s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.ErrorIs(t, err, ErrNotFound)

	// First report: an empty status defaults to pending.
	n := DeploymentNode{
		DeploymentID: "dep-1",
		NodeID:       "n1",
		UpdatedAt:    now,
	}
	require.NoError(t, s.UpsertDeploymentNode(ctx, n))
	got, err := s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.NoError(t, err)
	n.Status = DeploymentNodeStatusPending
	require.Equal(t, n, got, "all node fields must round-trip")

	// Status transitions update current/previous versions in place.
	n.Status = DeploymentNodeStatusDeploying
	n.CurrentVersion = "1.4.0-1"
	n.ReleaseDir = "/opt/opsx/apps/web/releases/1.4.0-1"
	n.UpdatedAt = now.Add(time.Second)
	require.NoError(t, s.UpsertDeploymentNode(ctx, n))
	got, err = s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Equal(t, n, got)

	n.Status = DeploymentNodeStatusRunning
	n.PreviousVersion = "1.3.0-1"
	n.PreviousReleaseDir = "/opt/opsx/apps/web/releases/1.3.0-1"
	n.UpdatedAt = now.Add(2 * time.Second)
	require.NoError(t, s.UpsertDeploymentNode(ctx, n))
	got, err = s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Equal(t, DeploymentNodeStatusRunning, got.Status)
	require.Equal(t, "1.4.0-1", got.CurrentVersion)
	require.Equal(t, "1.3.0-1", got.PreviousVersion)
	require.Equal(t, "/opt/opsx/apps/web/releases/1.3.0-1", got.PreviousReleaseDir, "previous_release_dir must round-trip")

	// Rollback swaps current/previous again without creating a new row.
	n.Status = DeploymentNodeStatusRolledBack
	n.CurrentVersion = "1.3.0-1"
	n.PreviousVersion = "1.4.0-1"
	n.ReleaseDir = "/opt/opsx/apps/web/releases/1.3.0-1"
	n.PreviousReleaseDir = "/opt/opsx/apps/web/releases/1.4.0-1"
	n.UpdatedAt = now.Add(3 * time.Second)
	require.NoError(t, s.UpsertDeploymentNode(ctx, n))
	got, err = s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Equal(t, n, got)

	// Clearing the previous release (after a settled rollback) persists too.
	n.PreviousVersion = ""
	n.PreviousReleaseDir = ""
	n.UpdatedAt = now.Add(4 * time.Second)
	require.NoError(t, s.UpsertDeploymentNode(ctx, n))
	got, err = s.GetDeploymentNode(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Empty(t, got.PreviousVersion)
	require.Empty(t, got.PreviousReleaseDir)

	// A second node is independent; listing is per deployment, by node id.
	require.NoError(t, s.UpsertDeploymentNode(ctx, DeploymentNode{
		DeploymentID: "dep-1",
		NodeID:       "n2",
		Status:       DeploymentNodeStatusFailed,
		UpdatedAt:    now,
	}))
	nodes, err := s.ListDeploymentNodes(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, "n1", nodes[0].NodeID, "list must be ordered by node id")
	require.Equal(t, "n2", nodes[1].NodeID)
	require.Equal(t, DeploymentNodeStatusFailed, nodes[1].Status)

	nodes, err = s.ListDeploymentNodes(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, nodes)
}

func TestUpdateDeploymentPackage(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID:        "dep-1",
		Name:      "web",
		PackageID: "nginx-1.4.0-1",
		Runtime:   "systemd",
		Targets:   `{}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))

	require.NoError(t, s.UpdateDeploymentPackage(ctx, "dep-1", "nginx-1.5.0-1"))
	got, err := s.GetDeployment(ctx, "dep-1")
	require.NoError(t, err)
	require.Equal(t, "nginx-1.5.0-1", got.PackageID)
	require.Equal(t, "web", got.Name, "other fields must be untouched")
	require.True(t, got.UpdatedAt.After(now), "updated_at must be refreshed")

	require.ErrorIs(t, s.UpdateDeploymentPackage(ctx, "missing", "nginx-1.5.0-1"), ErrNotFound)
}

func TestUpdateDeploymentValues(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID:        "dep-1",
		Name:      "web",
		PackageID: "nginx-1.4.0-1",
		Runtime:   "systemd",
		Targets:   `{}`,
		Values:    `{"greeting":"hello"}`,
		Bind:      `{}`,
		Rollout:   `{}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))

	require.NoError(t, s.UpdateDeploymentValues(ctx, "dep-1", `{"greeting":"hi","admin_password":"s3cret"}`))
	got, err := s.GetDeployment(ctx, "dep-1")
	require.NoError(t, err)
	require.Equal(t, `{"greeting":"hi","admin_password":"s3cret"}`, got.Values)
	require.Equal(t, "nginx-1.4.0-1", got.PackageID, "other fields must be untouched")
	require.Equal(t, "web", got.Name)
	require.True(t, got.UpdatedAt.After(now), "updated_at must be refreshed")

	require.ErrorIs(t, s.UpdateDeploymentValues(ctx, "missing", `{}`), ErrNotFound)
}
