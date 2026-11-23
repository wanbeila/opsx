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

package config

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/store"
)

// openTestStore opens a fresh store in a temporary directory and registers
// cleanup.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

// testSchema parses a JSON Schema subset document into a yaml.Node.
func testSchema(t *testing.T, s string) yaml.Node {
	t.Helper()
	var n yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(s), &n))
	return n
}

func TestSaveRejectsBadName(t *testing.T) {
	svc := NewService(openTestStore(t))
	ctx := context.Background()

	for _, name := range []string{"agora-web", "agora.web", "agora web", "agora/web", "", "配置组"} {
		t.Run(name, func(t *testing.T) {
			err := svc.Save(ctx, name, yaml.Node{}, nil)
			require.Error(t, err, "name %q must be rejected", name)
			_, err = svc.Get(ctx, name)
			require.ErrorIs(t, err, store.ErrNotFound, "rejected name must not be stored")
		})
	}
	for _, name := range []string{"agora_web", "A1", "abc123_", "_"} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, svc.Save(ctx, name, yaml.Node{}, nil), "name %q must be accepted", name)
		})
	}
}

func TestSaveValidatesValues(t *testing.T) {
	svc := NewService(openTestStore(t))
	ctx := context.Background()
	schema := testSchema(t, `
type: object
properties:
  domain: { type: string, pattern: "^[a-z]+\\.example\\.com$" }
`)

	// A value that violates the pattern is rejected and not stored.
	err := svc.Save(ctx, "agora_web", schema, map[string]any{"domain": "BAD"})
	require.Error(t, err)
	_, err = svc.Get(ctx, "agora_web")
	require.ErrorIs(t, err, store.ErrNotFound)

	// An undeclared key is rejected too.
	err = svc.Save(ctx, "agora_web", schema, map[string]any{"domain": "agora.example.com", "extra": "x"})
	require.Error(t, err)

	// A conforming value is accepted and round-trips.
	require.NoError(t, svc.Save(ctx, "agora_web", schema, map[string]any{"domain": "agora.example.com"}))
	got, err := svc.Get(ctx, "agora_web")
	require.NoError(t, err)
	require.Equal(t, "agora_web", got.Name)
	require.NotEmpty(t, got.Schema)
	var values map[string]any
	require.NoError(t, json.Unmarshal([]byte(got.Values), &values))
	require.Equal(t, "agora.example.com", values["domain"])
}

func TestSaveCreatesThenUpdates(t *testing.T) {
	svc := NewService(openTestStore(t))
	ctx := context.Background()
	schema := testSchema(t, `
type: object
properties:
  domain: { type: string }
`)

	require.NoError(t, svc.Save(ctx, "agora_web", schema, map[string]any{"domain": "a.example.com"}))
	first, err := svc.Get(ctx, "agora_web")
	require.NoError(t, err)

	// Saving again updates in place: created_at is preserved, values change
	// and no second row is created.
	require.NoError(t, svc.Save(ctx, "agora_web", schema, map[string]any{"domain": "b.example.com"}))
	second, err := svc.Get(ctx, "agora_web")
	require.NoError(t, err)
	require.Equal(t, first.CreatedAt.UnixMilli(), second.CreatedAt.UnixMilli(), "created_at must be preserved")
	require.GreaterOrEqual(t, second.UpdatedAt.UnixMilli(), first.UpdatedAt.UnixMilli())
	var values map[string]any
	require.NoError(t, json.Unmarshal([]byte(second.Values), &values))
	require.Equal(t, "b.example.com", values["domain"])

	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "update must not create a second row")

	// Delete removes the group.
	require.NoError(t, svc.Delete(ctx, "agora_web"))
	_, err = svc.Get(ctx, "agora_web")
	require.ErrorIs(t, err, store.ErrNotFound)
}

// putTestPackage stores a package whose manifest declares the given uses.
func putTestPackage(t *testing.T, s *store.Store, id string, uses []string) {
	t.Helper()
	manifest := "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: " + id + ", version: 1.0.0, revision: 1 }\n"
	if len(uses) > 0 {
		manifest += "uses:\n"
		for _, u := range uses {
			manifest += "  - " + u + "\n"
		}
	}
	require.NoError(t, s.PutPackage(context.Background(), store.PackageRecord{
		ID:        id + "-1.0.0-1",
		Name:      id,
		Version:   "1.0.0",
		Revision:  1,
		Manifest:  []byte(manifest),
		Lock:      []byte("artifacts: {}\n"),
		Trust:     "unsigned",
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}))
}

// createTestDeployment binds a deployment to a package id.
func createTestDeployment(t *testing.T, s *store.Store, id, packageID string) {
	t.Helper()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateDeployment(context.Background(), store.DeploymentRecord{
		ID:        id,
		Name:      id,
		PackageID: packageID,
		Runtime:   "systemd",
		Targets:   `{"nodes":["n1"]}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{"batch":1,"max_failures":0}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
}

func TestAffectedByUses(t *testing.T) {
	s := openTestStore(t)
	svc := NewService(s)
	ctx := context.Background()

	putTestPackage(t, s, "web", []string{"agora_web"})
	putTestPackage(t, s, "api", []string{"other_group"})
	createTestDeployment(t, s, "dep-web", "web-1.0.0-1")
	createTestDeployment(t, s, "dep-api", "api-1.0.0-1")
	// A deployment whose package cannot be loaded is skipped, not an error.
	createTestDeployment(t, s, "dep-broken", "missing-1.0.0-1")

	affected, err := svc.Affected(ctx, "agora_web")
	require.NoError(t, err)
	require.Len(t, affected, 1)
	require.Equal(t, "dep-web", affected[0].ID)

	// A group nobody references affects no deployment.
	affected, err = svc.Affected(ctx, "unused")
	require.NoError(t, err)
	require.Empty(t, affected)

	// The other group affects only its own deployment.
	affected, err = svc.Affected(ctx, "other_group")
	require.NoError(t, err)
	require.Len(t, affected, 1)
	require.Equal(t, "dep-api", affected[0].ID)
}
