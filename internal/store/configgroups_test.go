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

func TestMigrationsCreateConfigGroupsTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "config_groups")

	cols := tableColumns(t, s, "config_groups")
	for _, name := range []string{"name", "schema", "values", "created_at", "updated_at"} {
		require.Contains(t, cols, name, "config_groups must have column %s", name)
	}
	require.Equal(t, 1, cols["name"].pk, "name must be the primary key")
	require.Equal(t, "TEXT", cols["schema"].typ)
	require.Equal(t, "TEXT", cols["values"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", cols["updated_at"].typ, "updated_at must store Unix milliseconds")
	for _, name := range []string{"schema", "values", "created_at", "updated_at"} {
		require.True(t, cols[name].notNull, "config_groups.%s must be NOT NULL", name)
	}
}

func TestConfigGroupCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetConfigGroup(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	g := ConfigGroupRecord{
		Name:      "agora_web",
		Schema:    "type: object\nproperties:\n  cookie_domain:\n    type: string\n",
		Values:    `{"cookie_domain":"agora.example.gov.cn"}`,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateConfigGroup(ctx, g))
	got, err := s.GetConfigGroup(ctx, g.Name)
	require.NoError(t, err)
	require.Equal(t, g, got, "all config group fields must round-trip")

	g2 := ConfigGroupRecord{
		Name:      "agora_api",
		Schema:    "type: object\n",
		Values:    `{}`,
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	}
	require.NoError(t, s.CreateConfigGroup(ctx, g2))

	list, err := s.ListConfigGroups(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "agora_api", list[0].Name, "list must be ordered by name")
	require.Equal(t, "agora_web", list[1].Name)

	// Update refreshes schema/values/updated_at but preserves created_at.
	updated := g
	updated.Schema = "type: object\nproperties:\n  cookie_domain:\n    type: string\n    pattern: ^[a-z.]+$\n"
	updated.Values = `{"cookie_domain":"new.example.gov.cn"}`
	updated.UpdatedAt = now.Add(2 * time.Second)
	require.NoError(t, s.UpdateConfigGroup(ctx, updated))
	got, err = s.GetConfigGroup(ctx, g.Name)
	require.NoError(t, err)
	require.Equal(t, updated.Schema, got.Schema)
	require.Equal(t, updated.Values, got.Values)
	require.Equal(t, now.UnixMilli(), got.CreatedAt.UnixMilli(), "created_at must be preserved on update")
	require.Equal(t, updated.UpdatedAt.UnixMilli(), got.UpdatedAt.UnixMilli())

	// Updating a missing group reports ErrNotFound.
	missing := g
	missing.Name = "missing"
	require.ErrorIs(t, s.UpdateConfigGroup(ctx, missing), ErrNotFound)

	// Delete removes the group; a second delete reports ErrNotFound.
	require.NoError(t, s.DeleteConfigGroup(ctx, g.Name))
	_, err = s.GetConfigGroup(ctx, g.Name)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteConfigGroup(ctx, g.Name), ErrNotFound)

	list, err = s.ListConfigGroups(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "agora_api", list[0].Name)
}

func TestConfigGroupNameUnique(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	g := ConfigGroupRecord{
		Name:      "agora_web",
		Schema:    "type: object\n",
		Values:    `{}`,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateConfigGroup(ctx, g))

	// The same name is rejected, not inserted or overwritten.
	err := s.CreateConfigGroup(ctx, g)
	require.ErrorIs(t, err, ErrConfigGroupExists)
	list, err := s.ListConfigGroups(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// A different name is accepted.
	other := g
	other.Name = "agora_api"
	require.NoError(t, s.CreateConfigGroup(ctx, other))
	list, err = s.ListConfigGroups(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
}
