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

func TestMigrationsCreateExternalServicesTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "external_services")

	cols := tableColumns(t, s, "external_services")
	for _, name := range []string{"name", "provides", "version", "outputs", "health", "created_at", "updated_at"} {
		require.Contains(t, cols, name, "external_services must have column %s", name)
	}
	require.Equal(t, 1, cols["name"].pk, "name must be the primary key")
	for _, name := range []string{"provides", "version", "outputs", "health"} {
		require.Equal(t, "TEXT", cols[name].typ)
	}
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", cols["updated_at"].typ, "updated_at must store Unix milliseconds")
	for _, name := range []string{"provides", "version", "outputs", "health", "created_at", "updated_at"} {
		require.True(t, cols[name].notNull, "external_services.%s must be NOT NULL", name)
	}
}

func TestExternalServiceCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetExternalService(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	rec := ExternalServiceRecord{
		Name:      "customer-pg",
		Provides:  "postgres",
		Version:   "16.4",
		Outputs:   `{"host":"10.20.0.15","port":5432,"database":"agora","username":"agora_app","password":{"secretRef":"customer-pg-password"}}`,
		Health:    `{"tcp":{"host":"10.20.0.15","port":5432}}`,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateExternalService(ctx, rec))
	got, err := s.GetExternalService(ctx, rec.Name)
	require.NoError(t, err)
	require.Equal(t, rec, got, "all external service fields must round-trip")

	rec2 := ExternalServiceRecord{
		Name:      "customer-mysql",
		Provides:  "mysql",
		Version:   "8.0",
		Outputs:   `{"host":"10.20.0.16","port":3306}`,
		Health:    `{"tcp":{"host":"10.20.0.16","port":3306}}`,
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	}
	require.NoError(t, s.CreateExternalService(ctx, rec2))

	list, err := s.ListExternalServices(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "customer-mysql", list[0].Name, "list must be ordered by name")
	require.Equal(t, "customer-pg", list[1].Name)

	// Delete removes the record; a second delete reports ErrNotFound.
	require.NoError(t, s.DeleteExternalService(ctx, rec.Name))
	_, err = s.GetExternalService(ctx, rec.Name)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteExternalService(ctx, rec.Name), ErrNotFound)

	list, err = s.ListExternalServices(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "customer-mysql", list[0].Name)
}

func TestExternalServiceNameUnique(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	rec := ExternalServiceRecord{
		Name:      "customer-pg",
		Provides:  "postgres",
		Version:   "16.4",
		Outputs:   `{"host":"10.20.0.15"}`,
		Health:    `{"tcp":{"host":"10.20.0.15","port":5432}}`,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, s.CreateExternalService(ctx, rec))

	// The same name is rejected, not inserted or overwritten.
	err := s.CreateExternalService(ctx, rec)
	require.ErrorIs(t, err, ErrExternalServiceExists)
	list, err := s.ListExternalServices(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// A different name is accepted.
	other := rec
	other.Name = "customer-pg-2"
	require.NoError(t, s.CreateExternalService(ctx, other))
	list, err = s.ListExternalServices(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
}
