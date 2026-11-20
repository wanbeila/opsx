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

func TestAdoptionRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateExternalService(ctx, ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))

	plan := AdoptionPlan{
		ExternalName: "customer-pg",
		PackageID:    "pkg-pg",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
		State:        "draft",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	require.NoError(t, s.CreateAdoption(ctx, plan))
	got, err := s.GetAdoption(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, plan, got)

	plan.State = "awaiting_data"
	plan.DeploymentID = "adopt-customer-pg"
	plan.UpdatedAt = now.Add(time.Second)
	require.NoError(t, s.UpdateAdoption(ctx, plan))
	got, err = s.GetAdoption(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, "awaiting_data", got.State)
	require.Equal(t, "adopt-customer-pg", got.DeploymentID)
}

func TestUpdateAdoptionFromRejectsStaleState(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateExternalService(ctx, ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	plan := AdoptionPlan{
		ExternalName: "customer-pg",
		PackageID:    "pkg-pg",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
		State:        "draft",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	require.NoError(t, s.CreateAdoption(ctx, plan))

	aborted := plan
	aborted.State = "aborted"
	aborted.UpdatedAt = now.Add(time.Second)
	require.NoError(t, s.UpdateAdoptionFrom(ctx, aborted, "draft"))

	late := plan
	late.State = "awaiting_data"
	late.DeploymentID = "adopt-customer-pg"
	late.UpdatedAt = now.Add(2 * time.Second)
	err := s.UpdateAdoptionFrom(ctx, late, "draft")
	require.ErrorIs(t, err, ErrAdoptionConflict)

	got, err := s.GetAdoption(ctx, "customer-pg")
	require.NoError(t, err)
	require.Equal(t, "aborted", got.State)
	require.Empty(t, got.DeploymentID)
}

func TestExternalServiceRetiredDefaultsFalse(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateExternalService(ctx, ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	got, err := s.GetExternalService(ctx, "customer-pg")
	require.NoError(t, err)
	require.False(t, got.Retired)
	require.NoError(t, s.SetExternalServiceRetired(ctx, "customer-pg", true))
	got, err = s.GetExternalService(ctx, "customer-pg")
	require.NoError(t, err)
	require.True(t, got.Retired)
}
