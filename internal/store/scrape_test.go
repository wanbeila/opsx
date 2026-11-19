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

func TestReplaceScrapeTargets(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	first := []ScrapeTarget{{
		ID: "a", DeploymentID: "dep-1", NodeID: "n1",
		Job: "app", Instance: "web", Version: "1.0.0",
		URL: "http://127.0.0.1:8080/metrics", IntervalSeconds: 15,
	}}
	other := ScrapeTarget{
		ID: "b", DeploymentID: "dep-1", NodeID: "n2",
		Job: "app", Instance: "web", Version: "1.0.0",
		URL: "http://127.0.0.1:8081/metrics", IntervalSeconds: 15,
	}
	require.NoError(t, s.ReplaceScrapeTargets(ctx, "dep-1", "n1", first))
	require.NoError(t, s.ReplaceScrapeTargets(ctx, "dep-1", "n2", []ScrapeTarget{other}))

	next := []ScrapeTarget{{
		ID: "c", DeploymentID: "dep-1", NodeID: "n1",
		Job: "app", Instance: "web", Version: "1.1.0",
		URL: "http://127.0.0.1:9090/metrics", IntervalSeconds: 30,
	}}
	require.NoError(t, s.ReplaceScrapeTargets(ctx, "dep-1", "n1", next))

	got, err := s.ListScrapeTargetsByNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, next, got)

	kept, err := s.ListScrapeTargetsByNode(ctx, "n2")
	require.NoError(t, err)
	require.Equal(t, []ScrapeTarget{other}, kept)
}

func TestDeleteDeploymentRemovesScrapeTargets(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID: "dep-1", Name: "web", PackageID: "nginx-1.4.0-1", Runtime: "systemd",
		Targets: `{}`, Values: `{}`, Bind: `{}`, Rollout: `{}`,
		Replicas: 1, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID: "dep-2", Name: "api", PackageID: "api-1.0.0-1", Runtime: "systemd",
		Targets: `{}`, Values: `{}`, Bind: `{}`, Rollout: `{}`,
		Replicas: 1, CreatedAt: now, UpdatedAt: now,
	}))
	keep := ScrapeTarget{
		ID: "keep", DeploymentID: "dep-2", NodeID: "n1",
		Job: "api", Instance: "api", Version: "1.0.0",
		URL: "http://127.0.0.1:8080/metrics", IntervalSeconds: 15,
	}
	require.NoError(t, s.ReplaceScrapeTargets(ctx, "dep-1", "n1", []ScrapeTarget{{
		ID: "gone", DeploymentID: "dep-1", NodeID: "n1",
		Job: "web", Instance: "web", Version: "1.4.0",
		URL: "http://127.0.0.1:80/metrics", IntervalSeconds: 15,
	}}))
	require.NoError(t, s.ReplaceScrapeTargets(ctx, "dep-2", "n1", []ScrapeTarget{keep}))

	require.NoError(t, s.DeleteDeployment(ctx, "dep-1"))
	left, err := s.ListScrapeTargetsByNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, []ScrapeTarget{keep}, left)
}
