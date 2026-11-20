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

	"github.com/stretchr/testify/require"
)

func TestRelayGroupRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, s.UpsertRelayGroup(ctx, RelayGroup{
		Name: "edge", Addresses: []string{"10.0.0.5:7443", "10.0.0.6:7443"},
	}))
	require.NoError(t, s.UpsertRelayGroup(ctx, RelayGroup{
		Name: "edge", Addresses: []string{"10.0.0.5:7443"},
	}))
	got, err := s.ListRelayGroups(ctx)
	require.NoError(t, err)
	require.Equal(t, []RelayGroup{{Name: "edge", Addresses: []string{"10.0.0.5:7443"}}}, got)
}

func TestRelayGroupRejectsBadAddress(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	for _, addr := range []string{"https://10.0.0.8:7443", ":7443", "10.0.0.8"} {
		err := s.UpsertRelayGroup(ctx, RelayGroup{Name: "edge", Addresses: []string{addr}})
		require.Error(t, err, addr)
	}
	got, err := s.ListRelayGroups(ctx)
	require.NoError(t, err)
	require.Empty(t, got)
}
