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

package relay

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

func TestDialOrderPrefersFirstEvery30s(t *testing.T) {
	now := time.Now()
	relays := []string{"10.0.0.5:7443", "10.0.0.6:7443", "10.0.0.7:7443"}
	order, next := DialOrder(relays, 1, now, now.Add(-PreferredRelayInterval))
	require.Equal(t, 0, order[0])
	require.Equal(t, now, next)

	order, next = DialOrder(relays, 1, now, now.Add(-time.Second))
	require.Equal(t, 1, order[0])
	require.Equal(t, now.Add(-time.Second), next)
}

func TestArtifactAddr(t *testing.T) {
	got, err := ArtifactAddr(":7443")
	require.NoError(t, err)
	require.Equal(t, ":7444", got)
	got, err = ArtifactAddr("10.0.0.5:7443")
	require.NoError(t, err)
	require.Equal(t, "10.0.0.5:7444", got)
	_, err = ArtifactAddr("10.0.0.5:65535")
	require.Error(t, err)
}

func TestRelayRefusesNested(t *testing.T) {
	require.Error(t, ValidateRole(pki.RoleRelay, []string{"10.0.0.5:7443"}))
	require.NoError(t, ValidateRole(pki.RoleAgent, []string{"10.0.0.5:7443"}))
	require.NoError(t, ValidateRole(pki.RoleRelay, nil))
}
