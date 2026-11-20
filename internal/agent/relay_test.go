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

package agent

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/relay"
)

func TestEmptyRelaysDialsServers(t *testing.T) {
	order, _ := relay.DialOrder(nil, -1, time.Now(), time.Time{})
	require.Empty(t, order)

	path := t.TempDir() + "/agent.yaml"
	require.NoError(t, SaveConfig(path, Config{Servers: []string{"https://cp.example:8443"}}))
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.Empty(t, cfg.Relays)
}

func TestSetRelaysPersistsConfig(t *testing.T) {
	path := t.TempDir() + "/agent.yaml"
	require.NoError(t, SaveConfig(path, Config{Servers: []string{"https://cp.example:8443"}}))
	svc := &agentService{configPath: path}
	_, err := svc.SetRelays(t.Context(), &agentv1.RelayList{Addresses: []string{"10.0.0.5:7443"}})
	require.NoError(t, err)
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.Equal(t, []string{"10.0.0.5:7443"}, cfg.Relays)
}
