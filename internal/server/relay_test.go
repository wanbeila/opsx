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

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestHelloPushesRelayAddresses(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	got := make(chan []string, 1)
	ta.agent = &fakeAgentService{hostname: ta.hostname, relays: got}
	ta.connect(t, srv)
	require.NoError(t, srv.store.UpsertRelayGroup(t.Context(), store.RelayGroup{
		Name: "edge", Addresses: []string{"10.0.0.5:7443"},
	}))
	_, err := srv.store.DB().ExecContext(t.Context(), `UPDATE nodes SET relay_group = ? WHERE id = ?`, "edge", ta.nodeID)
	require.NoError(t, err)

	_, err = ta.control.Hello(t.Context(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	select {
	case addrs := <-got:
		require.Equal(t, []string{"10.0.0.5:7443"}, addrs)
	case <-time.After(2 * time.Second):
		t.Fatal("Hello did not push relay addresses")
	}
}

func TestRelayGroupUpdatePushesConnectedAgent(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	got := make(chan []string, 1)
	ta.agent = &fakeAgentService{hostname: ta.hostname, relays: got}
	ta.connect(t, srv)
	_, err := srv.store.DB().ExecContext(t.Context(), `UPDATE nodes SET relay_group = ? WHERE id = ?`, "edge", ta.nodeID)
	require.NoError(t, err)

	srv.pushRelayAddresses(t.Context(), "edge", []string{"10.0.0.9:7443"})
	select {
	case addrs := <-got:
		require.Equal(t, []string{"10.0.0.9:7443"}, addrs)
	case <-time.After(2 * time.Second):
		t.Fatal("connected agent did not receive the updated relay addresses")
	}
}
