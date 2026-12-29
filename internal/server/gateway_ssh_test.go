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
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestSweepOrphanedOnlineSkipsSSHNodes(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ctx := context.Background()
	stale := time.Now().Add(-5 * time.Minute)

	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID:         "n-ssh",
		Hostname:   "ssh-host",
		Role:       pki.RoleAgent,
		Group:      "prod",
		Status:     store.StatusOnline,
		AccessMode: store.AccessModeSSH,
		LastSeen:   &stale,
		CreatedAt:  stale,
	}))
	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID:         "n-agent",
		Hostname:   "agent-host",
		Role:       pki.RoleAgent,
		Group:      "prod",
		Status:     store.StatusOnline,
		AccessMode: store.AccessModeAgent,
		LastSeen:   &stale,
		CreatedAt:  stale,
	}))

	srv.sweepOrphanedOnline()

	gotSSH, err := srv.store.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, store.StatusOnline, gotSSH.Status, "SSH agentless node must stay online")

	gotAgent, err := srv.store.GetNode(ctx, "n-agent")
	require.NoError(t, err)
	require.Equal(t, store.StatusOffline, gotAgent.Status, "orphaned agent node must be marked offline")
}

func TestGatewayRejectsUninstalledOrSerialClearedAgentCert(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ctx := context.Background()

	ta := testNode(t, srv)

	// Simulate uninstall-agent with delete_node=false: clear cert serial and switch to ssh.
	require.NoError(t, srv.store.UpdateNodeCert(ctx, ta.nodeID, "", time.Time{}))
	require.NoError(t, srv.store.SetNodeAccessMode(ctx, ta.nodeID, store.AccessModeSSH))

	_, err := wire.Dial(ctx, "https://"+srv.Addr(), ta.tlsCfg, testAgentVersion)
	require.Error(t, err)
	require.Contains(t, err.Error(), "403")
}
