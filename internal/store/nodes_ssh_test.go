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

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

func TestNodeAccessModeAndSSHConfigPersistence(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// 1. Existing agent-style node with zero AccessMode/SSH defaults to AccessModeAgent and SSH defaults.
	agentNode := testNode("n-agent")
	agentNode.AccessMode = ""
	agentNode.SSH = NodeSSHConfig{}
	require.NoError(t, s.CreateNode(ctx, agentNode))

	gotAgent, err := s.GetNode(ctx, "n-agent")
	require.NoError(t, err)
	require.Equal(t, AccessModeAgent, gotAgent.AccessMode)
	require.Equal(t, 22, gotAgent.SSH.Port)
	require.Equal(t, "key", gotAgent.SSH.AuthType)
	require.Equal(t, SSHCredentialEphemeral, gotAgent.SSH.CredentialMode)
	require.Empty(t, gotAgent.SSH.SecretSealed)
	require.Equal(t, "/opt/apps", gotAgent.SSH.DeployRoot)

	// 2. SSH-only node round-trips all SSH configuration fields.
	sshNode := testNode("n-ssh")
	sshNode.AccessMode = AccessModeSSH
	sshNode.SSH = NodeSSHConfig{
		Host:           "192.168.10.20",
		Port:           2222,
		User:           "deployer",
		AuthType:       "password",
		CredentialMode: SSHCredentialStored,
		SecretSealed:   []byte("sealed-ssh-secret"),
		HostKeyFP:      "SHA256:abcdef123456",
		DeployRoot:     "/srv/apps",
	}
	require.NoError(t, s.CreateNode(ctx, sshNode))

	gotSSH, err := s.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, AccessModeSSH, gotSSH.AccessMode)
	require.Equal(t, sshNode.SSH, gotSSH.SSH)

	// 3. SetNodeAccessMode preserves node ID and stored SSH config.
	require.NoError(t, s.SetNodeAccessMode(ctx, "n-ssh", AccessModeAgent))
	gotSwitched, err := s.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, "n-ssh", gotSwitched.ID)
	require.Equal(t, AccessModeAgent, gotSwitched.AccessMode)
	require.Equal(t, "192.168.10.20", gotSwitched.SSH.Host)
	require.Equal(t, sshNode.SSH, gotSwitched.SSH)

	// Invalid mode and missing node errors.
	require.Error(t, s.SetNodeAccessMode(ctx, "n-ssh", "invalid-mode"))
	require.ErrorIs(t, s.SetNodeAccessMode(ctx, "missing", AccessModeSSH), ErrNotFound)

	// 4. UpdateNodeSSH with CredentialMode: SSHCredentialEphemeral and SecretSealed: nil clears SecretSealed.
	require.NoError(t, s.UpdateNodeSSH(ctx, "n-ssh", NodeSSHConfig{
		Host:           "192.168.10.21",
		Port:           2200,
		User:           "ops",
		AuthType:       "key",
		CredentialMode: SSHCredentialEphemeral,
		SecretSealed:   nil,
		HostKeyFP:      "SHA256:newhostkey",
		DeployRoot:     "/opt/custom",
	}))
	gotUpdated, err := s.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, "192.168.10.21", gotUpdated.SSH.Host)
	require.Equal(t, 2200, gotUpdated.SSH.Port)
	require.Equal(t, "ops", gotUpdated.SSH.User)
	require.Equal(t, "key", gotUpdated.SSH.AuthType)
	require.Equal(t, SSHCredentialEphemeral, gotUpdated.SSH.CredentialMode)
	require.NotNil(t, gotUpdated.SSH.SecretSealed)
	require.Empty(t, gotUpdated.SSH.SecretSealed)
	require.Equal(t, "SHA256:newhostkey", gotUpdated.SSH.HostKeyFP)
	require.Equal(t, "/opt/custom", gotUpdated.SSH.DeployRoot)

	// Ephemeral mode must also discard any non-empty SecretSealed passed to UpdateNodeSSH or CreateNode.
	require.NoError(t, s.UpdateNodeSSH(ctx, "n-ssh", NodeSSHConfig{
		Host:           "192.168.10.21",
		CredentialMode: SSHCredentialEphemeral,
		SecretSealed:   []byte("should-not-be-stored"),
	}))
	gotEphemeral, err := s.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Empty(t, gotEphemeral.SSH.SecretSealed)
	require.Equal(t, 22, gotEphemeral.SSH.Port)
	require.Equal(t, "key", gotEphemeral.SSH.AuthType)
	require.Equal(t, "/opt/apps", gotEphemeral.SSH.DeployRoot)

	require.ErrorIs(t, s.UpdateNodeSSH(ctx, "missing", NodeSSHConfig{Host: "1.2.3.4"}), ErrNotFound)

	// 5. ReenrollNode sets access_mode = 'agent' while preserving existing SSH config columns.
	require.NoError(t, s.SetNodeAccessMode(ctx, "n-ssh", AccessModeSSH))
	require.NoError(t, s.UpdateNodeSSH(ctx, "n-ssh", NodeSSHConfig{
		Host:           "10.20.30.40",
		Port:           2222,
		User:           "deploy",
		AuthType:       "key",
		CredentialMode: SSHCredentialStored,
		SecretSealed:   []byte("kept-secret"),
		HostKeyFP:      "SHA256:keptfp",
		DeployRoot:     "/srv/kept",
	}))

	reenroll := testNode("n-ssh")
	reenroll.Hostname = "n-ssh-reenrolled.example.com"
	reenroll.Role = pki.RoleAgent
	reenroll.CertSerial = "serial-reenrolled"
	reenroll.CertNotAfter = time.UnixMilli(1_900_000_000_000)
	reenroll.Status = StatusOnline
	reenroll.AgentVersion = "0.9.0"
	require.NoError(t, s.ReenrollNode(ctx, reenroll))

	gotReenrolled, err := s.GetNode(ctx, "n-ssh")
	require.NoError(t, err)
	require.Equal(t, AccessModeAgent, gotReenrolled.AccessMode)
	require.Equal(t, "n-ssh-reenrolled.example.com", gotReenrolled.Hostname)
	require.Equal(t, "serial-reenrolled", gotReenrolled.CertSerial)
	require.Equal(t, NodeSSHConfig{
		Host:           "10.20.30.40",
		Port:           2222,
		User:           "deploy",
		AuthType:       "key",
		CredentialMode: SSHCredentialStored,
		SecretSealed:   []byte("kept-secret"),
		HostKeyFP:      "SHA256:keptfp",
		DeployRoot:     "/srv/kept",
	}, gotReenrolled.SSH)
}
