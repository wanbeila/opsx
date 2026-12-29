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

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func doAuthedJSON(t *testing.T, h http.Handler, sess *auth.Session, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := withSession(httptest.NewRequest(method, path, reader), sess)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if isMutatingMethod(method) {
		withCSRF(req, newCSRFToken(t))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestSSHNodeCreateUpdateAndSecretRedaction(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: mk})
	sess := newSession(t, st)
	ctx := context.Background()

	secretPass := "SuperSecret-SSH-Pass!2026"
	secretKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----"
	secretPassphrase := "TopSecretPassphrase!99"

	// Invalid enum values rejected with 400.
	badCredMode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"host":            "10.10.0.10",
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "forever",
		"password":        secretPass,
	})
	require.Equal(t, http.StatusBadRequest, badCredMode.Code, badCredMode.Body.String())

	badAuthType := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"host":            "10.10.0.10",
		"user":            "ops",
		"auth_type":       "kerberos",
		"credential_mode": "stored",
		"password":        secretPass,
	})
	require.Equal(t, http.StatusBadRequest, badAuthType.Code, badAuthType.Body.String())

	// Create stored-credential SSH node.
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"hostname":        "edge-ssh-01",
		"group":           "prod",
		"host":            "10.10.0.10",
		"port":            2222,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        secretPass,
		"deploy_root":     "/srv/apps",
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), secretPass)
	require.NotContains(t, w.Body.String(), "secret_sealed")

	var created struct {
		Node nodeView `json:"node"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	nodeID := created.Node.ID
	require.NotEmpty(t, nodeID)
	require.Equal(t, store.AccessModeSSH, created.Node.AccessMode)
	require.NotNil(t, created.Node.SSH)
	require.Equal(t, "10.10.0.10", created.Node.SSH.Host)
	require.Equal(t, 2222, created.Node.SSH.Port)
	require.Equal(t, "ops", created.Node.SSH.User)
	require.Equal(t, "password", created.Node.SSH.AuthType)
	require.Equal(t, store.SSHCredentialStored, created.Node.SSH.CredentialMode)
	require.True(t, created.Node.SSH.HasCredential)
	require.Equal(t, "/srv/apps", created.Node.SSH.DeployRoot)

	// DB has sealed secret and openNodeSSHSecret recovers it.
	storedNode, err := st.GetNode(ctx, nodeID)
	require.NoError(t, err)
	require.NotEmpty(t, storedNode.SSH.SecretSealed)
	opened, err := openNodeSSHSecret(mk, nodeID, storedNode.SSH.SecretSealed)
	require.NoError(t, err)
	require.Equal(t, secretPass, opened.Password)

	// GET /api/v1/nodes returns access_mode="ssh" and ssh.has_credential=true without leaking secrets.
	listW := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/nodes", nil)
	require.Equal(t, http.StatusOK, listW.Code, listW.Body.String())
	require.NotContains(t, listW.Body.String(), secretPass)
	var listResp struct {
		Nodes []map[string]any `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(listW.Body.Bytes(), &listResp))
	require.Len(t, listResp.Nodes, 1)
	require.Equal(t, store.AccessModeSSH, listResp.Nodes[0]["access_mode"])
	sshMap, ok := listResp.Nodes[0]["ssh"].(map[string]any)
	require.True(t, ok, "expected ssh object in node view")
	require.Equal(t, true, sshMap["has_credential"])
	require.NotContains(t, sshMap, "password")
	require.NotContains(t, sshMap, "private_key_pem")
	require.NotContains(t, sshMap, "passphrase")
	require.NotContains(t, sshMap, "secret_sealed")

	// Update SSH config to key + passphrase.
	updW := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/nodes/"+nodeID+"/ssh", map[string]any{
		"host":            "10.10.0.11",
		"port":            22,
		"user":            "deployer",
		"auth_type":       "key",
		"credential_mode": "stored",
		"private_key_pem": secretKey,
		"passphrase":      secretPassphrase,
		"deploy_root":     "/opt/custom",
	})
	require.Equal(t, http.StatusOK, updW.Code, updW.Body.String())
	require.NotContains(t, updW.Body.String(), secretKey)
	require.NotContains(t, updW.Body.String(), secretPassphrase)

	updatedNode, err := st.GetNode(ctx, nodeID)
	require.NoError(t, err)
	require.Equal(t, "10.10.0.11", updatedNode.SSH.Host)
	require.Equal(t, "key", updatedNode.SSH.AuthType)
	opened2, err := openNodeSSHSecret(mk, nodeID, updatedNode.SSH.SecretSealed)
	require.NoError(t, err)
	require.Equal(t, secretKey, opened2.PrivateKeyPEM)
	require.Equal(t, secretPassphrase, opened2.Passphrase)
	require.Empty(t, opened2.Password)

	// Audit entries for node.ssh_create and node.ssh_update must exist and contain zero secrets.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	actions := map[string]audit.StoredEntry{}
	for _, e := range entries {
		require.NotContains(t, e.Params, secretPass)
		require.NotContains(t, e.Params, secretKey)
		require.NotContains(t, e.Params, secretPassphrase)
		var paramMap map[string]any
		if e.Params != "" {
			require.NoError(t, json.Unmarshal([]byte(e.Params), &paramMap))
			require.NotContains(t, paramMap, "password")
			require.NotContains(t, paramMap, "private_key_pem")
			require.NotContains(t, paramMap, "passphrase")
			require.NotContains(t, paramMap, "secret_sealed")
		}
		if e.Action == "node.ssh_create" || e.Action == "node.ssh_update" {
			actions[e.Action] = e
		}
	}
	require.Contains(t, actions, "node.ssh_create")
	require.Equal(t, nodeID, actions["node.ssh_create"].TargetID)
	require.Equal(t, "success", actions["node.ssh_create"].Result)
	require.Contains(t, actions, "node.ssh_update")
	require.Equal(t, nodeID, actions["node.ssh_update"].TargetID)
	require.Equal(t, "success", actions["node.ssh_update"].Result)
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestSSHNodeEphemeralNeverStoresSecret(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: mk})
	sess := newSession(t, st)
	ctx := context.Background()

	accidentalPass := "ShouldNeverBeStored!123"
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"hostname":        "ephemeral-01",
		"host":            "10.20.0.5",
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "ephemeral",
		"password":        accidentalPass,
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), accidentalPass)

	var created struct {
		Node nodeView `json:"node"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotNil(t, created.Node.SSH)
	require.Equal(t, store.SSHCredentialEphemeral, created.Node.SSH.CredentialMode)
	require.False(t, created.Node.SSH.HasCredential)

	stored, err := st.GetNode(ctx, created.Node.ID)
	require.NoError(t, err)
	require.Empty(t, stored.SSH.SecretSealed, "ephemeral node must never persist SecretSealed")

	// Updating back to ephemeral with an accidental password also keeps SecretSealed empty.
	upd := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/nodes/"+created.Node.ID+"/ssh", map[string]any{
		"credential_mode": "ephemeral",
		"password":        accidentalPass,
	})
	require.Equal(t, http.StatusOK, upd.Code, upd.Body.String())
	stored, err = st.GetNode(ctx, created.Node.ID)
	require.NoError(t, err)
	require.Empty(t, stored.SSH.SecretSealed)

	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	for _, e := range entries {
		require.NotContains(t, e.Params, accidentalPass)
	}
}

func TestSSHNodeProbeAndInstallAgentPreservesSSH(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	enrollSvc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		MasterKey:   mk,
		Enroll:      enrollSvc,
	})
	sess := newSession(t, st)
	ctx := context.Background()

	// Create stored-cred SSH node.
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"hostname":        "hybrid-01",
		"group":           "prod",
		"host":            "10.30.0.15",
		"port":            22,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        "probe-secret-pw",
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Node nodeView `json:"node"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	nodeID := created.Node.ID

	// Inject probe: first success, then failure.
	origProbe := defaultSSHProbe
	t.Cleanup(func() { defaultSSHProbe = origProbe })

	var capturedTarget sshProbeTarget
	defaultSSHProbe = func(_ context.Context, target sshProbeTarget) (sshProbeResult, error) {
		capturedTarget = target
		return sshProbeResult{
			OS:                 "Linux",
			Arch:               "amd64",
			DockerVersion:      "24.0.7",
			HostKeyFingerprint: "SHA256:testfp123",
		}, nil
	}

	probeW := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/"+nodeID+"/test-ssh", map[string]any{})
	require.Equal(t, http.StatusOK, probeW.Code, probeW.Body.String())
	require.Equal(t, "probe-secret-pw", capturedTarget.Password)
	require.NotContains(t, probeW.Body.String(), "probe-secret-pw")

	var probeResp map[string]any
	require.NoError(t, json.Unmarshal(probeW.Body.Bytes(), &probeResp))
	require.Equal(t, true, probeResp["ok"])
	require.Equal(t, "amd64", probeResp["arch"])
	require.Equal(t, "24.0.7", probeResp["docker_version"])

	afterProbe, err := st.GetNode(ctx, nodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusOnline, afterProbe.Status)
	require.Equal(t, "SHA256:testfp123", afterProbe.SSH.HostKeyFP)

	factsW := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/nodes/"+nodeID+"/facts", nil)
	require.Equal(t, http.StatusOK, factsW.Code, factsW.Body.String())
	var fv factsView
	require.NoError(t, json.Unmarshal(factsW.Body.Bytes(), &fv))
	require.Equal(t, "linux", fv.OS)
	require.Equal(t, "amd64", fv.Arch)
	require.Equal(t, "24.0.7", fv.DockerVersion)

	// Probe failure updates status to offline.
	defaultSSHProbe = func(_ context.Context, _ sshProbeTarget) (sshProbeResult, error) {
		return sshProbeResult{}, errors.New("connection refused")
	}
	failProbeW := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/"+nodeID+"/test-ssh", map[string]any{})
	require.Equal(t, http.StatusOK, failProbeW.Code, failProbeW.Body.String())
	afterFail, err := st.GetNode(ctx, nodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusOffline, afterFail.Status)

	// Bring node back online (as after a successful test-ssh) and install agent
	// running real enrollSvc.Join to verify SSH node ID reuse, cert issuance,
	// and SSH config preservation end-to-end.
	require.NoError(t, st.UpdateNodeSession(ctx, nodeID, store.SessionUpdate{
		Status: store.StatusOnline,
		Addr:   "10.30.0.15",
		Seen:   time.Now(),
	}))
	origBootstrap := bootstrapAgentFn
	t.Cleanup(func() { bootstrapAgentFn = origBootstrap })
	bootstrapAgentFn = func(bctx context.Context, opts sshtunnel.BootstrapOptions) (sshtunnel.BootstrapResult, error) {
		require.Equal(t, "10.30.0.15", opts.SSHHost)
		require.Equal(t, "probe-secret-pw", opts.Password)
		require.Equal(t, "https://cp.example.com:8443", opts.ServerURL)
		require.NotEmpty(t, opts.Token)
		require.NotEmpty(t, opts.CAPin)
		nodeKey, kerr := pki.NewNodeKey()
		require.NoError(t, kerr)
		csr, cerr := pki.NewCSR(nodeKey)
		require.NoError(t, cerr)
		joined, jerr := enrollSvc.Join(bctx, enroll.JoinRequest{
			Token: opts.Token,
			CSR:   csr,
			Identity: identity.Features{
				MachineID: "real-hybrid-mid",
				Hostname:  "remote-linux-host",
				IPs:       []string{"10.30.0.15"},
			},
			AgentVersion: "0.2.0",
		})
		require.NoError(t, jerr)
		return sshtunnel.BootstrapResult{
			Arch:               "amd64",
			NodeID:             joined.NodeID,
			HostKeyFingerprint: "SHA256:testfp123",
		}, nil
	}

	instW := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/"+nodeID+"/install-agent", map[string]any{
		"server_url": "https://cp.example.com:8443",
	})
	require.Equal(t, http.StatusOK, instW.Code, instW.Body.String())
	require.NotContains(t, instW.Body.String(), "probe-secret-pw")

	allNodes, err := st.ListNodes(ctx)
	require.NoError(t, err)
	require.Len(t, allNodes, 1, "install-agent must reuse existing SSH node without creating a duplicate row")

	upgraded, err := st.GetNode(ctx, nodeID)
	require.NoError(t, err)
	require.Equal(t, nodeID, upgraded.ID)
	require.Equal(t, store.AccessModeAgent, upgraded.AccessMode)
	require.NotEmpty(t, upgraded.CertSerial)
	require.Equal(t, "real-hybrid-mid", upgraded.Identity.MachineID)
	require.Equal(t, "10.30.0.15", upgraded.SSH.Host)
	require.NotEmpty(t, upgraded.SSH.SecretSealed)
}

func TestNodeRemoteUninstallAgentDowngradesToSSHOrStops(t *testing.T) {
	st := openTestStore(t)
	taskSvc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: taskSvc})
	sess := newSession(t, st)
	ctx := context.Background()

	// 1. Hybrid node (agent mode + SSH config): downgrades to access_mode="ssh", keeps exact node.ID.
	hybrid := testAPINode("node-hybrid", store.StatusOnline, "prod")
	hybrid.AccessMode = store.AccessModeAgent
	hybrid.CertSerial = "serial-hybrid-123"
	hybrid.CertNotAfter = time.Now().Add(24 * time.Hour)
	hybrid.SSH = store.NodeSSHConfig{
		Host:           "10.40.0.10",
		Port:           22,
		User:           "ops",
		AuthType:       "key",
		CredentialMode: store.SSHCredentialEphemeral,
		DeployRoot:     "/opt/apps",
	}
	createTestNode(t, st, hybrid)

	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/node-hybrid/uninstall-agent", map[string]any{
		"purge": true,
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		TaskID  string   `json:"task_id"`
		Deleted bool     `json:"deleted"`
		Node    nodeView `json:"node"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.TaskID)
	require.False(t, resp.Deleted)
	require.Equal(t, "node-hybrid", resp.Node.ID)
	require.Equal(t, store.AccessModeSSH, resp.Node.AccessMode)

	// Verify agent.uninstall task step was created with purge=true, delay_seconds=2.
	storedTask, err := st.GetTask(ctx, resp.TaskID)
	require.NoError(t, err)
	require.Equal(t, "node-hybrid", storedTask.NodeID)
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(storedTask.Spec, &steps))
	require.Len(t, steps, 1)
	require.Equal(t, "agent.uninstall", steps[0].GetModule())
	var stepArgs map[string]any
	require.NoError(t, json.Unmarshal(steps[0].GetArgs(), &stepArgs))
	require.Equal(t, true, stepArgs["purge"])
	require.EqualValues(t, 2, stepArgs["delay_seconds"])

	// Verify DB state preserved ID + SSH config, downgraded access_mode, cleared cert serial.
	gotHybrid, err := st.GetNode(ctx, "node-hybrid")
	require.NoError(t, err)
	require.Equal(t, "node-hybrid", gotHybrid.ID)
	require.Equal(t, store.AccessModeSSH, gotHybrid.AccessMode)
	require.Equal(t, "10.40.0.10", gotHybrid.SSH.Host)
	require.Empty(t, gotHybrid.CertSerial)

	// 2. Agent-only node (no SSH host, delete_node=false): transitions to StatusStopped.
	agentOnly := testAPINode("node-agent-only", store.StatusOnline, "prod")
	agentOnly.AccessMode = store.AccessModeAgent
	agentOnly.CertSerial = "serial-agent-456"
	createTestNode(t, st, agentOnly)

	w2 := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/node-agent-only/uninstall-agent", map[string]any{
		"purge":       false,
		"delete_node": false,
	})
	require.Equal(t, http.StatusOK, w2.Code, w2.Body.String())
	gotAgentOnly, err := st.GetNode(ctx, "node-agent-only")
	require.NoError(t, err)
	require.Equal(t, store.StatusStopped, gotAgentOnly.Status)
	require.Empty(t, gotAgentOnly.CertSerial)

	// 3. Agent-only node with delete_node=true: deletes node and denylists it.
	toDelete := testAPINode("node-agent-del", store.StatusOffline, "prod")
	toDelete.AccessMode = store.AccessModeAgent
	createTestNode(t, st, toDelete)

	w3 := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/node-agent-del/uninstall-agent", map[string]any{
		"purge":       true,
		"delete_node": true,
	})
	require.Equal(t, http.StatusOK, w3.Code, w3.Body.String())
	_, err = st.GetNode(ctx, "node-agent-del")
	require.ErrorIs(t, err, store.ErrNotFound)
	denied, err := st.IsDenied(ctx, "node-agent-del")
	require.NoError(t, err)
	require.True(t, denied)

	// Verify node.agent_uninstall audit entries recorded for all three calls.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	uninstallTargets := map[string]bool{}
	for _, e := range entries {
		if e.Action == "node.agent_uninstall" && e.Result == "success" {
			uninstallTargets[e.TargetID] = true
		}
	}
	require.True(t, uninstallTargets["node-hybrid"])
	require.True(t, uninstallTargets["node-agent-only"])
	require.True(t, uninstallTargets["node-agent-del"])
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestDeliveryPolicySettingsRejectDisallowedMode(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	enrollSvc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		MasterKey:   mk,
		Enroll:      enrollSvc,
	})
	sess := newSession(t, st)
	ctx := context.Background()

	// Default settings expose delivery & access mode keys.
	getW := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/settings", nil)
	require.Equal(t, http.StatusOK, getW.Code, getW.Body.String())
	var settingsResp struct {
		Settings map[string]string `json:"settings"`
		Defaults map[string]string `json:"defaults"`
	}
	require.NoError(t, json.Unmarshal(getW.Body.Bytes(), &settingsResp))
	require.Equal(t, "direct", settingsResp.Settings[SettingDefaultDeliveryMode])
	require.Equal(t, "direct,push_bundle,export_bundle", settingsResp.Settings[SettingAllowedDeliveryModes])
	require.Equal(t, "ssh,agent", settingsResp.Settings[SettingAllowedAccessModes])
	require.True(t, isDeliveryModeAllowed(ctx, st, "direct"))
	require.True(t, isDeliveryModeAllowed(ctx, st, "push_bundle"))
	require.True(t, isDeliveryModeAllowed(ctx, st, "export_bundle"))
	require.True(t, isAccessModeAllowed(ctx, st, store.AccessModeSSH))
	require.True(t, isAccessModeAllowed(ctx, st, store.AccessModeAgent))

	// Updating both allowed_delivery_modes and default_delivery_mode together succeeds when consistent.
	bothOK := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/settings", map[string]any{
		"settings": map[string]string{
			SettingAllowedDeliveryModes: "push_bundle,export_bundle",
			SettingDefaultDeliveryMode:  "push_bundle",
		},
	})
	require.Equal(t, http.StatusOK, bothOK.Code, bothOK.Body.String())
	require.False(t, isDeliveryModeAllowed(ctx, st, "direct"))
	require.True(t, isDeliveryModeAllowed(ctx, st, "push_bundle"))
	require.True(t, isDeliveryModeAllowed(ctx, st, "export_bundle"))

	// Setting default_delivery_mode outside allowed_delivery_modes returns 400.
	badDefault := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/settings", map[string]any{
		"settings": map[string]string{
			SettingDefaultDeliveryMode: "direct",
		},
	})
	require.Equal(t, http.StatusBadRequest, badDefault.Code, badDefault.Body.String())

	// Also rejected when both are sent together and inconsistent.
	badCombo := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/settings", map[string]any{
		"settings": map[string]string{
			SettingAllowedDeliveryModes: "direct",
			SettingDefaultDeliveryMode:  "export_bundle",
		},
	})
	require.Equal(t, http.StatusBadRequest, badCombo.Code, badCombo.Body.String())

	// Create an SSH node while ssh is still allowed.
	sshNode := testAPINode("node-policy-1", store.StatusPending, "prod")
	sshNode.AccessMode = store.AccessModeSSH
	sshNode.SSH = store.NodeSSHConfig{
		Host:           "10.50.0.10",
		Port:           22,
		User:           "root",
		AuthType:       "password",
		CredentialMode: store.SSHCredentialEphemeral,
	}
	createTestNode(t, st, sshNode)

	// Disabling "agent" in allowed_access_modes blocks install-agent AND ssh-tunnels/bootstrap with 403.
	setSSHOnly := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/settings", map[string]any{
		"settings": map[string]string{
			SettingAllowedAccessModes: "ssh",
		},
	})
	require.Equal(t, http.StatusOK, setSSHOnly.Code, setSSHOnly.Body.String())
	require.True(t, isAccessModeAllowed(ctx, st, store.AccessModeSSH))
	require.False(t, isAccessModeAllowed(ctx, st, store.AccessModeAgent))

	instDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/node-policy-1/install-agent", map[string]any{
		"server_url": "https://cp.example.com:8443",
		"password":   "irrelevant",
	})
	require.Equal(t, http.StatusForbidden, instDenied.Code, instDenied.Body.String())

	bootDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/ssh-tunnels/bootstrap", map[string]any{
		"ssh_host":   "10.50.0.10",
		"ssh_user":   "root",
		"auth_type":  "password",
		"password":   "irrelevant",
		"server_url": "https://cp.example.com:8443",
	})
	require.Equal(t, http.StatusForbidden, bootDenied.Code, bootDenied.Body.String())

	tokenDefaultDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/tokens", map[string]any{
		"group": "prod",
	})
	require.Equal(t, http.StatusForbidden, tokenDefaultDenied.Code, tokenDefaultDenied.Body.String())
	require.Contains(t, tokenDefaultDenied.Body.String(), "当前系统策略已禁用常驻 Agent 接入模式")

	tokenAgentDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/tokens", map[string]any{
		"group": "prod",
		"role":  "agent",
	})
	require.Equal(t, http.StatusForbidden, tokenAgentDenied.Code, tokenAgentDenied.Body.String())

	tunnelDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/ssh-tunnels", map[string]any{
		"ssh_host":  "10.50.0.10",
		"ssh_user":  "root",
		"auth_type": "password",
		"password":  "irrelevant",
	})
	require.Equal(t, http.StatusForbidden, tunnelDenied.Code, tunnelDenied.Body.String())

	// Disabling "ssh" in allowed_access_modes blocks POST /api/v1/nodes/ssh with 403.
	setAgentOnly := doAuthedJSON(t, h, sess, http.MethodPut, "/api/v1/settings", map[string]any{
		"settings": map[string]string{
			SettingAllowedAccessModes: "agent",
		},
	})
	require.Equal(t, http.StatusOK, setAgentOnly.Code, setAgentOnly.Body.String())
	require.False(t, isAccessModeAllowed(ctx, st, store.AccessModeSSH))
	require.True(t, isAccessModeAllowed(ctx, st, store.AccessModeAgent))

	sshCreateDenied := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"host":            "10.50.0.20",
		"user":            "root",
		"auth_type":       "key",
		"credential_mode": "ephemeral",
	})
	require.Equal(t, http.StatusForbidden, sshCreateDenied.Code, sshCreateDenied.Body.String())
}
