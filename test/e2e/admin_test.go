//go:build e2e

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

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// adminCall performs one management API request. The session and CSRF
// cookies travel in the client's cookie jar; mutating requests must also
// echo the CSRF token in the X-CSRF-Token header (pass "" to omit it and
// exercise the CSRF rejection path). A nil body sends no payload.
func adminCall(t *testing.T, client *http.Client, method, url, csrfToken string, body any) (*http.Response, string) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		blob, err := json.Marshal(body)
		require.NoError(t, err)
		rdr = bytes.NewReader(blob)
	}
	req, err := http.NewRequest(method, url, rdr)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrfToken != "" {
		req.Header.Set(auth.CSRFHeaderName, csrfToken)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	blob, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	return resp, string(blob)
}

// adminNodeEntry mirrors the fields of GET /api/v1/nodes entries the
// workflow asserts on.
type adminNodeEntry struct {
	ID     string `json:"id"`
	Group  string `json:"group"`
	Status string `json:"status"`
}

// adminAuditEntry mirrors one record of GET /api/v1/audit/logs. The hash
// chain links are internal and not part of the API representation.
type adminAuditEntry struct {
	ID         int64  `json:"id"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	Result     string `json:"result"`
}

// fetchAdminAuditLogs reads the audit log through the management API and
// returns the decoded records plus the raw body (for secret-leak checks).
func fetchAdminAuditLogs(t *testing.T, client *http.Client, base string) ([]adminAuditEntry, string) {
	t.Helper()
	resp, body := adminCall(t, client, http.MethodGet, base+"/api/v1/audit/logs?limit=1000", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "audit logs: %s", body)
	var parsed struct {
		Logs []adminAuditEntry `json:"logs"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &parsed))
	return parsed.Logs, body
}

// findAdminAuditEntry returns the first record with the given action.
func findAdminAuditEntry(logs []adminAuditEntry, action string) (adminAuditEntry, bool) {
	for _, l := range logs {
		if l.Action == action {
			return l, true
		}
	}
	return adminAuditEntry{}, false
}

// TestFullAdminWorkflow walks the complete management interface lifecycle
// over HTTPS against a real control plane: first startup → init token →
// POST /init → login (session cookie + CSRF token) → POST /tokens →
// agent join and run → node online → metrics query → audit log →
// DELETE /nodes/{id} → node.delete audited → logout → audit hash chain
// verified on the persisted database.
func TestFullAdminWorkflow(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	serverDir := t.TempDir()
	agentDir := t.TempDir()

	// 1. First startup with an empty users table: the control plane
	// issues a one-time initialization token. Fast test timings keep the
	// online/revocation transitions quick.
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       serverDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(serverDir, "master.key"),
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + srv.Addr()

	// 2. The initialization token is available from InitToken().
	initToken := srv.InitToken()
	require.Len(t, initToken, 64, "first startup must issue a 64-hex-character init token")

	client := initFlowClient(t)

	// Before login the management API demands a session.
	resp, body := getBody(t, client, base+"/api/v1/nodes")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// 3. POST /api/v1/init creates the admin account.
	resp, body = postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": initToken, "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)
	require.Contains(t, body, `"admin"`)

	// 4. Login issues the session cookie and the CSRF token; the _csrf
	// cookie must carry exactly the token from the response body.
	resp, body = postJSON(t, client, base+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login: %s", body)
	var loginResp struct {
		Username  string `json:"username"`
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &loginResp))
	require.Equal(t, "admin", loginResp.Username)
	require.Len(t, loginResp.CSRFToken, 64)
	csrf := loginResp.CSRFToken

	baseURL, err := url.Parse(base)
	require.NoError(t, err)
	var sessionCookie, csrfCookie string
	for _, c := range client.Jar.Cookies(baseURL) {
		switch c.Name {
		case auth.SessionCookieName:
			sessionCookie = c.Value
		case auth.CSRFCookieName:
			csrfCookie = c.Value
		}
	}
	require.NotEmpty(t, sessionCookie, "login must set the session cookie")
	require.Equal(t, csrf, csrfCookie, "_csrf cookie must match the login response token")

	// The session identifies the admin user.
	resp, body = adminCall(t, client, http.MethodGet, base+"/api/v1/auth/me", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "auth/me: %s", body)
	require.Contains(t, body, `"admin"`)

	// CSRF enforcement: a mutating call without the header is rejected
	// even though the session cookie is present.
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", "",
		map[string]string{"group": "e2e-admin"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, body, "csrf")

	// 5. POST /api/v1/tokens creates a one-time join token; the returned
	// CA fingerprint matches the control plane's site CA.
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", csrf,
		map[string]string{"group": "e2e-admin", "ttl": "1h"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "create token: %s", body)
	var tokenResp struct {
		Token         string `json:"token"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tokenResp))
	require.Contains(t, tokenResp.Token, ".")
	require.Equal(t, srv.CAFingerprint(), tokenResp.CAFingerprint)
	joinToken := tokenResp.Token

	// 6. The agent joins with the API-issued token and CA pin, then runs
	// with fast heartbeats and a 1s metrics collection interval.
	configPath := filepath.Join(agentDir, "agent.yaml")
	pkiDir := filepath.Join(agentDir, "pki")
	var joinOut bytes.Buffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", base,
		"--token", joinToken,
		"--ca-pin", tokenResp.CAFingerprint,
		"--config", configPath,
		"--pki-dir", pkiDir,
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID, "join output must contain the node ID: %q", joinOut.String())

	// Point policy_file at a missing file so the agent runs with the
	// default collect-only policy.
	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.PolicyFile = filepath.Join(agentDir, "policy.yaml")
	cfg.StateDir = agentDir
	require.NoError(t, agent.SaveConfig(configPath, cfg))

	agentCtx, agentCancel := context.WithCancel(context.Background())
	defer agentCancel()
	var agentLog syncBuffer
	runCmd := cli.NewAgentCommand()
	runCmd.SetArgs([]string{"run",
		"--config", configPath,
		"--heartbeat-interval", "100ms",
		"--metrics-interval", "1s",
		"--wal-dir", filepath.Join(agentDir, "wal"),
	})
	runCmd.SetOut(io.Discard)
	runCmd.SetErr(&agentLog)
	agentDone := make(chan error, 1)
	go func() { agentDone <- runCmd.ExecuteContext(agentCtx) }()

	// 7. GET /api/v1/nodes shows the joined node online in the token's
	// group.
	var onlineNode adminNodeEntry
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, client, http.MethodGet, base+"/api/v1/nodes", "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var parsed struct {
			Nodes []adminNodeEntry `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return false
		}
		for _, n := range parsed.Nodes {
			if n.ID == nodeID && n.Status == "online" {
				onlineNode = n
				return true
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "node %s never became online", nodeID)
	require.Equal(t, "e2e-admin", onlineNode.Group)

	// The single-node read agrees with the list.
	resp, body = adminCall(t, client, http.MethodGet, base+"/api/v1/nodes/"+nodeID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get node: %s", body)
	var singleNode adminNodeEntry
	require.NoError(t, json.Unmarshal([]byte(body), &singleNode))
	require.Equal(t, nodeID, singleNode.ID)
	require.Equal(t, "online", singleNode.Status)

	// The join token is listed without its secret and marked used.
	resp, body = adminCall(t, client, http.MethodGet, base+"/api/v1/tokens", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list tokens: %s", body)
	require.NotContains(t, body, joinToken, "token list must never expose the full token")
	var tokensResp struct {
		Tokens []struct {
			ID     string     `json:"id"`
			Group  string     `json:"group"`
			UsedAt *time.Time `json:"used_at"`
		} `json:"tokens"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tokensResp))
	tokenID, _, ok := strings.Cut(joinToken, ".")
	require.True(t, ok)
	var listed bool
	for _, tok := range tokensResp.Tokens {
		if tok.ID == tokenID {
			listed = true
			require.Equal(t, "e2e-admin", tok.Group)
			require.NotNil(t, tok.UsedAt, "join must mark the token used")
		}
	}
	require.True(t, listed, "created token %s must appear in the token list: %s", tokenID, body)

	// 8. GET /api/v1/metrics/query returns the host metrics the running
	// agent reports for this node.
	expr := fmt.Sprintf(`cpu_usage_idle{node_id=%q}`, nodeID)
	metricsURL := base + "/api/v1/metrics/query?query=" + url.QueryEscape(expr)
	var queryResp queryEnvelope
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, client, http.MethodGet, metricsURL, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		if err := json.Unmarshal([]byte(body), &queryResp); err != nil {
			return false
		}
		return queryResp.Status == "success" && len(queryResp.Data.Result) > 0
	}, 15*time.Second, 500*time.Millisecond, "metrics query never returned samples")
	require.Equal(t, "vector", queryResp.Data.ResultType)
	for _, s := range queryResp.Data.Result {
		require.Equal(t, "cpu_usage_idle", s.Metric["__name__"])
		require.Equal(t, nodeID, s.Metric["node_id"])
	}

	// 9. The audit log recorded every operation so far, attributes them
	// to the admin session, and leaks no secrets.
	logs, auditBody := fetchAdminAuditLogs(t, client, base)
	for _, action := range []string{"system.init", "user.login", "token.create"} {
		entry, found := findAdminAuditEntry(logs, action)
		require.True(t, found, "audit log must contain %s: %s", action, auditBody)
		require.Equal(t, "success", entry.Result, "action %s", action)
		require.Equal(t, "admin", entry.Actor, "action %s", action)
	}
	require.NotContains(t, auditBody, testAdminPassword)
	require.NotContains(t, auditBody, initToken)
	require.NotContains(t, auditBody, joinToken)
	require.NotContains(t, auditBody, csrf)

	// 10. DELETE /api/v1/nodes/{id} removes the node (with CSRF header).
	resp, body = adminCall(t, client, http.MethodDelete,
		base+"/api/v1/nodes/"+nodeID+"?reason="+url.QueryEscape("e2e 管理接口测试"), csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "delete node: %s", body)

	resp, body = adminCall(t, client, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var afterDelete struct {
		Nodes []adminNodeEntry `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &afterDelete))
	require.Empty(t, afterDelete.Nodes, "node list must be empty after delete: %s", body)
	resp, _ = adminCall(t, client, http.MethodGet, base+"/api/v1/nodes/"+nodeID, "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// 11. The audit log records node.delete against the deleted node,
	// and the revoked agent logs the revocation.
	logs, auditBody = fetchAdminAuditLogs(t, client, base)
	entry, found := findAdminAuditEntry(logs, "node.delete")
	require.True(t, found, "audit log must contain node.delete: %s", auditBody)
	require.Equal(t, "success", entry.Result)
	require.Equal(t, "admin", entry.Actor)
	require.Equal(t, "node", entry.TargetType)
	require.Equal(t, nodeID, entry.TargetID)
	require.Eventually(t, func() bool {
		return strings.Contains(agentLog.String(), "已被吊销")
	}, 5*time.Second, 100*time.Millisecond, "agent never logged revocation")

	// Logout destroys the session and is audited; afterwards the same
	// cookie jar no longer authenticates.
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/auth/logout", csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "logout: %s", body)
	resp, _ = adminCall(t, client, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "session must be invalid after logout")

	// Shut the agent and the control plane down cleanly.
	agentCancel()
	select {
	case err := <-agentDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("agent run did not return within 5s of cancellation")
	}
	require.NoError(t, srv.Close())

	// The persisted audit hash chain is intact, and the logout was
	// recorded as the final operation.
	st, err := store.Open(context.Background(), filepath.Join(serverDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	require.NoError(t, audit.VerifyChain(context.Background(), st), "audit hash chain must verify")
	entries, err := audit.List(context.Background(), st,
		time.Now().Add(-time.Hour), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var logoutFound bool
	for _, e := range entries {
		if e.Action == "user.logout" && e.Result == "success" && e.Actor == "admin" {
			logoutFound = true
		}
	}
	require.True(t, logoutFound, "audit log must contain user.logout success")
}
