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
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
)

// initTokenRe matches the first-startup console line carrying the
// one-time initialization token (32 random bytes in hex).
var initTokenRe = regexp.MustCompile(`Initialization token: ([0-9a-f]{64})`)

// testAdminPassword satisfies the admin password policy: at least 12
// characters with upper- and lower-case letters, digits and specials.
const testAdminPassword = "Str0ng!Passw0rd#2026"

// initFlowClient returns an HTTPS client with a cookie jar so the
// init → login → authenticated-read flow keeps its session cookies.
func initFlowClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{
		Timeout: 10 * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // test-only, loopback self-signed CA
				MinVersion:         tls.VersionTLS13,
			},
		},
	}
}

// startInitServerInDir boots a control plane in dir on an ephemeral port
// and returns the server plus its base URL.
func startInitServerInDir(t *testing.T, dir string) (*server.Server, string) {
	t.Helper()
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	return srv, "https://" + srv.Addr()
}

// postJSON sends v as a JSON POST and returns the response plus its
// fully read body.
func postJSON(t *testing.T, client *http.Client, url string, v any) (*http.Response, string) {
	t.Helper()
	blob, err := json.Marshal(v)
	require.NoError(t, err)
	resp, err := client.Post(url, "application/json", bytes.NewReader(blob))
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	return resp, string(body)
}

// TestFirstStartupPrintsInitToken verifies that a control plane with an
// empty users table prints "Initialization token: <hex>" plus the /init
// hint on startup, that the printed token completes initialization, and
// that /init then returns 404.
func TestFirstStartupPrintsInitToken(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	dir := t.TempDir()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out syncBuffer
	cmd := cli.NewServerCommand()
	cmd.SetArgs([]string{"server",
		"--data-dir", dir,
		"--listen", addr,
		"--advertise", "127.0.0.1",
		"--master-key-file", filepath.Join(dir, "master.key"),
	})
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	client := initFlowClient(t)
	require.Eventually(t, func() bool {
		resp, err := client.Get("https://" + addr + "/api/v1/agent/ca")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 50*time.Millisecond, "control plane did not become ready")

	// The console carries the token and the wizard hint.
	require.Eventually(t, func() bool {
		return initTokenRe.MatchString(out.String())
	}, 5*time.Second, 50*time.Millisecond, "console output missing initialization token: %q", out.String())
	token := initTokenRe.FindStringSubmatch(out.String())[1]
	require.Contains(t, out.String(), "https://127.0.0.1/init")

	// Before initialization GET /init serves the SPA wizard page.
	resp, body := getBody(t, client, "https://"+addr+"/init")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
	require.Contains(t, body, `<div id="root">`)

	// The printed token completes initialization.
	resp, body = postJSON(t, client, "https://"+addr+"/api/v1/init",
		map[string]string{"token": token, "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init with printed token: %s", body)

	// After initialization the wizard page is gone.
	resp, _ = getBody(t, client, "https://"+addr+"/init")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return within 5s of cancellation")
	}
}

// TestInitCreatesAdminUser verifies the full init API contract: a wrong
// token is rejected, a weak password is rejected, the correct token
// creates the admin account (login works, audit records system.init),
// a second init attempt yields 403, /init yields 404, and a restart
// issues no further token.
func TestInitCreatesAdminUser(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	dir := t.TempDir()
	srv, base := startInitServerInDir(t, dir)

	token := srv.InitToken()
	require.Len(t, token, 64, "startup must issue a 64-hex-character token")
	_, err := hex.DecodeString(token)
	require.NoError(t, err)

	client := initFlowClient(t)

	// Wrong token → 403, no user created.
	resp, body := postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": strings.Repeat("0", 64), "password": testAdminPassword})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, body, "invalid initialization token")

	// Weak password → 400 even with the correct token.
	resp, _ = postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": token, "password": "short"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Correct token and password → admin created.
	resp, body = postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": token, "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)
	require.Contains(t, body, `"admin"`)

	// The admin can log in with the chosen password: the users row and
	// its Argon2id hash are real.
	resp, body = postJSON(t, client, base+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login after init: %s", body)

	// The audit log records system.init success without leaking the
	// token or password.
	resp, body = getBody(t, client, base+"/api/v1/audit/logs")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var auditResp struct {
		Logs []struct {
			Action string `json:"action"`
			Result string `json:"result"`
		} `json:"logs"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &auditResp))
	var found bool
	for _, l := range auditResp.Logs {
		if l.Action == "system.init" && l.Result == "success" {
			found = true
		}
	}
	require.True(t, found, "audit log must contain system.init success: %s", body)
	require.NotContains(t, body, testAdminPassword)
	require.NotContains(t, body, token)

	// A second init attempt → 403 already initialized.
	resp, body = postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": token, "password": testAdminPassword})
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, body, "already initialized")

	// The wizard page now 404s.
	resp, _ = getBody(t, client, base+"/init")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Restart: an initialized control plane issues no new token.
	require.NoError(t, srv.Close())
	srv2, err := server.New(context.Background(), server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	require.Empty(t, srv2.InitToken())
	require.NoError(t, srv2.Close())

	// The users table holds exactly the admin account.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	n, err := st.CountUsers(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, n)
	u, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, "admin", u.Role)
}

// TestInitTokenCLI verifies "opsx init-token": it prints a fresh 64-hex
// token usable against a running control plane, invalidates earlier
// tokens, and refuses once initialization completed.
func TestInitTokenCLI(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	dir := t.TempDir()

	// An uninitialized data directory is required.
	require.Error(t, runServerCLI(t, io.Discard, "init-token", "--data-dir", dir))

	// Bootstrap the data directory with a short server run.
	srv0, err := server.New(context.Background(), server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	require.NoError(t, srv0.Close())

	// The CLI prints exactly one line: the token.
	var buf bytes.Buffer
	require.NoError(t, runServerCLI(t, &buf, "init-token", "--data-dir", dir))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 1, "init-token must print exactly the token")
	cliToken := lines[0]
	require.Len(t, cliToken, 64)
	_, err = hex.DecodeString(cliToken)
	require.NoError(t, err)

	// Start the control plane; startup rotates the pending token.
	srv, base := startInitServerInDir(t, dir)
	require.NotEqual(t, cliToken, srv.InitToken())

	// A fresh CLI token works against the running server and replaces
	// the startup token.
	buf.Reset()
	require.NoError(t, runServerCLI(t, &buf, "init-token", "--data-dir", dir))
	token := strings.TrimSpace(buf.String())
	require.Len(t, token, 64)
	require.NotEqual(t, srv.InitToken(), token)

	client := initFlowClient(t)
	resp, body := postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": cliToken, "password": testAdminPassword})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "stale token must be rejected: %s", body)
	resp, body = postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": token, "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init with CLI token: %s", body)

	// After initialization the CLI refuses to issue further tokens.
	err = runServerCLI(t, io.Discard, "init-token", "--data-dir", dir)
	require.Error(t, err)
	require.Contains(t, err.Error(), "已完成初始化")
}
