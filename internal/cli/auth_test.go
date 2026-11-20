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

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/wire"
)

const cliTestPassword = "Str0ng!Passw0rd#2026"

// writeCertPEM writes a certificate as a PEM file usable as --ca-file.
func writeCertPEM(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0o600))
	return path
}

// TestLoginSavesSession runs the real first-startup flow against a live
// control plane: init the admin account, then "opsx login" with the
// password supplied via OPSX_PASSWORD (non-TTY) and verify the session
// file carries the server, session cookie and CSRF token.
func TestLoginSavesSession(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	serverDir := t.TempDir()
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

	// Fetch the site CA and initialize the admin account with an
	// insecure client (the CA is not trusted yet — same as agent join).
	insecure := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
	}}
	resp, err := insecure.Get(base + "/api/v1/agent/ca")
	require.NoError(t, err)
	caPEM, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))

	initBody, err := json.Marshal(map[string]string{"token": srv.InitToken(), "password": cliTestPassword})
	require.NoError(t, err)
	resp, err = insecure.Post(base+"/api/v1/init", "application/json", bytes.NewReader(initBody))
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)

	// Run the login command non-interactively.
	sessFile := filepath.Join(t.TempDir(), "session.json")
	t.Setenv("OPSX_SESSION_FILE", sessFile)
	t.Setenv("OPSX_PASSWORD", cliTestPassword)
	cmd := newLoginCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--server", base, "--username", "admin", "--ca-file", caFile})
	require.NoError(t, cmd.Execute())
	require.Contains(t, out.String(), "登录成功")

	sess, err := loadCLISession()
	require.NoError(t, err)
	require.Equal(t, base, sess.Server)
	require.NotEmpty(t, sess.SessionCookie)
	require.Len(t, sess.CSRFToken, 64)

	// The saved session actually authenticates against the API.
	client, err := newAPIClient(caFile)
	require.NoError(t, err)
	apiResp, err := callAPI(client, sess, http.MethodGet, "/api/v1/auth/me", nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, apiResp.Status)
	require.Contains(t, string(apiResp.Body), "admin")
}

// fakeAPIServer starts an HTTPS test server whose certificate is
// written as a CA file, and records the session cookie / CSRF header
// of each request. handler answers the API calls.
func fakeAPIServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string, *[]string) {
	t.Helper()
	var cookies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("opsx_session"); err == nil {
			cookies = append(cookies, c.Value)
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	caFile := writeCertPEM(t, srv.Certificate().Raw)
	return srv, caFile, &cookies
}

// saveTestSession persists a session pointing at the test server.
func saveTestSession(t *testing.T, serverURL string) {
	t.Helper()
	t.Setenv("OPSX_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))
	require.NoError(t, saveCLISession(&cliSession{
		Server:        serverURL,
		SessionCookie: "sess-1",
		CSRFToken:     "csrf-1",
	}))
}

func TestTaskRunViaAPI(t *testing.T) {
	var gotCSRF string
	var gotBody map[string]any
	srv, caFile, cookies := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/tasks" {
			gotCSRF = r.Header.Get("X-CSRF-Token")
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"task":{"id":"t-1","status":"pending"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	saveTestSession(t, srv.URL)

	specFile := filepath.Join(t.TempDir(), "steps.json")
	require.NoError(t, os.WriteFile(specFile, []byte(`[{"id":"s1","idempotency_key":"k1","module":"file.write","args":{"path":"/tmp/x","content":"hi"}}]`), 0o600))

	cmd := newTaskRunCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--node", "n1", "--spec", specFile, "--instance", "demo", "--ca-file", caFile})
	require.NoError(t, cmd.Execute())
	require.Contains(t, out.String(), "t-1")
	require.Equal(t, "csrf-1", gotCSRF)
	require.Equal(t, "n1", gotBody["node_id"])
	require.Equal(t, "demo", gotBody["instance"])
	require.Equal(t, []string{"sess-1"}, *cookies)
}

func TestTaskCancelViaAPI(t *testing.T) {
	var gotPath string
	srv, caFile, _ := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	saveTestSession(t, srv.URL)

	cmd := newTaskCancelCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"t-42", "--ca-file", caFile})
	require.NoError(t, cmd.Execute())
	require.Contains(t, out.String(), "t-42")
	require.Equal(t, "/api/v1/tasks/t-42/cancel", gotPath)
}

func TestPkgDeployViaAPI(t *testing.T) {
	var gotBody map[string]any
	srv, caFile, _ := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/packages/deploy" {
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tasks":[{"node_id":"n1","task_id":"t-1","status":"pending"},{"node_id":"n2","task_id":"","status":"","error":"node offline"}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	saveTestSession(t, srv.URL)

	paramsFile := filepath.Join(t.TempDir(), "params.json")
	require.NoError(t, os.WriteFile(paramsFile, []byte(`{"data_root":"/data/docker"}`), 0o600))

	cmd := newPkgDeployCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--package", "docker-engine-29.9.3-1", "--nodes", "n1, n2", "--params", paramsFile, "--ca-file", caFile})
	require.NoError(t, cmd.Execute())
	require.Contains(t, out.String(), "t-1")
	require.Contains(t, out.String(), "node offline")
	require.Equal(t, "docker-engine-29.9.3-1", gotBody["package_id"])
	require.Equal(t, []any{"n1", "n2"}, gotBody["node_ids"])
	require.Equal(t, map[string]any{"data_root": "/data/docker"}, gotBody["params"])
}

func TestPkgDeployTargetValidation(t *testing.T) {
	saveTestSession(t, "https://unused.example.com")
	cmd := newPkgDeployCommand()
	cmd.SetArgs([]string{"--package", "p1"})
	err := cmd.Execute()
	require.ErrorContains(t, err, "二选一")

	cmd = newPkgDeployCommand()
	cmd.SetArgs([]string{"--package", "p1", "--nodes", "n1", "--group", "g"})
	err = cmd.Execute()
	require.ErrorContains(t, err, "二选一")
}

func TestLoginTotpSavesSession(t *testing.T) {
	t.Setenv("OPSX_PASSWORD", "pw")
	t.Setenv("OPSX_TOTP_CODE", "123456")
	t.Setenv("OPSX_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))
	srv, caFile, _ := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"totp_required":true,"challenge":"abc"}`))
		case "/api/v1/auth/login/totp":
			http.SetCookie(w, &http.Cookie{Name: "opsx_session", Value: "sess-totp", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"username":"admin","csrf_token":"` + strings.Repeat("ab", 32) + `"}`))
		default:
			http.NotFound(w, r)
		}
	})
	cmd := newLoginCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--server", srv.URL, "--username", "admin", "--ca-file", caFile})
	require.NoError(t, cmd.Execute())
	sess, err := loadCLISession()
	require.NoError(t, err)
	require.Equal(t, "sess-totp", sess.SessionCookie)
	require.Contains(t, out.String(), "登录成功")
}

func TestLoginEnrollmentRequiredDoesNotSave(t *testing.T) {
	t.Setenv("OPSX_PASSWORD", "pw")
	t.Setenv("OPSX_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))
	srv, caFile, _ := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "opsx_session", Value: "enroll", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"enrollment_required":true,"username":"ops","csrf_token":"csrf"}`))
	})
	cmd := newLoginCommand()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--server", srv.URL, "--username", "ops", "--ca-file", caFile})
	err := cmd.Execute()
	require.ErrorContains(t, err, "个人安全")
	_, loadErr := loadCLISession()
	require.Error(t, loadErr)
}

func TestMissingSessionHint(t *testing.T) {
	t.Setenv("OPSX_SESSION_FILE", filepath.Join(t.TempDir(), "absent.json"))
	cmd := newTaskCancelCommand()
	cmd.SetArgs([]string{"t-1"})
	err := cmd.Execute()
	require.ErrorContains(t, err, "opsx login")
}
