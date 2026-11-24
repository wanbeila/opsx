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
	"context"
	"crypto/tls"
	"io"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/ui"
)

// uiTestClient returns an HTTPS client that trusts the test server's
// self-signed site CA (verification is skipped for these loopback tests).
func uiTestClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // test-only, loopback self-signed CA
				MinVersion:         tls.VersionTLS13,
			},
		},
	}
}

// startUIServer boots a control plane with default options on an ephemeral
// port and returns its base URL. UIEnabled is deliberately left unset so
// the test exercises the default (UI enabled).
func startUIServer(t *testing.T) string {
	t.Helper()
	t.Setenv("OPSX_MASTER_KEY", "")
	dir := t.TempDir()
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + srv.Addr()
}

// getBody performs a GET and returns the response plus its fully read body.
func getBody(t *testing.T, client *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := client.Get(url)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	return resp, string(body)
}

// TestEmbeddedUIServesIndexHTML verifies that the embedded frontend is
// served on the control-plane HTTPS port: the root returns index.html,
// client-side routes fall back to it, and real static assets are served
// with their own content type.
func TestEmbeddedUIServesIndexHTML(t *testing.T) {
	base := startUIServer(t)
	client := uiTestClient()

	// GET / → 200, text/html, and the SPA root element.
	resp, body := getBody(t, client, base+"/")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/html")
	require.Contains(t, body, `<div id="root">`)

	// SPA fallback: a client-side route that is not a static file still
	// returns index.html so a refresh does not 404.
	for _, route := range []string{"/nodes", "/login", "/tokens"} {
		resp, body := getBody(t, client, base+route)
		require.Equal(t, http.StatusOK, resp.StatusCode, "route %s", route)
		require.Contains(t, resp.Header.Get("Content-Type"), "text/html", "route %s", route)
		require.Contains(t, body, `<div id="root">`, "route %s", route)
	}

	// A real hashed asset is served as JavaScript, not the SPA fallback.
	entries, err := fs.ReadDir(ui.Dist, "dist/assets")
	require.NoError(t, err)
	var jsAsset string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".js") {
			jsAsset = e.Name()
			break
		}
	}
	require.NotEmpty(t, jsAsset, "embedded dist must contain a JS asset")
	resp, body = getBody(t, client, base+"/assets/"+jsAsset)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "javascript")
	require.NotContains(t, body, `<div id="root">`)
}

// TestAPIRoutesNotOverriddenByUI verifies that mounting the static UI does
// not shadow the REST API or the agent gateway: API paths keep their JSON
// responses and status codes instead of falling back to index.html.
func TestAPIRoutesNotOverriddenByUI(t *testing.T) {
	base := startUIServer(t)
	client := uiTestClient()

	// GET /api/v1/nodes without a session → 401 JSON, not 200 HTML.
	resp, body := getBody(t, client, base+"/api/v1/nodes")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	require.NotContains(t, body, `<div id="root">`)

	// The P1 agent connect path is preserved: it demands a client
	// certificate (401) rather than being served as a static/SPA route.
	resp, body = getBody(t, client, base+"/api/v1/agent/connect")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.NotContains(t, resp.Header.Get("Content-Type"), "text/html")
	require.NotContains(t, body, `<div id="root">`)

	// An unknown API path is still handled by the API router (session auth
	// rejects it with a JSON 401 before routing), never the SPA fallback.
	resp, body = getBody(t, client, base+"/api/v1/no-such-endpoint")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	require.NotContains(t, body, `<div id="root">`)

	// Any /api/ prefix outside the versioned router is still never HTML.
	resp, body = getBody(t, client, base+"/api/unknown")
	require.NotContains(t, resp.Header.Get("Content-Type"), "text/html")
	require.NotContains(t, body, `<div id="root">`)
}
