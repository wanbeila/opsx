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
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAgentListenIsolatesAdminRoutes(t *testing.T) {
	o := testOptions(t)
	o.AgentListen = "127.0.0.1:0"
	srv := startTestServer(t, o)

	require.NotEmpty(t, srv.AgentAddr())
	require.NotEqual(t, srv.Addr(), srv.AgentAddr())
	// SSH reverse tunnels should target the isolated agent listener when enabled.
	require.Equal(t, srv.AgentAddr(), srv.localDialAddr())

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool(t, srv),
				MinVersion: tls.VersionTLS13,
			},
		},
	}

	// Allowed agent routes work on the dedicated agent listener.
	for _, path := range []string{"/health", "/api/v1/agent/ca"} {
		resp, err := client.Get("https://" + srv.AgentAddr() + path)
		require.NoError(t, err, path)
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
	}

	// Web UI, login, OpenAPI, admin REST endpoints and artifact DELETE must be 404.
	blocked := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/login"},
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodGet, "/api/v1/openapi.json"},
		{http.MethodGet, "/api/v1/nodes"},
		{http.MethodGet, "/api/v1/artifacts"},
		{http.MethodDelete, "/api/v1/artifacts/0000000000000000000000000000000000000000000000000000000000000000"},
	}
	for _, tc := range blocked {
		req, err := http.NewRequest(tc.method, "https://"+srv.AgentAddr()+tc.path, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err, "%s %s", tc.method, tc.path)
		resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode, "%s %s must be blocked on agent-only port", tc.method, tc.path)
	}

	// Management port continues to serve OpenAPI and /api/v1/agent/ca (needed by opsx login).
	for _, path := range []string{"/api/v1/openapi.json", "/api/v1/agent/ca"} {
		resp, err := client.Get("https://" + srv.Addr() + path)
		require.NoError(t, err, path)
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, path)
	}
}
