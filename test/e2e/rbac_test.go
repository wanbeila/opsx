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
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// loginCSRF logs in and returns a client whose jar holds the session
// plus the CSRF token from the login body.
func loginCSRF(t *testing.T, base, username, password string) (*http.Client, string) {
	t.Helper()
	client := initFlowClient(t)
	resp, body := postJSON(t, client, base+"/api/v1/auth/login", map[string]string{
		"username": username,
		"password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login %s: %s", username, body)
	var parsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &parsed))
	require.NotEmpty(t, parsed.CSRFToken)
	return client, parsed.CSRFToken
}

func TestReadonlyAndAuditor(t *testing.T) {
	srv, base := startInitServerInDir(t, t.TempDir())
	admin := initFlowClient(t)

	resp, body := postJSON(t, admin, base+"/api/v1/init", map[string]string{
		"token":    srv.InitToken(),
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)

	admin, csrf := loginCSRF(t, base, "admin", testAdminPassword)
	for _, user := range []struct {
		name string
		role string
	}{
		{name: "reader", role: "readonly"},
		{name: "auditor", role: "auditor"},
	} {
		resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/users", csrf, map[string]any{
			"username": user.name,
			"password": testAdminPassword,
			"role":     user.role,
			"scope":    map[string][]string{"groups": {}, "deployments": {}, "envs": {}},
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, "create %s: %s", user.name, body)
		require.NotContains(t, body, "password_hash")
	}

	reader, readerCSRF := loginCSRF(t, base, "reader", testAdminPassword)
	resp, body = adminCall(t, reader, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "readonly nodes: %s", body)
	resp, body = adminCall(t, reader, http.MethodDelete, base+"/api/v1/nodes/missing-node", readerCSRF, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "readonly delete: %s", body)
	require.NotEqual(t, http.StatusUnauthorized, resp.StatusCode)

	auditor, auditorCSRF := loginCSRF(t, base, "auditor", testAdminPassword)
	resp, body = adminCall(t, auditor, http.MethodGet, base+"/api/v1/audit/logs", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "auditor audit: %s", body)
	resp, body = adminCall(t, auditor, http.MethodPost, base+"/api/v1/site-secrets/example/rotate", auditorCSRF, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "auditor rotate: %s", body)
}
