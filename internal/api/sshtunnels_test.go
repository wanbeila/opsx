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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/sshtunnel"
)

func TestSSHTunnelsAPIValidationAndAuditMasksSecrets(t *testing.T) {
	st := openTestStore(t)
	mgr := sshtunnel.NewManager(func() string { return "127.0.0.1:8443" })
	t.Cleanup(mgr.Close)

	h := NewRouter(st, RouterOptions{SSHTunnels: mgr})
	cookie := loginAdminCookie(t, st, h)

	// Empty list works.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ssh-tunnels", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"tunnels":[]`)

	// Missing password/invalid key returns 400 and writes an audit entry
	// without leaking the secret value.
	secretPass := "UltraSecretSSHPass!999"
	body, _ := json.Marshal(map[string]any{
		"name":             "tx-bad",
		"ssh_host":         "127.0.0.1",
		"ssh_port":         1,
		"ssh_user":         "root",
		"auth_type":        "key",
		"password":         secretPass,
		"private_key_pem":  "not-a-valid-key",
		"remote_bind_port": 18443,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ssh-tunnels", bytes.NewReader(body))
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)

	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs?limit=20", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var auditResp struct {
		Logs []struct {
			Action string `json:"action"`
			Params string `json:"params"`
		} `json:"logs"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &auditResp))
	found := false
	for _, entry := range auditResp.Logs {
		if entry.Action == "sshtunnel.create" {
			found = true
			require.NotContains(t, entry.Params, secretPass)
			require.NotContains(t, entry.Params, "not-a-valid-key")
		}
	}
	require.True(t, found, "expected sshtunnel.create audit record")

	// Deleting unknown tunnel returns 404.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/ssh-tunnels/ssh-missing", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}
