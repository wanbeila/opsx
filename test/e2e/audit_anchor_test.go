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

func TestAuditRetentionFloorE2E(t *testing.T) {
	srv, base := startInitServerInDir(t, t.TempDir())
	client := initFlowClient(t)
	resp, body := postJSON(t, client, base+"/api/v1/init", map[string]string{
		"token":    srv.InitToken(),
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)

	admin, csrf := loginCSRF(t, base, "admin", testAdminPassword)
	resp, body = adminCall(t, admin, http.MethodPut, base+"/api/v1/settings", csrf,
		map[string]any{"settings": map[string]string{"audit_retention": "90d"}})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, body)

	resp, body = adminCall(t, admin, http.MethodGet, base+"/api/v1/settings", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	var got struct {
		Settings map[string]string `json:"settings"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.Equal(t, "180d", got.Settings["audit_retention"])
}
