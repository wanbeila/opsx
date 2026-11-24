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
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
)

// TestTwoPersonDelete walks one uninstall from request to a single use of
// the approval. A second use of the same header must not delete anything
// else and must not add another successful deployment.delete audit.
func TestTwoPersonDelete(t *testing.T) {
	srv, base := startInitServerInDir(t, t.TempDir())
	admin := initFlowClient(t)
	resp, body := postJSON(t, admin, base+"/api/v1/init", map[string]string{
		"token":    srv.InitToken(),
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)

	admin, csrf := loginCSRF(t, base, "admin", testAdminPassword)
	resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/deployments", csrf, map[string]any{
		"name":       "e2e-approval",
		"package_id": "pkg-approval",
		"runtime":    "systemd",
		"targets":    map[string]string{"group": "prod"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create: %s", body)
	var created struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &created))
	require.NotEmpty(t, created.ID)
	depURL := base + "/api/v1/deployments/" + created.ID

	resp, body = deleteWithApproval(t, admin, depURL, csrf, "")
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "delete without approval: %s", body)
	var pending struct {
		ApprovalRequired bool   `json:"approval_required"`
		ID               string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &pending))
	require.True(t, pending.ApprovalRequired)
	require.NotEmpty(t, pending.ID)

	resp, body = adminCall(t, admin, http.MethodGet, depURL, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "deployment must still exist: %s", body)

	resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/users", csrf, map[string]any{
		"username": "releaser",
		"password": testAdminPassword,
		"role":     "release",
		"scope":    map[string][]string{"groups": {}, "deployments": {}, "envs": {}},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create release user: %s", body)

	releaser, releaserCSRF := loginCSRF(t, base, "releaser", testAdminPassword)
	resp, body = adminCall(t, releaser, http.MethodPost, base+"/api/v1/approvals/"+pending.ID+"/approve", releaserCSRF, map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, "approve: %s", body)

	resp, body = deleteWithApproval(t, admin, depURL, csrf, pending.ID)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "approved delete: %s", body)
	resp, body = adminCall(t, admin, http.MethodGet, depURL, "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "deployment must be gone: %s", body)

	before := countDeleteSuccess(t, admin, base)
	resp, body = deleteWithApproval(t, admin, depURL, csrf, pending.ID)
	require.Equal(t, http.StatusConflict, resp.StatusCode, "second use: %s", body)
	require.Equal(t, before, countDeleteSuccess(t, admin, base), "a rejected reuse must not add a successful delete audit")
}

func deleteWithApproval(t *testing.T, client *http.Client, url, csrf, approvalID string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	require.NoError(t, err)
	req.Header.Set(auth.CSRFHeaderName, csrf)
	if approvalID != "" {
		req.Header.Set("X-Approval-Id", approvalID)
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	blob, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	return resp, string(blob)
}

func countDeleteSuccess(t *testing.T, client *http.Client, base string) int {
	t.Helper()
	logs, _ := fetchAdminAuditLogs(t, client, base)
	n := 0
	for _, entry := range logs {
		if entry.Action == "deployment.delete" && entry.Result == "success" {
			n++
		}
	}
	return n
}
