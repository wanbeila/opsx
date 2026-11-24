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
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestRelayGroupAndCatalog(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	serverDir := t.TempDir()
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       serverDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(serverDir, "master.key"),
		Timing:        wire.Timing{},
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + srv.Addr()
	client := initFlowClient(t)

	resp, body := postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": srv.InitToken(), "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)
	resp, body = postJSON(t, client, base+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login: %s", body)
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &loginResp))

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/relay-groups", loginResp.CSRFToken, map[string]any{
		"name": "edge", "addresses": []string{"10.0.0.5:7443"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "relay group: %s", body)

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", loginResp.CSRFToken, map[string]any{
		"group": "default", "role": "agent", "relay_group": "edge",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "agent token: %s", body)

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", loginResp.CSRFToken, map[string]any{
		"group": "default", "role": "relay", "relay_group": "edge",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "relay token: %s", body)

	resp, body = adminCall(t, client, http.MethodGet, base+"/api/v1/catalog?arch=loong64", loginResp.CSRFToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "catalog: %s", body)
	require.Contains(t, body, "catalog")
}
