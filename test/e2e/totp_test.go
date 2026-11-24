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
	"encoding/base32"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
)

func TestTotpLoginAndRequiredPolicy(t *testing.T) {
	srv, base := startInitServerInDir(t, t.TempDir())
	admin := initFlowClient(t)
	resp, body := postJSON(t, admin, base+"/api/v1/init", map[string]string{
		"token":    srv.InitToken(),
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)

	admin, csrf := loginCSRF(t, base, "admin", testAdminPassword)
	resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/auth/totp/begin", csrf, map[string]any{})
	require.Equal(t, http.StatusOK, resp.StatusCode, "begin: %s", body)
	var begun struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &begun))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begun.Secret)
	require.NoError(t, err)
	confirmedStep := time.Now().Unix() / 30
	resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/auth/totp/confirm", csrf, map[string]string{
		"code": auth.Code(raw, confirmedStep, 6),
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "confirm: %s", body)

	fresh := initFlowClient(t)
	resp, body = postJSON(t, fresh, base+"/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "password step: %s", body)
	var challenge struct {
		TotpRequired bool   `json:"totp_required"`
		Challenge    string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &challenge))
	require.True(t, challenge.TotpRequired, body)
	require.NotEmpty(t, challenge.Challenge)
	resp, body = adminCall(t, fresh, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "nodes before code: %s", body)

	// Confirm consumed the current step, so the login code has to come from
	// the next step.
	next := time.Unix((confirmedStep+1)*30, 0)
	if wait := time.Until(next) + 200*time.Millisecond; wait > 0 {
		time.Sleep(wait)
	}
	resp, body = postJSON(t, fresh, base+"/api/v1/auth/login/totp", map[string]string{
		"challenge": challenge.Challenge,
		"code":      auth.Code(raw, time.Now().Unix()/30, 6),
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login totp: %s", body)
	resp, body = adminCall(t, fresh, http.MethodGet, base+"/api/v1/auth/me", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "me: %s", body)
	var me struct {
		TotpEnabled bool `json:"totp_enabled"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &me))
	require.True(t, me.TotpEnabled, body)

	resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/totp/policy", csrf, map[string]any{
		"required": true,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "policy: %s", body)

	for _, user := range []struct {
		name string
		role string
	}{
		{name: "reader", role: "readonly"},
		{name: "ops", role: "ops"},
	} {
		resp, body = adminCall(t, admin, http.MethodPost, base+"/api/v1/users", csrf, map[string]any{
			"username": user.name,
			"password": testAdminPassword,
			"role":     user.role,
			"scope":    map[string][]string{"groups": {}, "deployments": {}, "envs": {}},
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, "create %s: %s", user.name, body)
	}

	reader, _ := loginCSRF(t, base, "reader", testAdminPassword)
	resp, body = adminCall(t, reader, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "readonly nodes: %s", body)

	ops := initFlowClient(t)
	resp, body = postJSON(t, ops, base+"/api/v1/auth/login", map[string]string{
		"username": "ops",
		"password": testAdminPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "ops login: %s", body)
	var enroll struct {
		EnrollmentRequired bool `json:"enrollment_required"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &enroll))
	require.True(t, enroll.EnrollmentRequired, body)
	resp, body = adminCall(t, ops, http.MethodGet, base+"/api/v1/nodes", "", nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "ops nodes: %s", body)
}
