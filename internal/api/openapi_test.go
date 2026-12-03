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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOpenAPISpecAvailable checks the documentation endpoint is public:
// no session cookie, CSRF protection enabled, still 200 with the spec.
func TestOpenAPISpecAvailable(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "openapi")
	require.Contains(t, w.Header().Get("Content-Type"), "application/json")
}

// TestOpenAPISpecValidDocument checks the served body parses as an
// OpenAPI 3.0 document with the basic required sections.
func TestOpenAPISpecValidDocument(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
	require.True(t, strings.HasPrefix(doc["openapi"].(string), "3.0"), "openapi version: %v", doc["openapi"])
	require.NotEmpty(t, doc["info"])
	require.NotEmpty(t, doc["paths"])
	require.NotEmpty(t, doc["components"])
}

// TestOpenAPISpecCoversAllRoutes checks every management endpoint has a
// path item with the right method and at least one response, and that
// the public endpoints opt out of the global session security.
func TestOpenAPISpecCoversAllRoutes(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))

	routes := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodGet, "/api/v1/auth/me"},
		{http.MethodGet, "/api/v1/nodes"},
		{http.MethodPost, "/api/v1/nodes/ssh"},
		{http.MethodGet, "/api/v1/nodes/{id}"},
		{http.MethodGet, "/api/v1/nodes/{id}/installed-apps"},
		{http.MethodPut, "/api/v1/nodes/{id}/ssh"},
		{http.MethodPost, "/api/v1/nodes/{id}/test-ssh"},
		{http.MethodPost, "/api/v1/nodes/{id}/install-agent"},
		{http.MethodPost, "/api/v1/nodes/{id}/uninstall-agent"},
		{http.MethodGet, "/api/v1/nodes/{id}/ssh-compose/status"},
		{http.MethodPost, "/api/v1/nodes/{id}/ssh-compose/status"},
		{http.MethodGet, "/api/v1/nodes/{id}/ssh-compose/logs"},
		{http.MethodPost, "/api/v1/nodes/{id}/ssh-compose/logs"},
		{http.MethodDelete, "/api/v1/nodes/{id}"},
		{http.MethodPost, "/api/v1/tokens"},
		{http.MethodGet, "/api/v1/tokens"},
		{http.MethodDelete, "/api/v1/tokens/{id}"},
		{http.MethodGet, "/api/v1/metrics/query"},
		{http.MethodGet, "/api/v1/metrics/query_range"},
		{http.MethodGet, "/api/v1/audit/logs"},
		{http.MethodPost, "/api/v1/commands"},
		{http.MethodPost, "/api/v1/tasks"},
		{http.MethodGet, "/api/v1/tasks"},
		{http.MethodGet, "/api/v1/tasks/{id}"},
		{http.MethodPost, "/api/v1/tasks/{id}/cancel"},
		{http.MethodGet, "/api/v1/packages"},
		{http.MethodGet, "/api/v1/packages/{id}"},
		{http.MethodDelete, "/api/v1/packages/{id}"},
		{http.MethodPost, "/api/v1/packages/import"},
		{http.MethodPost, "/api/v1/packages/validate"},
		{http.MethodPost, "/api/v1/packages/build"},
		{http.MethodPost, "/api/v1/packages/sign"},
		{http.MethodGet, "/api/v1/artifacts"},
		{http.MethodPost, "/api/v1/artifacts"},
		{http.MethodDelete, "/api/v1/artifacts/{sha256}"},
		{http.MethodPost, "/api/v1/bundles/import"},
		{http.MethodGet, "/api/v1/trusted-keys"},
		{http.MethodPost, "/api/v1/trusted-keys"},
		{http.MethodDelete, "/api/v1/trusted-keys/{key_id}"},
		{http.MethodGet, "/api/v1/signing-keys"},
		{http.MethodPost, "/api/v1/signing-keys"},
		{http.MethodDelete, "/api/v1/signing-keys/{key_id}"},
		{http.MethodPost, "/api/v1/init"},
		{http.MethodGet, "/api/v1/openapi.json"},
		{http.MethodGet, "/api/v1/instance-backups/schedules"},
		{http.MethodPost, "/api/v1/instance-backups/schedules"},
		{http.MethodDelete, "/api/v1/instance-backups/schedules/{id}"},
		{http.MethodPost, "/api/v1/instance-backups/schedules/{id}/run"},
		{http.MethodGet, "/api/v1/instance-backups"},
		{http.MethodPost, "/api/v1/instance-backups/{id}/verify"},
		{http.MethodPost, "/api/v1/instance-backups/{id}/restore"},
		{http.MethodGet, "/api/v1/separation"},
		{http.MethodPost, "/api/v1/license/import"},
		{http.MethodGet, "/api/v1/license/activation-request"},
		{http.MethodGet, "/api/v1/port-forwards"},
		{http.MethodPost, "/api/v1/port-forwards"},
		{http.MethodDelete, "/api/v1/port-forwards/{id}"},
		{http.MethodGet, "/api/v1/nodes/{id}/port-forward/ws"},
		{http.MethodGet, "/api/v1/ssh-tunnels"},
		{http.MethodPost, "/api/v1/ssh-tunnels"},
		{http.MethodPost, "/api/v1/ssh-tunnels/bootstrap"},
		{http.MethodDelete, "/api/v1/ssh-tunnels/{id}"},
		{http.MethodGet, "/api/v1/registries"},
		{http.MethodPost, "/api/v1/registries"},
		{http.MethodPut, "/api/v1/registries/{id}"},
		{http.MethodDelete, "/api/v1/registries/{id}"},
		{http.MethodPost, "/api/v1/registries/{id}/test"},
		{http.MethodPost, "/api/v1/catalog/apps"},
		{http.MethodGet, "/api/v1/catalog/apps/{id}"},
		{http.MethodPut, "/api/v1/catalog/apps/{id}"},
		{http.MethodPost, "/api/v1/catalog/apps/{id}/delivery-bundle"},
		{http.MethodPost, "/api/v1/packages/push-bundle"},
		{http.MethodPost, "/mcp"},
		{http.MethodGet, "/api/v1/store/spec"},
		{http.MethodGet, "/api/v1/store/submissions"},
		{http.MethodPost, "/api/v1/store/submissions"},
		{http.MethodPost, "/api/v1/store/submissions/validate"},
		{http.MethodGet, "/api/v1/store/submissions/{id}"},
		{http.MethodPost, "/api/v1/store/submissions/{id}/approve"},
		{http.MethodPost, "/api/v1/store/submissions/{id}/reject"},
		{http.MethodPost, "/api/v1/store/offline/export"},
		{http.MethodPost, "/api/v1/store/offline/import"},
	}
	for _, rt := range routes {
		pathItem, ok := doc.Paths[rt.path]
		require.True(t, ok, "missing path %s", rt.path)
		opRaw, ok := pathItem[strings.ToLower(rt.method)]
		require.True(t, ok, "missing operation %s %s", rt.method, rt.path)

		var op struct {
			Responses map[string]json.RawMessage `json:"responses"`
			Security  []map[string][]string      `json:"security"`
		}
		require.NoError(t, json.Unmarshal(opRaw, &op), "%s %s", rt.method, rt.path)
		require.NotEmpty(t, op.Responses, "%s %s has no responses", rt.method, rt.path)
	}

	// Public endpoints must declare an empty security list so the global
	// sessionCookie requirement does not apply to them.
	public := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/init"},
		{http.MethodGet, "/api/v1/openapi.json"},
	}
	for _, rt := range public {
		var op struct {
			Security []map[string][]string `json:"security"`
		}
		require.NoError(t, json.Unmarshal(doc.Paths[rt.path][strings.ToLower(rt.method)], &op))
		require.NotNil(t, op.Security, "%s %s must override global security", rt.method, rt.path)
		require.Empty(t, op.Security, "%s %s must be public", rt.method, rt.path)
	}
}
