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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newGatewayTestRouter builds a CSRF-enabled router with only the
// gateway route service wired in.
func newGatewayTestRouter(t *testing.T, st *store.Store) http.Handler {
	t.Helper()
	return NewRouter(st, RouterOptions{CSRFEnabled: true, GatewayRoutes: gateway.NewService(st)})
}

// gatewayRouteManifest renders a GatewayRoute manifest with the given
// name/host/path.
func gatewayRouteManifest(name, host, path string) string {
	return "apiVersion: opsx.suaniao.tech/v1alpha1\n" +
		"kind: GatewayRoute\n" +
		"metadata:\n  name: " + name + "\n" +
		"host: \"" + host + "\"\n" +
		"path: " + path + "\n" +
		"port: 8080\n" +
		"upstream: legacy-server\n"
}

// decodeRouteConflicts extracts the conflicts array of a
// check-conflicts response.
func decodeRouteConflicts(t *testing.T, w *httptest.ResponseRecorder) []routeConflictView {
	t.Helper()
	var body struct {
		Conflicts []routeConflictView `json:"conflicts"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	require.NotNil(t, body.Conflicts)
	return body.Conflicts
}

func TestGatewayRouteAPI(t *testing.T) {
	st := openTestStore(t)
	h := newGatewayTestRouter(t, st)
	sess := newSession(t, st)

	// Register: 201 with an empty warnings list (no overlap yet).
	w := postTask(t, h, sess, "/api/v1/gateway-routes", map[string]any{
		"manifest": gatewayRouteManifest("legacy-api", "", "/legacy-api/"),
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var reg struct {
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reg))
	require.NotNil(t, reg.Warnings)
	require.Empty(t, reg.Warnings)

	// List: {"gateway_routes":[record]} with every stored field.
	w = getTask(t, h, sess, "/api/v1/gateway-routes")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var list struct {
		Routes []gatewayRouteView `json:"gateway_routes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Routes, 1)
	route := list.Routes[0]
	require.Equal(t, "legacy-api", route.Name)
	require.Empty(t, route.Host)
	require.Equal(t, "/legacy-api/", route.Path)
	require.Equal(t, 8080, route.Port)
	require.Equal(t, "legacy-server", route.Upstream)
	require.False(t, route.CreatedAt.IsZero())
	require.False(t, route.UpdatedAt.IsZero())

	// A reused name: 409.
	w = postTask(t, h, sess, "/api/v1/gateway-routes", map[string]any{
		"manifest": gatewayRouteManifest("legacy-api", "", "/other/"),
	})
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// An identical path under a different name (trailing slash
	// normalized): 409.
	w = postTask(t, h, sess, "/api/v1/gateway-routes", map[string]any{
		"manifest": gatewayRouteManifest("legacy-copy", "", "/legacy-api"),
	})
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// A nested prefix is allowed: 201 with warnings naming both routes.
	w = postTask(t, h, sess, "/api/v1/gateway-routes", map[string]any{
		"manifest": gatewayRouteManifest("legacy-api-sub", "", "/legacy-api/sub/"),
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reg))
	require.NotEmpty(t, reg.Warnings)
	joined := ""
	for _, warning := range reg.Warnings {
		joined += warning + "\n"
	}
	require.Contains(t, joined, "legacy-api")
	require.Contains(t, joined, "legacy-api-sub")

	// check-conflicts: an identical path blocks (nested=false), a deeper
	// prefix only warns (nested=true).
	w = postTask(t, h, sess, "/api/v1/gateway-routes/check-conflicts", map[string]any{
		"entries": []map[string]any{
			{"host": "", "path": "/legacy-api", "source": "probe"},
			{"host": "", "path": "/legacy-api/sub/deep", "source": "probe-deep"},
		},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	conflicts := decodeRouteConflicts(t, w)
	var identical, nested bool
	for _, c := range conflicts {
		if c.A == "legacy-api" && c.B == "probe" && !c.Nested {
			identical = true
		}
		if c.A == "legacy-api-sub" && c.B == "probe-deep" && c.Nested {
			nested = true
		}
	}
	require.True(t, identical, "identical path must conflict: %+v", conflicts)
	require.True(t, nested, "prefix nesting must warn: %+v", conflicts)

	// Entries on another host never conflict with the default-host
	// routes (empty host = the same-machine gateway); only the
	// registered routes' own nesting remains.
	w = postTask(t, h, sess, "/api/v1/gateway-routes/check-conflicts", map[string]any{
		"entries": []map[string]any{
			{"host": "other.example.com", "path": "/legacy-api/", "source": "probe"},
		},
	})
	require.Equal(t, http.StatusOK, w.Code)
	for _, c := range decodeRouteConflicts(t, w) {
		require.NotEqual(t, "probe", c.A, "cross-host entry must not conflict: %+v", c)
		require.NotEqual(t, "probe", c.B, "cross-host entry must not conflict: %+v", c)
	}

	// Without extra entries the registered routes are checked alone.
	w = postTask(t, h, sess, "/api/v1/gateway-routes/check-conflicts", map[string]any{})
	require.Equal(t, http.StatusOK, w.Code)
	conflicts = decodeRouteConflicts(t, w)
	require.Len(t, conflicts, 1)
	require.Equal(t, "legacy-api", conflicts[0].A)
	require.Equal(t, "legacy-api-sub", conflicts[0].B)
	require.True(t, conflicts[0].Nested)

	// Invalid manifests: 400 (missing field, bad kind, bad port, bad YAML).
	for _, bad := range []string{
		"",
		"kind: GatewayRoute\nmetadata:\n  name: x\npath: /x\nport: 8080\n",
		"apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata:\n  name: x\npath: /x\nport: 8080\n",
		"apiVersion: opsx.suaniao.tech/v1alpha1\nkind: GatewayRoute\nmetadata:\n  name: x\npath: /x\nport: 0\n",
		"apiVersion: opsx.suaniao.tech/v1alpha1\nkind: GatewayRoute\nmetadata:\n  name: x\nport: 8080\n",
		"\tnot: [valid",
	} {
		w = postTask(t, h, sess, "/api/v1/gateway-routes", map[string]any{"manifest": bad})
		require.Equal(t, http.StatusBadRequest, w.Code, "manifest: %q", bad)
	}

	// Delete: 204, then 404 on repeat; the list shrinks.
	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/gateway-routes/legacy-api-sub", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/gateway-routes/legacy-api-sub", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = getTask(t, h, sess, "/api/v1/gateway-routes")
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Routes, 1)
	require.Equal(t, "legacy-api", list.Routes[0].Name)

	// The middleware audited register and delete (rejected attempts are
	// recorded as failures; only the successful ones are asserted here).
	ctx := context.Background()
	var registers []audit.StoredEntry
	for _, e := range auditByAction(t, st, "gatewayroute.register") {
		if e.Result == "success" {
			registers = append(registers, e)
		}
	}
	require.Len(t, registers, 2, "both successful registrations are audited")
	for _, e := range registers {
		require.Equal(t, "admin", e.Actor)
		require.Equal(t, "gatewayroute", e.TargetType)
	}
	var deletes []audit.StoredEntry
	for _, e := range auditByAction(t, st, "gatewayroute.delete") {
		if e.Result == "success" {
			deletes = append(deletes, e)
		}
	}
	require.Len(t, deletes, 1)
	require.Equal(t, "legacy-api-sub", deletes[0].TargetID)
	require.NoError(t, audit.VerifyChain(ctx, st))
}
