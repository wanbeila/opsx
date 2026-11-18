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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- shared helpers for the config-group / external-service / site-secret
// API tests ---

// newSecretsTestRouter wires the config, external and sitesecret services
// plus a deployment service over one store with a real master key, CSRF
// enabled and a millisecond rollout poll interval.
func newSecretsTestRouter(t *testing.T, st *store.Store, sessions task.SessionLookup) (http.Handler, *config.Service, *external.Service, *sitesecret.Service, *deployment.Service) {
	t.Helper()
	key, err := seal.LoadOrCreateKey(filepath.Join(t.TempDir(), "master.key"), true)
	require.NoError(t, err)
	secrets := sitesecret.NewService(st, key)
	cfgSvc := config.NewService(st)
	extSvc := external.NewService(st, secrets)
	tasks := task.NewService(st, sessions, nil)
	depSvc := deployment.NewService(st, tasks, sessions, secrets, cfgSvc, extSvc, nil)
	depSvc.PollInterval = 5 * time.Millisecond
	h := NewRouter(st, RouterOptions{
		CSRFEnabled:      true,
		Tasks:            tasks,
		Deployments:      depSvc,
		ConfigGroups:     cfgSvc,
		ExternalServices: extSvc,
		SiteSecrets:      secrets,
	})
	return h, cfgSvc, extSvc, secrets, depSvc
}

// putJSON sends an authenticated, CSRF-protected PUT with a JSON body.
func putJSON(t *testing.T, h http.Handler, sess *auth.Session, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	blob, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPut, path, strings.NewReader(string(blob))), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// deleteWithCSRF sends an authenticated, CSRF-protected DELETE.
func deleteWithCSRF(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodDelete, path, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// configGroupSchema is the JSON Schema subset used by the config group
// tests: one required string domain plus an optional integer port.
func configGroupSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"domain": map[string]any{"type": "string"},
			"port":   map[string]any{"type": "integer", "minimum": 1},
		},
		"required": []string{"domain"},
	}
}

// putConfigGroupTestPackage stores a minimal scope:instance systemd
// package that references the agora_web config group via uses and renders
// its domain into shared/app.conf, returning the package ID. Like the
// deployment resolve tests it bypasses import: import-time template
// validation cannot know the site's config groups.
func putConfigGroupTestPackage(t *testing.T, st *store.Store) string {
	t.Helper()
	manifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: cgapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
uses: [agora_web]
runtimes:
  systemd:
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      exec: /bin/true
`
	pkg, err := pkgformat.ParsePackage([]byte(manifest))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}})
	require.NoError(t, err)
	tj, err := json.Marshal(map[string]string{
		"templates/app.conf.tmpl": "domain={{ .Config.agora_web.domain }}\n",
	})
	require.NoError(t, err)
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: pkg.ID(), Name: pkg.Metadata.Name, Version: pkg.Metadata.Version, Revision: pkg.Metadata.Revision,
		Manifest: []byte(manifest), Lock: lockBytes, Templates: tj, Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return pkg.ID()
}

// --- tests ---

func TestConfigGroupAPI(t *testing.T) {
	st := openTestStore(t)
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}
	h, cfgSvc, _, _, _ := newSecretsTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	ctx := context.Background()

	// Create with the schema as a JSON object: 201 bare view, schema and
	// values rendered as parsed objects.
	w := postTask(t, h, sess, "/api/v1/config-groups", map[string]any{
		"name":   "agora_web",
		"schema": configGroupSchema(),
		"values": map[string]any{"domain": "a.example.com"},
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var created struct {
		Name      string          `json:"name"`
		Schema    json.RawMessage `json:"schema"`
		Values    json.RawMessage `json:"values"`
		CreatedAt time.Time       `json:"created_at"`
		UpdatedAt time.Time       `json:"updated_at"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, "agora_web", created.Name)
	require.False(t, created.CreatedAt.IsZero())
	require.False(t, created.UpdatedAt.IsZero())
	var schema map[string]any
	require.NoError(t, json.Unmarshal(created.Schema, &schema), "schema must be a parsed object")
	require.Equal(t, "object", schema["type"])
	var values map[string]any
	require.NoError(t, json.Unmarshal(created.Values, &values))
	require.Equal(t, map[string]any{"domain": "a.example.com"}, values)

	// Duplicate name: 409.
	w = postTask(t, h, sess, "/api/v1/config-groups", map[string]any{
		"name": "agora_web", "schema": configGroupSchema(), "values": map[string]any{"domain": "x.example.com"},
	})
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// Request-level validation: 400.
	for _, bad := range []map[string]any{
		{"schema": configGroupSchema(), "values": map[string]any{"domain": "x"}},                     // no name
		{"name": "bad-name", "schema": configGroupSchema(), "values": map[string]any{"domain": "x"}}, // charset
		{"name": "ok_name", "schema": configGroupSchema(), "values": map[string]any{}},               // missing required
		{"name": "ok_name", "schema": configGroupSchema(), "values": map[string]any{"domain": "x", "extra": 1}},
		{"name": "ok_name", "schema": configGroupSchema(), "values": map[string]any{"domain": "x", "port": 0}},
		{"name": "ok_name", "schema": "type: [broken", "values": map[string]any{}},
		{"name": "ok_name", "schema": configGroupSchema(), "values": []string{"a"}},
	} {
		w = postTask(t, h, sess, "/api/v1/config-groups", bad)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %v → %s", bad, w.Body.String())
	}

	// Create with the schema as a YAML string: 201.
	w = postTask(t, h, sess, "/api/v1/config-groups", map[string]any{
		"name":   "agora_db",
		"schema": "type: object\nproperties:\n  host: { type: string }\nrequired: [host]\n",
		"values": map[string]any{"host": "db.example.com"},
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	// Empty schema accepts empty values only.
	w = postTask(t, h, sess, "/api/v1/config-groups", map[string]any{"name": "empty_group"})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	w = postTask(t, h, sess, "/api/v1/config-groups", map[string]any{
		"name": "empty_bad", "values": map[string]any{"x": 1},
	})
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())

	// List: {"config_groups":[...]} ordered by name.
	w = getTask(t, h, sess, "/api/v1/config-groups")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var list struct {
		ConfigGroups []struct {
			Name string `json:"name"`
		} `json:"config_groups"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.ConfigGroups, 3)
	require.Equal(t, "agora_db", list.ConfigGroups[0].Name)
	require.Equal(t, "agora_web", list.ConfigGroups[1].Name)
	require.Equal(t, "empty_group", list.ConfigGroups[2].Name)

	// Get: bare object; unknown name: 404.
	w = getTask(t, h, sess, "/api/v1/config-groups/agora_web")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, "agora_web", created.Name)
	w = getTask(t, h, sess, "/api/v1/config-groups/no_such_group")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Update: 200 with new values, created_at preserved.
	firstCreated := created.CreatedAt
	w = putJSON(t, h, sess, "/api/v1/config-groups/agora_web", map[string]any{
		"schema": configGroupSchema(),
		"values": map[string]any{"domain": "b.example.com", "port": 8443},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NoError(t, json.Unmarshal(created.Values, &values))
	require.Equal(t, "b.example.com", values["domain"])
	require.Equal(t, float64(8443), values["port"])
	require.True(t, created.CreatedAt.Equal(firstCreated), "update must preserve created_at")

	// Body name must match the path when present; unknown group: 404;
	// invalid values: 400.
	w = putJSON(t, h, sess, "/api/v1/config-groups/agora_web", map[string]any{
		"name": "other_name", "schema": configGroupSchema(), "values": map[string]any{"domain": "x"},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = putJSON(t, h, sess, "/api/v1/config-groups/no_such_group", map[string]any{
		"schema": configGroupSchema(), "values": map[string]any{"domain": "x"},
	})
	require.Equal(t, http.StatusNotFound, w.Code)
	w = putJSON(t, h, sess, "/api/v1/config-groups/agora_web", map[string]any{
		"schema": configGroupSchema(), "values": map[string]any{"domain": "x", "port": -1},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Apply: the affected deployment (package uses agora_web) redeploys
	// asynchronously with the updated config group values.
	pkgID := putConfigGroupTestPackage(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("cgapp", pkgID, map[string]any{"nodes": []string{"node-1"}}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID := decodeDeploymentView(t, w).ID

	w = postTask(t, h, sess, "/api/v1/config-groups/agora_web/apply", nil)
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	var accepted struct {
		Status   string   `json:"status"`
		Affected []string `json:"affected"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Equal(t, "applying", accepted.Status)
	require.Equal(t, []string{"cgapp"}, accepted.Affected)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")
	require.Contains(t, taskSpecFileContent(t, client.spec()), "domain=b.example.com",
		"apply must redeploy with the updated config group values")

	// Apply an unknown group: 404. A group nobody uses: 202, empty affected.
	w = postTask(t, h, sess, "/api/v1/config-groups/no_such_group/apply", nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/config-groups/empty_group/apply", nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Empty(t, accepted.Affected)

	// Delete: 204, then 404 on get and repeat delete.
	w = deleteWithCSRF(t, h, sess, "/api/v1/config-groups/agora_db")
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/config-groups/agora_db")
	require.Equal(t, http.StatusNotFound, w.Code)
	w = deleteWithCSRF(t, h, sess, "/api/v1/config-groups/agora_db")
	require.Equal(t, http.StatusNotFound, w.Code)

	// The middleware wrote one record per mutating config-group route:
	// create (no path target), update/apply on agora_web, delete on
	// agora_db. Failed requests are recorded as failures.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var createOK, updateOK, deleteOK, applyOK, updateFail bool
	for _, e := range entries {
		if e.TargetType == "configgroup" {
			require.Equal(t, "admin", e.Actor)
		}
		switch {
		case e.Action == "configgroup.create" && e.Result == "success":
			createOK = true
		case e.Action == "configgroup.update" && e.Result == "success" && e.TargetID == "agora_web":
			updateOK = true
		case e.Action == "configgroup.update" && e.Result == "failure":
			updateFail = true
		case e.Action == "configgroup.delete" && e.Result == "success" && e.TargetID == "agora_db":
			deleteOK = true
		case e.Action == "configgroup.apply" && e.Result == "success" && e.TargetID == "agora_web":
			applyOK = true
		}
	}
	require.True(t, createOK, "missing successful configgroup.create audit entry")
	require.True(t, updateOK, "missing successful configgroup.update audit entry")
	require.True(t, updateFail, "missing failed configgroup.update audit entry")
	require.True(t, deleteOK, "missing successful configgroup.delete audit entry")
	require.True(t, applyOK, "missing successful configgroup.apply audit entry")
	require.NoError(t, audit.VerifyChain(ctx, st))

	// Apply without a deployment service: 501 (the group routes still work).
	hNoDep := NewRouter(st, RouterOptions{CSRFEnabled: true, ConfigGroups: cfgSvc})
	w = postTask(t, hNoDep, sess, "/api/v1/config-groups/agora_web/apply", nil)
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

// taskSpecFileContent concatenates the content args of every file.write
// step of a task spec, for rendered-file assertions.
func taskSpecFileContent(t *testing.T, spec *agentv1.TaskSpec) string {
	t.Helper()
	var b strings.Builder
	for _, s := range spec.GetSteps() {
		if s.GetModule() != "file.write" {
			continue
		}
		var args struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(s.GetArgs(), &args) == nil {
			b.WriteString(args.Content)
		}
	}
	return b.String()
}

func TestConfigGroupAPINotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/config-groups"},
		{http.MethodPost, "/api/v1/config-groups"},
		{http.MethodGet, "/api/v1/config-groups/g1"},
		{http.MethodPut, "/api/v1/config-groups/g1"},
		{http.MethodDelete, "/api/v1/config-groups/g1"},
		{http.MethodPost, "/api/v1/config-groups/g1/apply"},
	} {
		var req *http.Request
		if rt.method == http.MethodPost || rt.method == http.MethodPut {
			req = httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{}`)))
			req.Header.Set("Content-Type", "application/json")
			withCSRF(req, newCSRFToken(t))
		} else {
			req = httptest.NewRequest(rt.method, rt.path, nil)
		}
		withSession(req, sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotImplemented, w.Code, "%s %s", rt.method, rt.path)
	}
}

// TestConfigGroupOpenAPICoverage keeps the hand-maintained OpenAPI document
// in sync with the config-group routes (openapi_test.go's route table
// predates M3-P2).
func TestConfigGroupOpenAPICoverage(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/config-groups"},
		{http.MethodPost, "/api/v1/config-groups"},
		{http.MethodGet, "/api/v1/config-groups/{name}"},
		{http.MethodPut, "/api/v1/config-groups/{name}"},
		{http.MethodDelete, "/api/v1/config-groups/{name}"},
		{http.MethodPost, "/api/v1/config-groups/{name}/apply"},
		{http.MethodGet, "/api/v1/external-services"},
		{http.MethodPost, "/api/v1/external-services"},
		{http.MethodGet, "/api/v1/external-services/{name}"},
		{http.MethodDelete, "/api/v1/external-services/{name}"},
		{http.MethodPost, "/api/v1/external-services/{name}/check"},
		{http.MethodGet, "/api/v1/external-services/{name}/sql-script"},
		{http.MethodGet, "/api/v1/site-secrets"},
		{http.MethodPost, "/api/v1/site-secrets/{key}/rotate"},
		{http.MethodPost, "/api/v1/site-secrets/{key}/clear-previous"},
	} {
		pathItem, ok := doc.Paths[rt.path]
		require.True(t, ok, "missing openapi path %s", rt.path)
		opRaw, ok := pathItem[strings.ToLower(rt.method)]
		require.True(t, ok, "missing openapi operation %s %s", rt.method, rt.path)
		var op struct {
			Responses map[string]json.RawMessage `json:"responses"`
		}
		require.NoError(t, json.Unmarshal(opRaw, &op))
		require.NotEmpty(t, op.Responses, "%s %s has no responses", rt.method, rt.path)
	}
}
