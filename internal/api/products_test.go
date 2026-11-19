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

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- helpers ---

// newProductTestRouter wires task, deployment, gateway and product
// services over one store, with a millisecond poll interval so
// asynchronous rollouts settle quickly in tests.
func newProductTestRouter(t *testing.T, st *store.Store, sessions task.SessionLookup) (http.Handler, *product.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, nil)
	deps := deployment.NewService(st, tasks, sessions, nil, nil, nil, nil)
	deps.PollInterval = 5 * time.Millisecond
	gw := gateway.NewService(st)
	deps.SetGateway(gw)
	prods := product.NewService(st, deps, nil)
	h := NewRouter(st, RouterOptions{
		CSRFEnabled:   true,
		Tasks:         tasks,
		Deployments:   deps,
		Products:      prods,
		GatewayRoutes: gw,
	})
	return h, prods
}

// productPkgOpts controls the generated stub package manifest (mirrors
// internal/product's stubOpts, systemd runtime only).
type productPkgOpts struct {
	readyCmd   string   // health readiness exec command (default "true")
	routes     []string // gateway route paths (literal port 8080)
	before     []string // upgrade.before actions, e.g. backup (D-35)
	rollback   string   // upgrade.rollback strategy ("" omits the field)
	paramsYAML string   // full params block override
}

// putProductTestPackage stores a minimal deployable systemd package and
// returns its ID (name-version-1).
func putProductTestPackage(t *testing.T, st *store.Store, arts *artifact.Service, name, version string, o productPkgOpts) string {
	t.Helper()
	ctx := context.Background()
	ready := o.readyCmd
	if ready == "" {
		ready = "true"
	}
	artName := "app-" + name + "-" + version + ".tgz"
	meta, err := arts.Put(ctx, artName, bytes.NewReader([]byte("fake "+name+" "+version)))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		artName: {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	params := o.paramsYAML
	if params == "" {
		params = "params:\n  type: object\n  properties:\n    greeting: { type: string, default: hello }"
	}
	gatewayBlock := ""
	if len(o.routes) > 0 {
		var b strings.Builder
		b.WriteString("gateway:\n  routes:\n")
		for _, p := range o.routes {
			b.WriteString("    - path: " + p + "\n      port: \"8080\"\n")
		}
		gatewayBlock = b.String()
	}
	upgrade := ""
	if o.rollback != "" || len(o.before) > 0 {
		upgrade = "upgrade:\n"
		if len(o.before) > 0 {
			upgrade += "  before: [" + strings.Join(o.before, ", ") + "]\n"
		}
		if o.rollback != "" {
			upgrade += "  rollback: " + o.rollback + "\n"
		}
	}
	manifest := "apiVersion: opsx.suaniao.tech/v1alpha1\n" +
		"kind: Package\n" +
		"metadata:\n  name: " + name + "\n  version: " + version + "\n  revision: 1\n" +
		"platforms: [linux/amd64, linux/arm64]\n" +
		"scope: instance\n" +
		params + "\n" +
		"runtimes:\n" +
		"  systemd:\n" +
		"    artifacts:\n" +
		"      - src: \"" + artName + "\"\n" +
		"        dest: bin/\n" +
		"        extract: true\n" +
		"    files:\n" +
		"      - template: templates/app.conf.tmpl\n" +
		"        dest: shared/app.conf\n" +
		"    unit:\n" +
		"      name: opsx-" + name + "\n" +
		"      exec: \"{{ .Instance.Current }}/bin/app\"\n" +
		gatewayBlock +
		"preflight:\n  - clock: {}\n" +
		"health:\n  readiness:\n    exec:\n      command: [\"" + ready + "\"]\n" +
		upgrade
	templates, err := json.Marshal(map[string]string{"templates/app.conf.tmpl": "version={{ .Version }}\n"})
	require.NoError(t, err)
	id := name + "-" + version + "-1"
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: id, Name: name, Version: version, Revision: 1,
		Manifest: []byte(manifest), Lock: lockBytes, Templates: templates,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// putTestBundle registers a bundle version with the given manifest.
func putTestBundle(t *testing.T, st *store.Store, name, version, manifest string) {
	t.Helper()
	require.NoError(t, st.PutProductBundle(context.Background(), store.ProductBundleRecord{
		Name: name, Version: version, Manifest: manifest, CreatedAt: time.Now(),
	}))
}

// putTestExternal registers an external service with an outputs section.
func putTestExternal(t *testing.T, st *store.Store, name, provides, version, outputs string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, st.CreateExternalService(context.Background(), store.ExternalServiceRecord{
		Name: name, Provides: provides, Version: version, Outputs: outputs, Health: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
}

// newProductTestNode registers node-1 online with linux/amd64 facts.
func newProductTestNode(t *testing.T, st *store.Store) {
	t.Helper()
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
}

// decodeProductView extracts the bare product object of an install/get
// response (no wrapper, per the UI contract).
func decodeProductView(t *testing.T, w *httptest.ResponseRecorder) productView {
	t.Helper()
	var view productView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view), "body: %s", w.Body.String())
	return view
}

// productComponent finds one component in a product view.
func productComponent(t *testing.T, view productView, component string) productComponentView {
	t.Helper()
	for _, c := range view.Components {
		if c.Component == component {
			return c
		}
	}
	t.Fatalf("component %q not found in product %q (have %+v)", component, view.Name, view.Components)
	return productComponentView{}
}

// waitProduct polls GET /api/v1/products/{name} until the product reaches
// the wanted status (and bundle version when non-empty).
func waitProduct(t *testing.T, h http.Handler, sess *auth.Session, name, wantStatus, wantVersion string) productView {
	t.Helper()
	var got productView
	require.Eventually(t, func() bool {
		w := getTask(t, h, sess, "/api/v1/products/"+name)
		if w.Code != http.StatusOK {
			return false
		}
		var view productView
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			return false
		}
		got = view
		return view.Status == wantStatus && (wantVersion == "" || view.BundleVersion == wantVersion)
	}, 5*time.Second, 20*time.Millisecond, "product %s never reached status %s version %s", name, wantStatus, wantVersion)
	return got
}

// waitProductComponent polls the product until one component reaches the
// wanted status and current version.
func waitProductComponent(t *testing.T, h http.Handler, sess *auth.Session, name, component, wantStatus, wantVersion string) productComponentView {
	t.Helper()
	var got productComponentView
	require.Eventually(t, func() bool {
		w := getTask(t, h, sess, "/api/v1/products/"+name)
		if w.Code != http.StatusOK {
			return false
		}
		var view productView
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			return false
		}
		for _, c := range view.Components {
			if c.Component == component {
				got = c
				return c.Status == wantStatus && c.CurrentVersion == wantVersion
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond, "component %s/%s never reached status %s version %s", name, component, wantStatus, wantVersion)
	return got
}

// auditByAction collects the audit records of one action within the last
// minute.
func auditByAction(t *testing.T, st *store.Store, action string) []audit.StoredEntry {
	t.Helper()
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var out []audit.StoredEntry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// auditSuccessByAction collects the successful audit records of one
// action (rejected attempts are recorded as failures).
func auditSuccessByAction(t *testing.T, st *store.Store, action string) []audit.StoredEntry {
	t.Helper()
	var out []audit.StoredEntry
	for _, e := range auditByAction(t, st, action) {
		if e.Result == "success" {
			out = append(out, e)
		}
	}
	return out
}

// --- bundle fixtures ---

// apiBundleV1/V2: two components (server, independent web), two stages;
// v2 declares the rollback boundary after backend and requires a new
// server parameter (admin_password) the upgrade values must supply.
const apiBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0, independent_rollback: true }
bindings:
  web:
    api: server
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
`

const apiBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  server: { package: server, version: 1.5.0 }
  web:    { package: web, version: 2.4.0, independent_rollback: true }
bindings:
  web:
    api: server
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
upgrade:
  from: [">=2.1.0"]
  rollback_boundary: after_stage backend
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
`

// apiBoundaryBundleV1/V2: three components; past the backend boundary
// only the independent web/edge may be rolled back individually.
const apiBoundaryBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0, independent_rollback: true }
  edge:   { package: edge, version: 2.3.0, independent_rollback: true }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web, edge]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
      edge:   { count: 1 }
`

const apiBoundaryBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  server: { package: server, version: 1.5.0 }
  web:    { package: web, version: 2.4.0, independent_rollback: true }
  edge:   { package: edge, version: 2.4.0, independent_rollback: true }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web, edge]
upgrade:
  from: [">=2.1.0"]
  rollback_boundary: after_stage backend
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
      edge:   { count: 1 }
`

// apiBackupBundleV1/V2: postgres is replaceable_by_external; server and
// web bind db -> postgres (rewritten to the external service at install).
// v2's server package declares upgrade.before: [backup] (D-35).
const apiBackupBundleV1 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0, replaceable_by_external: true }
  server:   { package: server, version: 1.4.0 }
  web:      { package: web, version: 2.3.0, independent_rollback: true }
bindings:
  server:
    db: postgres
  web:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      postgres: { count: 1 }
      server:   { count: 1 }
      web:      { count: 1 }
`

const apiBackupBundleV2 = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.4.0
components:
  postgres: { package: postgres, version: 17.6.0, replaceable_by_external: true }
  server:   { package: server, version: 1.5.0 }
  web:      { package: web, version: 2.4.0, independent_rollback: true }
bindings:
  server:
    db: postgres
  web:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
upgrade:
  from: [">=2.1.0"]
  rollback_boundary: after_stage backend
topologies:
  single:
    nodes: 1
    place:
      postgres: { count: 1 }
      server:   { count: 1 }
      web:      { count: 1 }
`

// serverRequiredParamParams declares admin_password required with no
// default and no generator: install/upgrade must supply a value.
const serverRequiredParamParams = "params:\n  type: object\n  properties:\n    admin_password: { type: string }\n  required: [admin_password]"

// setupProductAPI installs agora 2.3.0 (server + web) over node-1 and
// registers the 2.4.0 upgrade bundle whose server package requires
// admin_password.
func setupProductAPI(t *testing.T) (*store.Store, http.Handler, *auth.Session) {
	t.Helper()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	putProductTestPackage(t, st, arts, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "web", "2.3.0", productPkgOpts{rollback: "switch"})
	putProductTestPackage(t, st, arts, "server", "1.5.0", productPkgOpts{paramsYAML: serverRequiredParamParams})
	putProductTestPackage(t, st, arts, "web", "2.4.0", productPkgOpts{rollback: "switch"})
	putTestBundle(t, st, "agora", "2.3.0", apiBundleV1)
	putTestBundle(t, st, "agora", "2.4.0", apiBundleV2)
	h, _ := newProductTestRouter(t, st, baselineSessions{"node-1": {client: &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}}})
	sess := newSession(t, st)
	newProductTestNode(t, st)

	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	return st, h, sess
}

// setupBackupAPI installs agora 2.3.0 with postgres replaced by the
// customer-pg external service and registers the 2.4.0 bundle whose
// server upgrade pauses for backup confirmation.
func setupBackupAPI(t *testing.T) (*store.Store, http.Handler, *auth.Session) {
	t.Helper()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	putProductTestPackage(t, st, arts, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "web", "2.3.0", productPkgOpts{rollback: "switch"})
	putTestBundle(t, st, "agora", "2.3.0", apiBackupBundleV1)
	putTestExternal(t, st, "customer-pg", "postgres", "17.5", `{"database":"agora_db"}`)
	h, _ := newProductTestRouter(t, st, baselineSessions{"node-1": {client: &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}}})
	sess := newSession(t, st)
	newProductTestNode(t, st)

	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
		"replacements": map[string]string{"postgres": "customer-pg"},
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	putTestBundle(t, st, "agora", "2.4.0", apiBackupBundleV2)
	putProductTestPackage(t, st, arts, "server", "1.5.0", productPkgOpts{before: []string{"backup"}})
	putProductTestPackage(t, st, arts, "web", "2.4.0", productPkgOpts{rollback: "switch"})
	return st, h, sess
}

// --- tests ---

func TestProductInstallAPI(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	putProductTestPackage(t, st, arts, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "web", "2.3.0", productPkgOpts{rollback: "switch"})
	putTestBundle(t, st, "agora", "2.3.0", apiBundleV1)
	h, _ := newProductTestRouter(t, st, baselineSessions{"node-1": {client: &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}}})
	sess := newSession(t, st)
	newProductTestNode(t, st)

	// Install: synchronous 201 with the bare product object.
	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	created := decodeProductView(t, w)
	require.Equal(t, "agora", created.Name)
	require.Equal(t, "2.3.0", created.BundleVersion)
	require.Equal(t, "single", created.Topology)
	require.Equal(t, store.ProductStatusRunning, created.Status)
	require.Empty(t, created.CurrentStage)
	require.Empty(t, created.Error)
	require.False(t, created.CreatedAt.IsZero())
	require.False(t, created.UpdatedAt.IsZero())
	require.Len(t, created.Components, 2)
	sc := productComponent(t, created, "server")
	require.NotEmpty(t, sc.DeploymentID)
	require.Equal(t, "1.4.0", sc.CurrentVersion)
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	wc := productComponent(t, created, "web")
	require.Equal(t, "2.3.0", wc.CurrentVersion)
	require.Equal(t, store.ProductComponentStatusRunning, wc.Status)

	// JSON sections come back as parsed objects.
	var raw map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
	require.IsType(t, map[string]any{}, raw["values"])
	require.IsType(t, map[string]any{}, raw["bindings"])
	require.IsType(t, map[string]any{}, raw["replacements"])
	placement, ok := raw["placement"].(map[string]any)
	require.True(t, ok, "placement must be a parsed JSON object")
	require.Equal(t, []any{"node-1"}, placement["server"])

	// Duplicate product name: 409.
	w = postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// Request validation: 400; unknown bundle: 404; unknown topology: 400.
	for _, bad := range []map[string]any{
		{"version": "2.3.0", "topology": "single"},
		{"bundle": "agora", "topology": "single"},
		{"bundle": "agora", "version": "2.3.0"},
	} {
		w = postTask(t, h, sess, "/api/v1/products/install", bad)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %v", bad)
	}
	w = postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "no-such", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "huge",
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// List: {"products":[product+components]}.
	w = getTask(t, h, sess, "/api/v1/products")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var list struct {
		Products []productView `json:"products"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Products, 1)
	require.Equal(t, "agora", list.Products[0].Name)
	require.Len(t, list.Products[0].Components, 2)

	// Get: the bare object, same shape as install.
	w = getTask(t, h, sess, "/api/v1/products/agora")
	require.Equal(t, http.StatusOK, w.Code)
	got := decodeProductView(t, w)
	require.Equal(t, created.Name, got.Name)
	require.Len(t, got.Components, 2)

	// Unknown product: 404.
	w = getTask(t, h, sess, "/api/v1/products/no-such")
	require.Equal(t, http.StatusNotFound, w.Code)

	// The middleware audited the install.
	installs := auditSuccessByAction(t, st, "product.install")
	require.Len(t, installs, 1)
	require.Equal(t, "admin", installs[0].Actor)
	require.Equal(t, "product", installs[0].TargetType)
	require.Equal(t, "success", installs[0].Result)
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestProductUpgradeAPI(t *testing.T) {
	st, h, sess := setupProductAPI(t)

	// Missing version: 400; unregistered bundle version: 404; unknown
	// product: 404.
	w := postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{"version": "9.9.9"})
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/no-such/upgrade", map[string]any{"version": "2.4.0"})
	require.Equal(t, http.StatusNotFound, w.Code)

	// Values referencing an unknown component: 400.
	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{
		"version": "2.4.0", "values": map[string]any{"no-such": map[string]any{"x": "y"}},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Upgrade with the plan's new required parameter supplied: 202
	// immediately, product settles to running on the new version.
	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{
		"version": "2.4.0",
		"values":  map[string]any{"server": map[string]any{"admin_password": "s3cret"}},
	})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	var accepted map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Equal(t, "upgrading", accepted["status"])

	view := waitProduct(t, h, sess, "agora", store.ProductStatusRunning, "2.4.0")
	sc := productComponent(t, view, "server")
	require.Equal(t, "1.5.0", sc.CurrentVersion)
	require.Equal(t, "1.4.0", sc.PreviousVersion)
	wc := productComponent(t, view, "web")
	require.Equal(t, "2.4.0", wc.CurrentVersion)
	require.Equal(t, "2.3.0", wc.PreviousVersion)

	// The upgrade values were merged into the component deployment's
	// stored values, so the new required parameter actually takes effect.
	rec, err := st.GetDeployment(context.Background(), sc.DeploymentID)
	require.NoError(t, err)
	var vals map[string]any
	require.NoError(t, json.Unmarshal([]byte(rec.Values), &vals))
	require.Equal(t, "s3cret", vals["admin_password"], "upgrade values must reach the deployment record")

	// The middleware audited the upgrade.
	upgrades := auditSuccessByAction(t, st, "product.upgrade")
	require.Len(t, upgrades, 1)
	require.Equal(t, "admin", upgrades[0].Actor)
	require.Equal(t, "agora", upgrades[0].TargetID)
	require.Equal(t, "success", upgrades[0].Result)
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestBoundaryRollbackAPI409(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	putProductTestPackage(t, st, arts, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "server", "1.5.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "web", "2.3.0", productPkgOpts{rollback: "switch"})
	putProductTestPackage(t, st, arts, "web", "2.4.0", productPkgOpts{rollback: "switch"})
	putProductTestPackage(t, st, arts, "edge", "2.3.0", productPkgOpts{rollback: "switch"})
	putProductTestPackage(t, st, arts, "edge", "2.4.0", productPkgOpts{rollback: "switch"})
	putTestBundle(t, st, "agora", "2.3.0", apiBoundaryBundleV1)
	putTestBundle(t, st, "agora", "2.4.0", apiBoundaryBundleV2)
	h, _ := newProductTestRouter(t, st, baselineSessions{"node-1": {client: &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}}})
	sess := newSession(t, st)
	newProductTestNode(t, st)

	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{"version": "2.4.0"})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	waitProduct(t, h, sess, "agora", store.ProductStatusRunning, "2.4.0")

	// A completed upgrade is past the boundary: the non-independent
	// server component must be rejected synchronously with 409.
	w = postTask(t, h, sess, "/api/v1/products/agora/components/server/rollback", nil)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "越过回滚边界")

	// The independent web component may roll back: 202, then the
	// component settles to rolled_back on its previous version.
	w = postTask(t, h, sess, "/api/v1/products/agora/components/web/rollback", nil)
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	var accepted map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Equal(t, "rolling_back", accepted["status"])
	wc := waitProductComponent(t, h, sess, "agora", "web", store.ProductComponentStatusRolledBack, "2.3.0")
	require.Empty(t, wc.PreviousVersion)

	// A second rollback has no previous version: synchronous 409.
	w = postTask(t, h, sess, "/api/v1/products/agora/components/web/rollback", nil)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// Unknown component / product: 404.
	w = postTask(t, h, sess, "/api/v1/products/agora/components/no-such/rollback", nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/no-such/components/web/rollback", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// The middleware audited the accepted rollback.
	rollbacks := auditSuccessByAction(t, st, "product.rollback")
	require.Len(t, rollbacks, 1)
	require.Equal(t, "admin", rollbacks[0].Actor)
	require.Equal(t, "agora", rollbacks[0].TargetID)
	require.Equal(t, "success", rollbacks[0].Result)
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestProductResumeAPI(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	putProductTestPackage(t, st, arts, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "server", "1.5.0", productPkgOpts{})
	putProductTestPackage(t, st, arts, "web", "2.3.0", productPkgOpts{rollback: "switch"})
	// web 2.4.0 readiness must fail: the frontend stage (past the
	// boundary) fails and only the independent components roll back.
	putProductTestPackage(t, st, arts, "web", "2.4.0", productPkgOpts{rollback: "switch", readyCmd: "false"})
	putProductTestPackage(t, st, arts, "edge", "2.3.0", productPkgOpts{rollback: "switch"})
	putProductTestPackage(t, st, arts, "edge", "2.4.0", productPkgOpts{rollback: "switch"})
	putTestBundle(t, st, "agora", "2.3.0", apiBoundaryBundleV1)
	putTestBundle(t, st, "agora", "2.4.0", apiBoundaryBundleV2)
	sessions := baselineSessions{"node-1": {client: &deploymentAgentClient{
		baselineAgentClient: &baselineAgentClient{}, failIf: healthWaitFalse,
	}}}
	h, _ := newProductTestRouter(t, st, sessions)
	sess := newSession(t, st)
	newProductTestNode(t, st)

	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	// Resume before any failure: only failed products may be resumed.
	w = postTask(t, h, sess, "/api/v1/products/agora/resume", nil)
	require.Equal(t, http.StatusConflict, w.Code)

	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{"version": "2.4.0"})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	failed := waitProduct(t, h, sess, "agora", store.ProductStatusFailed, "")
	require.Equal(t, "frontend", failed.CurrentStage)
	require.NotEmpty(t, failed.Error)

	// Repair the node agent, then resume from the failed stage: 202 and
	// the product settles to running on the target version.
	sessions["node-1"] = baselineSession{client: &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}}
	w = postTask(t, h, sess, "/api/v1/products/agora/resume", nil)
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	var accepted map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Equal(t, "upgrading", accepted["status"])
	waitProduct(t, h, sess, "agora", store.ProductStatusRunning, "2.4.0")

	// Resume on a running product: 409; unknown product: 404.
	w = postTask(t, h, sess, "/api/v1/products/agora/resume", nil)
	require.Equal(t, http.StatusConflict, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/no-such/resume", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	resumes := auditSuccessByAction(t, st, "product.resume")
	require.Len(t, resumes, 1)
	require.Equal(t, "admin", resumes[0].Actor)
	require.Equal(t, "success", resumes[0].Result)
	require.NoError(t, audit.VerifyChain(context.Background(), st))
}

func TestPlanAPI(t *testing.T) {
	_, h, sess := setupProductAPI(t)

	// Missing version: 400; unknown product / bundle version: 404.
	w := getTask(t, h, sess, "/api/v1/products/agora/plan")
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = getTask(t, h, sess, "/api/v1/products/no-such/plan?version=2.4.0")
	require.Equal(t, http.StatusNotFound, w.Code)
	w = getTask(t, h, sess, "/api/v1/products/agora/plan?version=9.9.9")
	require.Equal(t, http.StatusNotFound, w.Code)

	w = getTask(t, h, sess, "/api/v1/products/agora/plan?version=2.4.0")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var plan upgradePlanView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &plan))
	require.Equal(t, "agora", plan.Product)
	require.Equal(t, "2.3.0", plan.FromVersion)
	require.Equal(t, "2.4.0", plan.ToVersion)
	require.Len(t, plan.Stages, 2)
	require.Equal(t, "backend", plan.Stages[0].Name)
	require.True(t, plan.Stages[0].BoundaryAfter, "the boundary sits after backend")
	require.False(t, plan.Stages[1].BoundaryAfter)
	require.Len(t, plan.Stages[0].Components, 1)
	pc := plan.Stages[0].Components[0]
	require.Equal(t, "server", pc.Component)
	require.Equal(t, "1.4.0", pc.FromVersion)
	require.Equal(t, "1.5.0", pc.ToVersion)
	require.False(t, pc.IndependentRollback)
	require.Equal(t, "switch", pc.Rollback)
	require.Equal(t, []string{"admin_password"}, pc.NewRequiredParams)
	require.NotNil(t, pc.Backups)
	require.Empty(t, pc.Backups)
	wc := plan.Stages[1].Components[0]
	require.True(t, wc.IndependentRollback)
	require.NotNil(t, plan.RouteConflicts)
	require.Empty(t, plan.RouteConflicts)

	// Plan has no side effects: the product stays running on 2.3.0.
	view := decodeProductView(t, getTask(t, h, sess, "/api/v1/products/agora"))
	require.Equal(t, store.ProductStatusRunning, view.Status)
	require.Equal(t, "2.3.0", view.BundleVersion)
}

func TestPendingBackupsAPI(t *testing.T) {
	_, h, sess := setupBackupAPI(t)

	// A running product has no pending backups: 409; unknown product: 404.
	w := getTask(t, h, sess, "/api/v1/products/agora/pending-backups")
	require.Equal(t, http.StatusConflict, w.Code)
	w = getTask(t, h, sess, "/api/v1/products/no-such/pending-backups")
	require.Equal(t, http.StatusNotFound, w.Code)

	// The upgrade pauses in awaiting_backup before the backend stage.
	w = postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{"version": "2.4.0"})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	waitProduct(t, h, sess, "agora", store.ProductStatusAwaitingBackup, "")

	w = getTask(t, h, sess, "/api/v1/products/agora/pending-backups")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var body struct {
		Backups []backupRequestView `json:"backups"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Backups, 1)
	require.Equal(t, "server", body.Backups[0].Component)
	require.Equal(t, "customer-pg", body.Backups[0].ExternalService)
	require.Equal(t, "agora_db", body.Backups[0].Database)
}

func TestConfirmBackupAPI(t *testing.T) {
	st, h, sess := setupBackupAPI(t)
	ctx := context.Background()

	w := postTask(t, h, sess, "/api/v1/products/agora/upgrade", map[string]any{"version": "2.4.0"})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	waitProduct(t, h, sess, "agora", store.ProductStatusAwaitingBackup, "")

	// Resume is rejected while backups are pending (D-35): 409.
	w = postTask(t, h, sess, "/api/v1/products/agora/resume", nil)
	require.Equal(t, http.StatusConflict, w.Code)

	// Validation: missing component / backup_id yields 400.
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{"component": "server"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{"backup_id": "BK-1"})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// A component not awaiting confirmation: 409; unknown component: 404.
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{"component": "web", "backup_id": "BK-1"})
	require.Equal(t, http.StatusConflict, w.Code)
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{"component": "no-such", "backup_id": "BK-1"})
	require.Equal(t, http.StatusNotFound, w.Code)

	// Confirm the server backup: 204 and the upgrade continues to running.
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{
		"component": "server", "backup_id": "BK-20261119-001",
	})
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	require.Empty(t, w.Body.String())
	waitProduct(t, h, sess, "agora", store.ProductStatusRunning, "2.4.0")

	// The API layer wrote exactly one successful product.confirm_backup
	// audit record carrying operator, backup_id and component; the
	// middleware must not double-record the route.
	var confirms []audit.StoredEntry
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	for _, e := range entries {
		if e.Action == "product.confirm_backup" && e.Result == "success" {
			confirms = append(confirms, e)
		}
		require.NotContains(t, e.Action, "confirm-backup", "middleware must skip the handler-audited route")
	}
	require.Len(t, confirms, 1)
	e := confirms[0]
	require.Equal(t, "admin", e.Actor)
	require.Equal(t, "product", e.TargetType)
	require.Equal(t, "agora", e.TargetID)
	var params map[string]string
	require.NoError(t, json.Unmarshal([]byte(e.Params), &params))
	require.Equal(t, "admin", params["operator"])
	require.Equal(t, "BK-20261119-001", params["backup_id"])
	require.Equal(t, "server", params["component"])
	require.NoError(t, audit.VerifyChain(ctx, st))

	// Confirming again after the upgrade completed: 409.
	w = postTask(t, h, sess, "/api/v1/products/agora/confirm-backup", map[string]any{
		"component": "server", "backup_id": "BK-2",
	})
	require.Equal(t, http.StatusConflict, w.Code)
}

func TestProductDeleteRunning409(t *testing.T) {
	_, h, sess := setupProductAPI(t)

	// A running product must not be deletable: 409, product remains.
	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/products/agora", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/products/agora")
	require.Equal(t, http.StatusOK, w.Code)

	// Unknown product: 404.
	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/products/no-such", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	// A failed install may be deleted: 204, cascade-removing its
	// component deployments.
	st2 := openTestStore(t)
	arts2 := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st2)
	putProductTestPackage(t, st2, arts2, "server", "1.4.0", productPkgOpts{})
	putProductTestPackage(t, st2, arts2, "web", "2.3.0", productPkgOpts{rollback: "switch", readyCmd: "false"})
	putTestBundle(t, st2, "agora", "2.3.0", apiBundleV1)
	h2, _ := newProductTestRouter(t, st2, baselineSessions{"node-1": {client: &deploymentAgentClient{
		baselineAgentClient: &baselineAgentClient{}, failIf: healthWaitFalse,
	}}})
	sess2 := newSession(t, st2)
	newProductTestNode(t, st2)
	w = postTask(t, h2, sess2, "/api/v1/products/install", map[string]any{
		"bundle": "agora", "version": "2.3.0", "topology": "single",
	})
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	view := decodeProductView(t, getTask(t, h2, sess2, "/api/v1/products/agora"))
	require.Equal(t, store.ProductStatusFailed, view.Status)

	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/products/agora", nil), sess2)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h2, sess2, "/api/v1/products/agora")
	require.Equal(t, http.StatusNotFound, w.Code)
	deps, err := st2.ListDeployments(context.Background())
	require.NoError(t, err)
	require.Empty(t, deps, "component deployments must be cascade-deleted")

	deletes := auditSuccessByAction(t, st2, "product.delete")
	require.Len(t, deletes, 1)
	require.Equal(t, "admin", deletes[0].Actor)
	require.Equal(t, "success", deletes[0].Result)
	require.NoError(t, audit.VerifyChain(context.Background(), st2))
}

func TestBundlesListAPI(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	// Empty registry: {"bundles":[]}.
	w := getTask(t, h, sess, "/api/v1/bundles")
	require.Equal(t, http.StatusOK, w.Code)
	var empty struct {
		Bundles []bundleView `json:"bundles"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &empty))
	require.NotNil(t, empty.Bundles)
	require.Empty(t, empty.Bundles)

	putTestBundle(t, st, "agora", "2.3.0", apiBundleV1)
	putTestBundle(t, st, "agora", "2.4.0", apiBundleV2)
	w = getTask(t, h, sess, "/api/v1/bundles")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var list struct {
		Bundles []bundleView `json:"bundles"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Bundles, 2)
	byVersion := make(map[string]bundleView, 2)
	for _, b := range list.Bundles {
		require.Equal(t, "agora", b.Name)
		require.False(t, b.CreatedAt.IsZero())
		byVersion[b.Version] = b
	}
	// Each entry carries the stored bundle.yaml verbatim so the install
	// wizard can parse components/topologies out of it.
	require.Equal(t, apiBundleV1, byVersion["2.3.0"].Manifest)
	require.Equal(t, apiBundleV2, byVersion["2.4.0"].Manifest)
}

func TestProductAPINotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/products"},
		{http.MethodGet, "/api/v1/products/agora"},
		{http.MethodPost, "/api/v1/products/install"},
		{http.MethodDelete, "/api/v1/products/agora"},
		{http.MethodPost, "/api/v1/products/agora/upgrade"},
		{http.MethodPost, "/api/v1/products/agora/resume"},
		{http.MethodGet, "/api/v1/products/agora/plan?version=2.4.0"},
		{http.MethodGet, "/api/v1/products/agora/pending-backups"},
		{http.MethodPost, "/api/v1/products/agora/confirm-backup"},
		{http.MethodPost, "/api/v1/products/agora/components/web/rollback"},
		{http.MethodGet, "/api/v1/gateway-routes"},
		{http.MethodPost, "/api/v1/gateway-routes"},
		{http.MethodDelete, "/api/v1/gateway-routes/route-1"},
		{http.MethodPost, "/api/v1/gateway-routes/check-conflicts"},
	} {
		var req *http.Request
		if rt.method == http.MethodPost {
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

	// Bundles are store-backed and work without any service wired in.
	w := getTask(t, h, sess, "/api/v1/bundles")
	require.Equal(t, http.StatusOK, w.Code)
}

// TestOpenAPISpecCoversProductRoutes checks the hand-maintained OpenAPI
// document describes every product/bundle/gateway-route endpoint.
func TestOpenAPISpecCoversProductRoutes(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))

	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/bundles"},
		{http.MethodGet, "/api/v1/products"},
		{http.MethodPost, "/api/v1/products/install"},
		{http.MethodGet, "/api/v1/products/{name}"},
		{http.MethodDelete, "/api/v1/products/{name}"},
		{http.MethodPost, "/api/v1/products/{name}/upgrade"},
		{http.MethodPost, "/api/v1/products/{name}/resume"},
		{http.MethodGet, "/api/v1/products/{name}/plan"},
		{http.MethodGet, "/api/v1/products/{name}/pending-backups"},
		{http.MethodPost, "/api/v1/products/{name}/confirm-backup"},
		{http.MethodPost, "/api/v1/products/{name}/components/{component}/rollback"},
		{http.MethodGet, "/api/v1/gateway-routes"},
		{http.MethodPost, "/api/v1/gateway-routes"},
		{http.MethodDelete, "/api/v1/gateway-routes/{name}"},
		{http.MethodPost, "/api/v1/gateway-routes/check-conflicts"},
	}
	for _, rt := range routes {
		pathItem, ok := doc.Paths[rt.path]
		require.True(t, ok, "missing path %s", rt.path)
		opRaw, ok := pathItem[strings.ToLower(rt.method)]
		require.True(t, ok, "missing operation %s %s", rt.method, rt.path)
		var op struct {
			Responses map[string]json.RawMessage `json:"responses"`
		}
		require.NoError(t, json.Unmarshal(opRaw, &op), "%s %s", rt.method, rt.path)
		require.NotEmpty(t, op.Responses, "%s %s has no responses", rt.method, rt.path)
	}
}
