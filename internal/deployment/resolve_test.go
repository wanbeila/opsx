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

package deployment

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- resolve fixtures ---

// newResolveFixture wires a deployment service over a fresh store with real
// sitesecret/config/external services and a temporary master key, so binding
// resolution exercises the actual sealing and registration paths. Nodes are
// offline (no sessions); use newResolveFixtureSessions to dispatch tasks.
func newResolveFixture(t *testing.T) (*Service, *store.Store, *sitesecret.Service, *config.Service, *external.Service) {
	t.Helper()
	return newResolveFixtureSessions(t, fakeSessions{})
}

// newResolveFixtureSessions is newResolveFixture with an explicit node →
// session map so deploy/upgrade tests can reach a live fake agent.
func newResolveFixtureSessions(t *testing.T, sessions fakeSessions) (*Service, *store.Store, *sitesecret.Service, *config.Service, *external.Service) {
	t.Helper()
	st := openStore(t)
	key, err := seal.LoadOrCreateKey(filepath.Join(t.TempDir(), "master.key"), true)
	require.NoError(t, err)
	secrets := sitesecret.NewService(st, key)
	cfg := config.NewService(st)
	ext := external.NewService(st, secrets)
	tasks := task.NewService(st, sessions, discardLogger())
	svc := NewService(st, tasks, sessions, secrets, cfg, ext, discardLogger())
	svc.PollInterval = 5 * time.Millisecond
	return svc, st, secrets, cfg, ext
}

// resolveTCPListener starts a reachable TCP listener for external-service
// registration probes and returns its host and port.
func resolveTCPListener(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	addr := l.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// parsePkg parses a package manifest, failing the test on error.
func parsePkg(t *testing.T, manifest string) *pkgformat.Package {
	t.Helper()
	p, err := pkgformat.ParsePackage([]byte(manifest))
	require.NoError(t, err)
	return p
}

// putManifestPackage stores a package built from a raw manifest with an empty
// artifact lock and the given templates, returning its package ID. It is used
// for dependency providers and needs components that resolveContext loads.
func putManifestPackage(t *testing.T, st *store.Store, manifest string, templates map[string]string) string {
	t.Helper()
	pkg := parsePkg(t, manifest)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}})
	require.NoError(t, err)
	if templates == nil {
		templates = map[string]string{}
	}
	tj, err := json.Marshal(templates)
	require.NoError(t, err)
	id := pkg.ID()
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: pkg.Metadata.Name, Version: pkg.Metadata.Version, Revision: pkg.Metadata.Revision,
		Manifest: []byte(manifest), Lock: lockBytes, Templates: tj,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// saveFactsIP stores node facts reporting linux/amd64 and a single NIC address
// so resolveContext can pick the node IP.
func saveFactsIP(t *testing.T, st *store.Store, nodeID, ip string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{
		Os: "linux", Arch: "amd64", Hostname: nodeID + ".example.com",
		Nics: []*agentv1.Nic{{Name: "eth0", Addrs: []string{ip + "/24"}}},
	})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}

// putRunningDeployment creates a deployment and marks nodeID running on it.
func putRunningDeployment(t *testing.T, st *store.Store, depID, name, pkgID, runtime, nodeID, values, bind string) {
	t.Helper()
	require.NoError(t, st.CreateDeployment(context.Background(), store.DeploymentRecord{
		ID: depID, Name: name, PackageID: pkgID, Runtime: runtime,
		Targets: `{"nodes":["` + nodeID + `"]}`, Values: values, Bind: bind,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID: depID, NodeID: nodeID, Status: store.DeploymentNodeStatusRunning,
		CurrentVersion: "1.0.0", ReleaseDir: "/opt/opsx/apps/" + name + "/current", UpdatedAt: time.Now(),
	}))
}

// registerExternal registers a TCP-only (mysql) external service named
// customer-pg with a secretRef password output and literal host/port/database.
func registerExternal(t *testing.T, ext *external.Service, provides, version, host string, port int) {
	t.Helper()
	manifest := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: customer-pg }
provides: %s
version: "%s"
outputs:
  host: %s
  port: %d
  database: agora
  username: agora_app
  password: { secretRef: customer-pg-password }
health:
  tcp: { host: %s, port: %d }
`, provides, version, host, port, host, port)
	es, err := pkgformat.ParseExternalService([]byte(manifest))
	require.NoError(t, err)
	_, err = ext.Register(context.Background(), es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)
}

// consumerManifest builds a scope:instance systemd consumer package with the
// given requires/uses/params/needs YAML fragments inserted verbatim.
func consumerManifest(requires, uses, params, needs string) string {
	m := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: webapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
`
	if requires != "" {
		m += "requires:\n" + requires
	}
	if uses != "" {
		m += "uses: " + uses + "\n"
	}
	if params != "" {
		m += "params:\n" + params
	}
	m += "runtimes:\n  systemd:\n"
	if needs != "" {
		m += "    needs: " + needs + "\n"
	}
	m += "    unit:\n      exec: /bin/true\n"
	return m
}

// --- tests ---

func TestResolveExternalDep(t *testing.T) {
	svc, st, _, _, ext := newResolveFixture(t)
	ctx := context.Background()
	host, port := resolveTCPListener(t)
	registerExternal(t, ext, "mysql", "16.4", host, port)

	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")
	pkg := parsePkg(t, consumerManifest("  db: { provides: mysql, version: \">=15\" }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: `{"db":"customer-pg"}`}

	rctx, secrets, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1", Hostname: "n1.example.com"}, pkg)
	require.NoError(t, err)
	deps, ok := rctx.Deps["db"].(map[string]any)
	require.True(t, ok, "Deps.db must be an output map, got %T", rctx.Deps["db"])
	require.Equal(t, host, deps["host"])
	require.Equal(t, "agora", deps["database"])
	require.Equal(t, "s3cret-pw", deps["password"], "secretRef output must be decrypted")
	require.Contains(t, secrets, "s3cret-pw", "external secret plaintext must be collected for masking")
}

func TestResolveInstanceDep(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")

	providerManifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: postgres, version: 17.5.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
provides: postgres
params:
  type: object
  properties:
    port: { type: integer, default: 5432 }
outputs:
  host: "{{ .Node.IP }}"
  port: "{{ .Params.port }}"
runtimes:
  compose:
    files: []
`
	providerID := putManifestPackage(t, st, providerManifest, nil)
	putRunningDeployment(t, st, "dep-pg", "pg-dep", providerID, "compose", "n1", "", "")

	pkg := parsePkg(t, consumerManifest("  db: { provides: postgres, version: \">=17\" }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: `{"db":"pg-dep"}`}

	rctx, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1", Hostname: "n1.example.com"}, pkg)
	require.NoError(t, err)
	deps, ok := rctx.Deps["db"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "10.0.0.9", deps["host"], "provider outputs host must render to the provider node IP")
	require.Equal(t, "5432", deps["port"])
}

func TestResolveMissingRequiredDep(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	pkg := parsePkg(t, consumerManifest("  db: { provides: postgres }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: ""}

	_, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.Error(t, err, "a required dependency without a binding must be rejected")
	require.Contains(t, err.Error(), "db")
}

func TestResolveOptionalDepAbsent(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	pkg := parsePkg(t, consumerManifest("  file_api: { provides: agora-file-server, optional: true }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: ""}

	rctx, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err, "an unbound optional dependency must be omitted, not rejected")
	_, present := rctx.Deps["file_api"]
	require.False(t, present, "optional dependency key must be absent")
}

func TestResolveProvidesMismatch(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")

	providerManifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: redis, version: 7.2.0, revision: 1 }
platforms: [linux/amd64]
provides: redis
outputs:
  host: "{{ .Node.IP }}"
runtimes:
  compose:
    files: []
`
	providerID := putManifestPackage(t, st, providerManifest, nil)
	putRunningDeployment(t, st, "dep-redis", "redis-dep", providerID, "compose", "n1", "", "")

	pkg := parsePkg(t, consumerManifest("  db: { provides: postgres }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: `{"db":"redis-dep"}`}

	_, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.Error(t, err, "a provides mismatch must be rejected")
}

func TestResolveVersionConstraint(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")

	providerManifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: postgres, version: 17.5.0, revision: 1 }
platforms: [linux/amd64]
provides: postgres
outputs:
  host: "{{ .Node.IP }}"
runtimes:
  compose:
    files: []
`
	providerID := putManifestPackage(t, st, providerManifest, nil)
	putRunningDeployment(t, st, "dep-pg", "pg-dep", providerID, "compose", "n1", "", "")

	pkg := parsePkg(t, consumerManifest("  db: { provides: postgres, version: \">=18\" }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: `{"db":"pg-dep"}`}

	_, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.Error(t, err, "a version constraint violation must be rejected")
}

func TestResolveConfigGroups(t *testing.T) {
	svc, st, _, cfg, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")

	var schema yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("type: object\nproperties:\n  cookie_domain: { type: string }\n"), &schema))
	require.NoError(t, cfg.Save(ctx, "agora_web", schema, map[string]any{"cookie_domain": "agora.example.com"}))

	pkg := parsePkg(t, consumerManifest("", "[agora_web]", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd"}

	rctx, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	group, ok := rctx.Config["agora_web"].(map[string]any)
	require.True(t, ok, "Config.agora_web must be a value map, got %T", rctx.Config["agora_web"])
	require.Equal(t, "agora.example.com", group["cookie_domain"])

	// A referenced but missing config group must be rejected.
	pkgMissing := parsePkg(t, consumerManifest("", "[missing_group]", "", ""))
	depMissing := store.DeploymentRecord{ID: "dep-web2", Name: "web2", PackageID: pkgMissing.ID(), Runtime: "systemd"}
	_, _, err = svc.resolveContext(ctx, depMissing, store.Node{ID: "n1"}, pkgMissing)
	require.Error(t, err, "a missing config group must be rejected")
}

func TestResolveSiteSecretInjected(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")

	params := `  type: object
  properties:
    jwt_keystore_password:
      type: string
      secret: true
      scope: site
      siteKey: agora-jwt-keystore-password
      generate: random32
      immutable: true
`
	pkg := parsePkg(t, consumerManifest("", "", params, ""))
	depA := store.DeploymentRecord{ID: "dep-a", Name: "web-a", PackageID: pkg.ID(), Runtime: "systemd"}
	depB := store.DeploymentRecord{ID: "dep-b", Name: "web-b", PackageID: pkg.ID(), Runtime: "systemd"}

	ctxA, secretsA, err := svc.resolveContext(ctx, depA, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	pwA, ok := ctxA.Params["jwt_keystore_password"].(string)
	require.True(t, ok, "site secret must be injected as a string, got %T", ctxA.Params["jwt_keystore_password"])
	require.NotEmpty(t, pwA)
	require.Contains(t, secretsA, pwA)

	ctxB, _, err := svc.resolveContext(ctx, depB, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	pwB, ok := ctxB.Params["jwt_keystore_password"].(string)
	require.True(t, ok)
	require.Equal(t, pwA, pwB, "the same siteKey must reuse one value across deployments")
}

func TestResolveDualRotation(t *testing.T) {
	svc, st, secrets, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")

	params := `  type: object
  properties:
    manifest_hmac:
      type: string
      secret: true
      scope: site
      siteKey: agora-meta-manifest-hmac
      generate: hex64
      rotate: dual
`
	pkg := parsePkg(t, consumerManifest("", "", params, ""))
	dep := store.DeploymentRecord{ID: "dep-a", Name: "web-a", PackageID: pkg.ID(), Runtime: "systemd"}

	rctx1, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	dual1, ok := rctx1.Params["manifest_hmac"].(map[string]any)
	require.True(t, ok, "rotate:dual must yield a current/previous map, got %T", rctx1.Params["manifest_hmac"])
	current1, ok := dual1["current"].(string)
	require.True(t, ok)
	require.NotEmpty(t, current1)
	require.Nil(t, dual1["previous"], "previous is nil before any rotation")

	require.NoError(t, secrets.Rotate(ctx, "agora-meta-manifest-hmac"))

	rctx2, secrets2, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	dual2, ok := rctx2.Params["manifest_hmac"].(map[string]any)
	require.True(t, ok)
	current2, _ := dual2["current"].(string)
	previous2, _ := dual2["previous"].(string)
	require.NotEmpty(t, current2)
	require.NotEqual(t, current1, current2, "rotation must produce a new current value")
	require.Equal(t, current1, previous2, "the old current must survive as previous")
	require.Contains(t, secrets2, current2)
	require.Contains(t, secrets2, previous2, "both dual keys must be collected for masking")
}

func TestResolveNeeds(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")

	jdkManifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: jdk21, version: 21.0.0, revision: 1 }
platforms: [linux/amd64]
scope: node
outputs:
  home: "/opt/jdk21"
runtimes:
  systemd:
    unit:
      exec: /bin/true
`
	jdkID := putManifestPackage(t, st, jdkManifest, nil)
	putRunningDeployment(t, st, "dep-jdk", "jdk21", jdkID, "systemd", "n1", "", "")

	pkg := parsePkg(t, consumerManifest("", "", "", "[jdk21]"))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd"}

	rctx, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.NoError(t, err)
	need, ok := rctx.Needs["jdk21"].(map[string]any)
	require.True(t, ok, "Needs.jdk21 must be an output map, got %T", rctx.Needs["jdk21"])
	require.Equal(t, "/opt/jdk21", need["home"])

	// A need with no running scope:node provider on this node must fail.
	pkgMissing := parsePkg(t, consumerManifest("", "", "", "[absent]"))
	depMissing := store.DeploymentRecord{ID: "dep-web2", Name: "web2", PackageID: pkgMissing.ID(), Runtime: "systemd"}
	_, _, err = svc.resolveContext(ctx, depMissing, store.Node{ID: "n1"}, pkgMissing)
	require.Error(t, err, "a missing need must be rejected")
}

func TestResolveMultiInstanceRejected(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	createNode(t, st, "n2", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")
	saveFactsIP(t, st, "n2", "10.0.0.10")

	providerManifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: postgres, version: 17.5.0, revision: 1 }
platforms: [linux/amd64]
provides: postgres
outputs:
  host: "{{ .Node.IP }}"
runtimes:
  compose:
    files: []
`
	providerID := putManifestPackage(t, st, providerManifest, nil)
	putRunningDeployment(t, st, "dep-pg", "pg-dep", providerID, "compose", "n1", "", "")
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID: "dep-pg", NodeID: "n2", Status: store.DeploymentNodeStatusRunning,
		CurrentVersion: "1.0.0", UpdatedAt: time.Now(),
	}))

	pkg := parsePkg(t, consumerManifest("  db: { provides: postgres }\n", "", "", ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Bind: `{"db":"pg-dep"}`}

	_, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.Error(t, err, "a multi-instance provider must be rejected in P2")
	require.Contains(t, err.Error(), "P3")
}

func TestResolveSecretMissingValue(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")

	params := `  type: object
  properties:
    api_token:
      type: string
      secret: true
`
	pkg := parsePkg(t, consumerManifest("", "", params, ""))
	dep := store.DeploymentRecord{ID: "dep-web", Name: "web", PackageID: pkg.ID(), Runtime: "systemd", Values: ""}

	_, _, err := svc.resolveContext(ctx, dep, store.Node{ID: "n1"}, pkg)
	require.Error(t, err, "a secret with no generator and no user value must be rejected")
}

func TestRetiredExternalYieldsToDeploymentName(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	now := time.Now()
	require.NoError(t, st.CreateExternalService(ctx, store.ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: `{"host":"10.0.0.8"}`, Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.SetExternalServiceRetired(ctx, "customer-pg", true))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "adopt-customer-pg", Name: "customer-pg", PackageID: "pkg-pg", Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Values: "{}", Bind: "{}", Rollout: `{"batch":1,"max_failures":0}`,
		Replicas: 1, CreatedAt: now, UpdatedAt: now,
	}))

	_, _, err := svc.resolveDepTarget(ctx, store.DeploymentRecord{}, pkgformat.RequireSpec{Provides: "postgres", Version: ">=16"}, "customer-pg")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "10.0.0.8")
	require.Contains(t, err.Error(), "no running node")
}
