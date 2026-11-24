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

// End-to-end product-version (Bundle) orchestration (M3-P3): signed
// offline bundles (kind: Bundle, spec 03 section 18) imported through the
// CLI → Install expands the bundle into per-component Deployments named
// <product>-<component> and rolls them out stage by stage → staged
// upgrades with the D-31 rollback boundary (before: every upgraded
// component rolls back in reverse order; after: only independent_rollback
// components roll back, the rest keep the new version) → Resume from the
// failed stage without replaying succeeded stages → D-35 external backup
// confirmation (awaiting_backup hard block, audited confirm-backup) →
// D-32 gateway route conflict precheck (identical paths block, the root
// route "/" never counts as nesting) → external replacement of a
// replaceable_by_external component (no Deployment, bind rewritten).
//
// Platform matrix (mirrors deployment_test.go/secrets_binding_test.go):
// the full install→upgrade→rollback→resume chain settles running only on
// root Linux (systemd is Linux-only). On Windows the rollout fails at
// release.switch after the rendered files were written; as an unprivileged
// Linux user it fails at the artifact.fetch permission boundary. The
// product-state assertions up to that boundary hold on every platform,
// and the backup pause/confirm flow is exercised on every platform too
// (the pause happens before any component upgrade dispatches).
//
// The harness (startPackageEnv/runPackageAgent, bundle construction,
// adminCall, task helpers, TCP stub and external-service registration) is
// shared with deployment_test.go/secrets_binding_test.go/package_test.go.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
)

// --- stub package construction ---

// bdStubOpts controls the generated stub package manifest.
type bdStubOpts struct {
	revision   int      // metadata.revision (default 1)
	rollback   string   // upgrade.rollback strategy (default switch)
	before     []string // upgrade.before actions, e.g. backup (D-35)
	routes     []string // gateway route paths (port rendered from a literal)
	requiresDB bool     // declare requires db (provides postgres)
}

// bdStubTemplate is the shared config template of the bundle stub
// packages. The hasKey guard keeps it renderable against the empty
// import-validation context while a bound db dependency renders its real
// outputs (including the decrypted secretRef password) at deploy time.
const bdStubTemplate = `version={{ .Version }}
log_level={{ .Params.log_level }}
db={{ if hasKey .Deps "db" }}{{ .Deps.db.host }}:{{ .Deps.db.port }}/{{ .Deps.db.database }} pw={{ .Deps.db.password }}{{ else }}<unbound>{{ end }}
`

// bdStubManifest renders one systemd stub package of the bundle tests:
// one extracted stub artifact, one shared config template, a unit
// referencing the current symlink and an exec readiness probe. healthCmd
// ("true"/"false") decides whether readiness passes. windows/amd64 is
// listed so the dispatch path runs on Windows development machines too.
func bdStubManifest(name, version, healthCmd string, o bdStubOpts) []byte {
	rev := o.revision
	if rev == 0 {
		rev = 1
	}
	rollback := o.rollback
	if rollback == "" {
		rollback = "switch"
	}
	var b strings.Builder
	b.WriteString("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata:\n")
	fmt.Fprintf(&b, "  name: %s\n  version: %s\n  revision: %d\n", name, version, rev)
	b.WriteString("platforms:\n  - linux/amd64\n  - linux/arm64\n  - linux/loong64\n  - windows/amd64\nscope: instance\n")
	if o.requiresDB {
		b.WriteString("requires:\n  db: { provides: postgres, version: \">=15\" }\n")
	}
	b.WriteString("runtimes:\n  systemd:\n    artifacts:\n      - src: app.tgz\n        dest: bin/\n        extract: true\n" +
		"    files:\n      - template: templates/app.conf.tmpl\n        dest: shared/app.conf\n    unit:\n")
	fmt.Fprintf(&b, "      name: opsx-%s\n      exec: \"{{ .Instance.Current }}/bin/app\"\n      restart: on-failure\n", name)
	if len(o.routes) > 0 {
		b.WriteString("gateway:\n  routes:\n")
		for _, p := range o.routes {
			fmt.Fprintf(&b, "    - path: %s\n      port: \"8080\"\n", p)
		}
	}
	fmt.Fprintf(&b, "health:\n  readiness:\n    exec:\n      command: [%q]\n    period: 200ms\n    timeout: 10s\n    failures: 2\n", healthCmd)
	b.WriteString("upgrade:\n")
	if len(o.before) > 0 {
		b.WriteString("  before: [" + strings.Join(o.before, ", ") + "]\n")
	}
	fmt.Fprintf(&b, "  rollback: %s\n", rollback)
	b.WriteString("params:\n  type: object\n  properties:\n    log_level:\n      type: string\n      default: info\n")
	return []byte(b.String())
}

// --- bundle manifest construction ---

// bdComp is one component entry of a generated Bundle manifest.
type bdComp struct {
	name        string
	pkg         string
	version     string
	replaceable bool
	independent bool
}

// bdStage is one ordered stage of a generated Bundle manifest.
type bdStage struct {
	name  string
	comps []string
}

// bdBundleManifest renders a complete kind: Bundle manifest (spec 03
// section 18): components, default bindings, stages, upgrade constraints
// and the single scale template (one replica per component). Bindings are
// emitted in sorted order for determinism.
func bdBundleManifest(product, version string, comps []bdComp, stages []bdStage, bindings map[string]map[string]string, from []string, boundary string) []byte {
	var b strings.Builder
	b.WriteString("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Bundle\nmetadata:\n")
	fmt.Fprintf(&b, "  name: %s\n  version: %q\n", product, version)
	b.WriteString("components:\n")
	for _, c := range comps {
		fmt.Fprintf(&b, "  %s: { package: %s, version: %q", c.name, c.pkg, c.version)
		if c.replaceable {
			b.WriteString(", replaceable_by_external: true")
		}
		if c.independent {
			b.WriteString(", independent_rollback: true")
		}
		b.WriteString(" }\n")
	}
	if len(bindings) > 0 {
		b.WriteString("bindings:\n")
		sources := make([]string, 0, len(bindings))
		for src := range bindings {
			sources = append(sources, src)
		}
		sort.Strings(sources)
		for _, src := range sources {
			fmt.Fprintf(&b, "  %s:\n", src)
			keys := make([]string, 0, len(bindings[src]))
			for k := range bindings[src] {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "    %s: %s\n", k, bindings[src][k])
			}
		}
	}
	b.WriteString("stages:\n")
	for _, s := range stages {
		fmt.Fprintf(&b, "  - name: %s\n    components: [%s]\n", s.name, strings.Join(s.comps, ", "))
	}
	if len(from) > 0 || boundary != "" {
		b.WriteString("upgrade:\n")
		if len(from) > 0 {
			quoted := make([]string, len(from))
			for i, f := range from {
				quoted[i] = fmt.Sprintf("%q", f)
			}
			b.WriteString("  from: [" + strings.Join(quoted, ", ") + "]\n")
		}
		if boundary != "" {
			fmt.Fprintf(&b, "  rollback_boundary: after_stage %s\n", boundary)
		}
	}
	b.WriteString("topologies:\n  single:\n    nodes: 1\n    place:\n")
	for _, c := range comps {
		fmt.Fprintf(&b, "      %s: { count: 1 }\n", c.name)
	}
	return []byte(b.String())
}

// bdUpgradeBundle renders the agora three-component bundle of the
// install/upgrade chain: stages middleware→backend→frontend with the
// rollback boundary after backend; system-web is independent_rollback.
func bdUpgradeBundle(version, pgVer, svVer, webVer string) []byte {
	return bdBundleManifest("agora", version,
		[]bdComp{
			{name: "postgres", pkg: "postgres", version: pgVer},
			{name: "system-server", pkg: "system-server", version: svVer},
			{name: "system-web", pkg: "system-web", version: webVer, independent: true},
		},
		[]bdStage{
			{name: "middleware", comps: []string{"postgres"}},
			{name: "backend", comps: []string{"system-server"}},
			{name: "frontend", comps: []string{"system-web"}},
		},
		map[string]map[string]string{
			"system-server": {"db": "postgres"},
			"system-web":    {"api": "system-server"},
		},
		[]string{">=1.0.0"}, "backend")
}

// bdUpgradeManifests renders the three component packages of one agora
// bundle version; svHealth/webHealth decide the readiness outcomes.
func bdUpgradeManifests(pgVer, svVer, webVer, svHealth, webHealth string) [][]byte {
	return [][]byte{
		bdStubManifest("postgres", pgVer, "true", bdStubOpts{}),
		bdStubManifest("system-server", svVer, svHealth, bdStubOpts{}),
		bdStubManifest("system-web", webVer, webHealth, bdStubOpts{rollback: "switch"}),
	}
}

// bdImportProductBundle signs and imports one complete product bundle
// (bundle.yaml + packages/*.opsx+.sig + shared artifact + SHA256SUMS+.sig)
// through the CLI and requires the product-version registration output.
func bdImportProductBundle(t *testing.T, serverDir string, bundleManifest []byte, manifests [][]byte) {
	t.Helper()
	bundle, err := pkgformat.ParseBundle(bundleManifest)
	require.NoError(t, err)
	_, priv := addPkgTrustedKey(t, serverDir)
	art := deployArtifact(t)
	sha := pkgSumHex(art)
	files := map[string][]byte{
		"bundle.yaml":      bundleManifest,
		"artifacts/" + sha: art,
	}
	for _, manifest := range manifests {
		pkg, err := pkgformat.ParsePackage(manifest)
		require.NoError(t, err)
		archive := depPkgArchive(t, manifest, map[string]pkgformat.LockEntry{
			"app.tgz": {SHA256: sha, Size: int64(len(art)), Arch: "amd64"},
		}, map[string][]byte{"templates/app.conf.tmpl": []byte(bdStubTemplate)})
		sig, err := pkgsign.Sign(archive, priv)
		require.NoError(t, err)
		files["packages/"+pkg.Metadata.Name+".opsx"] = archive
		files["packages/"+pkg.Metadata.Name+".opsx.sig"] = sig
	}
	path := writePkgBundleFile(t, pkgMakeBundleTar(t, files, priv))
	var out bytes.Buffer
	require.NoError(t, runServerCLI(t, &out, "pkg", "import-bundle", path, "--data-dir", serverDir))
	require.Contains(t, out.String(), "已登记产品版本 "+bundle.Metadata.Name+" "+bundle.Metadata.Version)
}

// --- product API views and helpers ---

// bdComponentView mirrors one component entry of the product API responses.
type bdComponentView struct {
	Component       string `json:"component"`
	DeploymentID    string `json:"deployment_id"`
	CurrentVersion  string `json:"current_version"`
	PreviousVersion string `json:"previous_version"`
	Status          string `json:"status"`
}

// bdProductView mirrors the installed-product object of the management API.
type bdProductView struct {
	Name          string              `json:"name"`
	BundleVersion string              `json:"bundle_version"`
	Topology      string              `json:"topology"`
	Status        string              `json:"status"`
	CurrentStage  string              `json:"current_stage"`
	Error         string              `json:"error"`
	Components    []bdComponentView   `json:"components"`
	Replacements  map[string]string   `json:"replacements"`
	Placement     map[string][]string `json:"placement"`
}

// bdDepView mirrors the deployment object including the bind section
// (depView in deployment_test.go omits it).
type bdDepView struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	PackageID string            `json:"package_id"`
	Runtime   string            `json:"runtime"`
	Bind      map[string]string `json:"bind"`
	Nodes     []depNodeView     `json:"nodes"`
}

// bdBackupRequest mirrors one pending-backups entry (D-35).
type bdBackupRequest struct {
	Component       string `json:"component"`
	ExternalService string `json:"external_service"`
	Database        string `json:"database"`
}

// bdParseProduct decodes one bare product object.
func bdParseProduct(t *testing.T, raw string) bdProductView {
	t.Helper()
	var view bdProductView
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	return view
}

// bdGetProduct reads one installed product with its component state.
func bdGetProduct(t *testing.T, e *taskEnv, name string) bdProductView {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/"+name, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get product: %s", raw)
	return bdParseProduct(t, raw)
}

// bdWaitProduct polls the product until match holds. Upgrades and resumes
// run asynchronously (202), so the predicate must pin the settled state
// (status AND version/stage) to avoid catching the pre-upgrade state in
// the window before the goroutine's first store write.
func bdWaitProduct(t *testing.T, e *taskEnv, name string, timeout time.Duration, match func(bdProductView) bool) bdProductView {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		view := bdGetProduct(t, e, name)
		if match(view) {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("product %s never reached the wanted state; last: %+v", name, view)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// bdComponent returns one component's state, failing when absent.
func bdComponent(t *testing.T, view bdProductView, name string) bdComponentView {
	t.Helper()
	for _, c := range view.Components {
		if c.Component == name {
			return c
		}
	}
	t.Fatalf("product %s has no component %q (components: %+v)", view.Name, name, view.Components)
	return bdComponentView{}
}

// bdRequireComponent asserts one component's status and version pair.
func bdRequireComponent(t *testing.T, view bdProductView, name, status, current, previous string) {
	t.Helper()
	c := bdComponent(t, view, name)
	require.Equal(t, status, c.Status, "component %s status", name)
	require.Equal(t, current, c.CurrentVersion, "component %s current version", name)
	require.Equal(t, previous, c.PreviousVersion, "component %s previous version", name)
}

// bdInstall posts the install request and returns the status and raw body
// (201 carries the bare product object; 400/409 carry the error). Install
// rolls out synchronously, so the client timeout is relaxed for it.
func bdInstall(t *testing.T, e *taskEnv, bundle, version string, extra map[string]any) (int, string) {
	t.Helper()
	body := map[string]any{"bundle": bundle, "version": version, "topology": "single"}
	for k, v := range extra {
		body[k] = v
	}
	client := *e.client // share the cookie jar; relax the per-request timeout
	client.Timeout = 60 * time.Second
	resp, raw := adminCall(t, &client, http.MethodPost, e.base+"/api/v1/products/install", e.csrf, body)
	return resp.StatusCode, raw
}

// bdPost posts one product action and requires the wanted HTTP status.
func bdPost(t *testing.T, e *taskEnv, path string, body any, wantCode int) string {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+path, e.csrf, body)
	require.Equal(t, wantCode, resp.StatusCode, "%s: %s", path, raw)
	return raw
}

// bdUpgrade starts an asynchronous product upgrade (202).
func bdUpgrade(t *testing.T, e *taskEnv, name, version string) {
	t.Helper()
	raw := bdPost(t, e, "/api/v1/products/"+name+"/upgrade", map[string]any{"version": version}, http.StatusAccepted)
	require.Contains(t, raw, "upgrading")
}

// bdDepList lists every deployment with its node state.
func bdDepList(t *testing.T, e *taskEnv) []bdDepView {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list deployments: %s", raw)
	var parsed struct {
		Deployments []bdDepView `json:"deployments"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	return parsed.Deployments
}

// bdDepByName finds one deployment by name, failing when absent.
func bdDepByName(t *testing.T, e *taskEnv, name string) bdDepView {
	t.Helper()
	for _, d := range bdDepList(t, e) {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("deployment %q not found", name)
	return bdDepView{}
}

// bdRequireNode asserts the single node's status and current version of
// one component deployment.
func bdRequireNode(t *testing.T, e *taskEnv, depName, status, version string) {
	t.Helper()
	dep := bdDepByName(t, e, depName)
	require.Len(t, dep.Nodes, 1, "deployment %s nodes", depName)
	require.Equal(t, status, dep.Nodes[0].Status, "deployment %s node status", depName)
	require.Equal(t, version, dep.Nodes[0].CurrentVersion, "deployment %s node version", depName)
}

// bdPendingBackups reads the pending external backups (200).
func bdPendingBackups(t *testing.T, e *taskEnv, name string) []bdBackupRequest {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/"+name+"/pending-backups", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "pending backups: %s", raw)
	var parsed struct {
		Backups []bdBackupRequest `json:"backups"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	return parsed.Backups
}

// bdRequireInstallBoundary asserts the single install task of the first
// component failed at the platform boundary with a complete event stream:
// Windows writes the rendered files then fails at the Linux-only
// release.switch; unprivileged Linux fails at the artifact.fetch
// writable-path permission boundary before any file lands.
func bdRequireInstallBoundary(t *testing.T, e *taskEnv, instance string) {
	t.Helper()
	tasks := depInstanceTasks(t, e, instance)
	require.Len(t, tasks, 1, "only the first component may dispatch before the failure")
	task := tasks[0]
	require.Equal(t, "failed", task.Status)
	requireDepTaskEvents(t, e, task)
	_, events := taskGet(t, e, task.ID)
	if runtime.GOOS == "windows" {
		var wrote, switchFailed bool
		for _, ev := range events {
			if ev.StepID == "file.write:shared/app.conf" && ev.Type == "step_succeeded" {
				wrote = true
			}
			if ev.StepID == "release.switch" && ev.Type == "step_failed" {
				switchFailed = true
			}
		}
		require.True(t, wrote, "file.write must succeed before the platform boundary")
		require.True(t, switchFailed, "release.switch must fail on Windows")
		return
	}
	var fetchFailed bool
	for _, ev := range events {
		if ev.StepID == "artifact.fetch:app.tgz" && ev.Type == "step_failed" {
			fetchFailed = true
		}
	}
	require.True(t, fetchFailed, "artifact.fetch must fail at the permission boundary")
}

// bdIsRollbackTask reports whether the task is a rollback task: rollback
// builds switch+restart+readiness only, without artifact delivery.
func bdIsRollbackTask(task sbTaskView) bool {
	for _, s := range task.Steps {
		if s.Module == "artifact.fetch" {
			return false
		}
	}
	return true
}

// bdSwitchRelease returns the release.switch target release of a task.
func bdSwitchRelease(t *testing.T, task sbTaskView) string {
	t.Helper()
	for _, s := range task.Steps {
		if s.Module != "release.switch" {
			continue
		}
		var args struct {
			Release string `json:"release"`
		}
		require.NoError(t, json.Unmarshal(s.Args, &args))
		return args.Release
	}
	t.Fatalf("task %s has no release.switch step", task.ID)
	return ""
}

// bdConfirmBackupAudit finds the product.confirm_backup audit entry of one
// product with the wanted result and returns its decoded params (operator/
// component/backup_id, D-35). Validation-rejected confirmations carry empty
// or different params and do not match the backup identifier.
func bdConfirmBackupAudit(t *testing.T, e *taskEnv, product, wantResult, backupID string) map[string]string {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/audit/logs?limit=1000", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "audit logs: %s", raw)
	var parsed struct {
		Logs []struct {
			Action   string `json:"action"`
			TargetID string `json:"target_id"`
			Result   string `json:"result"`
			Params   string `json:"params"`
		} `json:"logs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	for _, l := range parsed.Logs {
		if l.Action != "product.confirm_backup" || l.TargetID != product || l.Result != wantResult {
			continue
		}
		var params map[string]string
		require.NoError(t, json.Unmarshal([]byte(l.Params), &params))
		if params["backup_id"] != backupID {
			continue
		}
		return params
	}
	t.Fatalf("no product.confirm_backup audit entry for %q with result %q and backup_id %q", product, wantResult, backupID)
	return nil
}

// --- tests ---

// TestBundleInstallUpgrade walks the full product-version chain on root
// Linux: v1 install (3 components, 3 stages) → v2 upgrade all succeeds →
// v3 backend health failure rolls the upgraded middleware component back
// (before the boundary) → v4 frontend failure past the boundary rolls back
// only the independent system-web while postgres/system-server keep the
// new version running → repaired package revision + Resume continues from
// the failed stage without replaying succeeded stages → v5 upgrade skips
// the unchanged components and settles running. On Windows and
// unprivileged Linux the install fails at the platform boundary and the
// product/component/task state up to that boundary is asserted instead.
func TestBundleInstallUpgrade(t *testing.T) {
	e, serverDir := startPackageEnv(t)

	// Register the v1-v4 product versions upfront (each a signed offline
	// bundle carrying its three component packages).
	bdImportProductBundle(t, serverDir, bdUpgradeBundle("1.0.0", "1.0.0", "1.0.0", "1.0.0"),
		bdUpgradeManifests("1.0.0", "1.0.0", "1.0.0", "true", "true"))
	bdImportProductBundle(t, serverDir, bdUpgradeBundle("2.0.0", "2.0.0", "2.0.0", "2.0.0"),
		bdUpgradeManifests("2.0.0", "2.0.0", "2.0.0", "true", "true"))
	bdImportProductBundle(t, serverDir, bdUpgradeBundle("3.0.0", "3.0.0", "3.0.0", "3.0.0"),
		bdUpgradeManifests("3.0.0", "3.0.0", "3.0.0", "false", "true"))
	bdImportProductBundle(t, serverDir, bdUpgradeBundle("4.0.0", "4.0.0", "4.0.0", "4.0.0"),
		bdUpgradeManifests("4.0.0", "4.0.0", "4.0.0", "true", "false"))

	// The registered versions are listed with their stored manifests.
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/bundles", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list bundles: %s", raw)
	var bundles struct {
		Bundles []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Manifest string `json:"manifest"`
		} `json:"bundles"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &bundles))
	require.Len(t, bundles.Bundles, 4)
	for _, b := range bundles.Bundles {
		require.Equal(t, "agora", b.Name)
		require.Contains(t, b.Manifest, "kind: Bundle")
	}

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "agora-postgres", "opsx-postgres")
	sbCleanupInstance(t, "agora-system-server", "opsx-system-server")
	sbCleanupInstance(t, "agora-system-web", "opsx-system-web")

	const (
		pgBase  = "/opt/opsx/apps/agora-postgres"
		svBase  = "/opt/opsx/apps/agora-system-server"
		webBase = "/opt/opsx/apps/agora-system-web"
	)

	// 1. Install v1 (single topology, one node).
	code, raw := bdInstall(t, e, "agora", "1.0.0", nil)
	if !sbRootLinux() {
		// The middleware component fails at the platform boundary; the
		// product is persisted failed with the later components pending.
		require.Equal(t, http.StatusBadRequest, code, "install: %s", raw)
		require.Contains(t, raw, "stage middleware component postgres")
		view := bdGetProduct(t, e, "agora")
		require.Equal(t, "failed", view.Status)
		require.Equal(t, "middleware", view.CurrentStage)
		require.Equal(t, "1.0.0", view.BundleVersion)
		require.NotEmpty(t, view.Error)
		bdRequireComponent(t, view, "postgres", "failed", "", "")
		bdRequireComponent(t, view, "system-server", "pending", "", "")
		bdRequireComponent(t, view, "system-web", "pending", "", "")
		require.NotEmpty(t, bdComponent(t, view, "postgres").DeploymentID)

		// All three Deployments were created before the rollout began;
		// the default bindings are carried into the component bind.
		deps := bdDepList(t, e)
		require.Len(t, deps, 3)
		pgDep := bdDepByName(t, e, "agora-postgres")
		require.Equal(t, "systemd", pgDep.Runtime)
		require.Equal(t, "postgres-1.0.0-1", pgDep.PackageID)
		require.Len(t, pgDep.Nodes, 1)
		require.Equal(t, "failed", pgDep.Nodes[0].Status)
		require.Equal(t, pgBase+"/releases/1.0.0-1", pgDep.Nodes[0].ReleaseDir)
		require.Equal(t, map[string]string{"db": "postgres"}, bdDepByName(t, e, "agora-system-server").Bind)
		require.Equal(t, map[string]string{"api": "system-server"}, bdDepByName(t, e, "agora-system-web").Bind)

		bdRequireInstallBoundary(t, e, "agora-postgres")
		require.Empty(t, depInstanceTasks(t, e, "agora-system-server"), "later stages must not dispatch")
		require.Empty(t, depInstanceTasks(t, e, "agora-system-web"), "later stages must not dispatch")
		return
	}

	require.Equal(t, http.StatusCreated, code, "install: %s", raw)
	view := bdParseProduct(t, raw)
	require.Equal(t, "agora", view.Name)
	require.Equal(t, "running", view.Status)
	require.Equal(t, "1.0.0", view.BundleVersion)
	require.Equal(t, "single", view.Topology)
	require.Empty(t, view.CurrentStage)
	require.Empty(t, view.Error)
	require.Empty(t, view.Replacements)
	for _, comp := range []string{"postgres", "system-server", "system-web"} {
		bdRequireComponent(t, view, comp, "running", "1.0.0", "")
		require.NotEmpty(t, bdComponent(t, view, comp).DeploymentID)
		require.Equal(t, []string{e.nodeID}, view.Placement[comp])
	}
	// One Deployment per component, named <product>-<component>.
	require.Len(t, bdDepList(t, e), 3)
	for _, comp := range []string{"postgres", "system-server", "system-web"} {
		dep := bdDepByName(t, e, "agora-"+comp)
		require.Equal(t, "systemd", dep.Runtime)
		require.Equal(t, comp+"-1.0.0-1", dep.PackageID)
	}
	bdRequireNode(t, e, "agora-postgres", "running", "1.0.0")
	bdRequireNode(t, e, "agora-system-server", "running", "1.0.0")
	bdRequireNode(t, e, "agora-system-web", "running", "1.0.0")
	requireSymlink(t, pgBase+"/current", pgBase+"/releases/1.0.0-1")
	requireSymlink(t, svBase+"/current", svBase+"/releases/1.0.0-1")
	requireSymlink(t, webBase+"/current", webBase+"/releases/1.0.0-1")
	require.Equal(t, map[string]string{"db": "postgres"}, bdDepByName(t, e, "agora-system-server").Bind)
	require.Equal(t, map[string]string{"api": "system-server"}, bdDepByName(t, e, "agora-system-web").Bind)

	// 2. Upgrade to v2: every component succeeds, versions advance and
	// the previous version is remembered.
	bdUpgrade(t, e, "agora", "2.0.0")
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "running" && v.BundleVersion == "2.0.0"
	})
	require.Empty(t, view.CurrentStage)
	require.Empty(t, view.Error)
	for _, comp := range []string{"postgres", "system-server", "system-web"} {
		bdRequireComponent(t, view, comp, "running", "2.0.0", "1.0.0")
		dep := bdDepByName(t, e, "agora-"+comp)
		require.Equal(t, comp+"-2.0.0-1", dep.PackageID, "upgrade rebinds the deployment package")
		require.Len(t, dep.Nodes, 1)
		require.Equal(t, "running", dep.Nodes[0].Status)
		require.Equal(t, "2.0.0", dep.Nodes[0].CurrentVersion)
		require.Equal(t, "1.0.0", dep.Nodes[0].PreviousVersion)
		require.Equal(t, 2, len(depInstanceTasks(t, e, "agora-"+comp)), "install + upgrade")
	}
	requireSymlink(t, pgBase+"/current", pgBase+"/releases/2.0.0-1")
	requireSymlink(t, svBase+"/current", svBase+"/releases/2.0.0-1")
	requireSymlink(t, webBase+"/current", webBase+"/releases/2.0.0-1")

	// 3. Upgrade to v3 whose backend readiness fails: the failure sits at
	// the boundary stage, so the upgraded middleware component rolls back
	// too (before the boundary). The failed backend component auto-rolled
	// back inside deployment.Upgrade; the untouched frontend keeps v2.
	bdUpgrade(t, e, "agora", "3.0.0")
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "failed" && v.CurrentStage == "backend"
	})
	require.Equal(t, "2.0.0", view.BundleVersion, "bundle version only advances on full success")
	require.NotEmpty(t, view.Error)
	bdRequireComponent(t, view, "postgres", "rolled_back", "2.0.0", "")
	bdRequireComponent(t, view, "system-server", "rolled_back", "2.0.0", "")
	// The untouched frontend keeps its v2 state, including the previous
	// version remembered by the v2 upgrade.
	bdRequireComponent(t, view, "system-web", "running", "2.0.0", "1.0.0")
	bdRequireNode(t, e, "agora-postgres", "rolled_back", "2.0.0")
	bdRequireNode(t, e, "agora-system-server", "rolled_back", "2.0.0")
	bdRequireNode(t, e, "agora-system-web", "running", "2.0.0")
	requireSymlink(t, pgBase+"/current", pgBase+"/releases/2.0.0-1")
	requireSymlink(t, svBase+"/current", svBase+"/releases/2.0.0-1")
	require.Equal(t, 4, len(depInstanceTasks(t, e, "agora-postgres")), "install + v2 + v3 + boundary rollback")
	require.Equal(t, 4, len(depInstanceTasks(t, e, "agora-system-server")), "install + v2 + failed v3 + auto rollback")
	require.Equal(t, 2, len(depInstanceTasks(t, e, "agora-system-web")), "frontend never ran in v3")
	// The boundary rollback runs after the failed component settles and
	// switches back to the old release (reverse upgrade order: the only
	// upgraded component here is postgres).
	pgRb := sbInstanceTasks(t, e, "agora-postgres")[0]
	svRb := sbInstanceTasks(t, e, "agora-system-server")[0]
	require.True(t, bdIsRollbackTask(pgRb), "newest postgres task must be the boundary rollback")
	require.True(t, bdIsRollbackTask(svRb), "newest system-server task must be the auto rollback")
	require.Equal(t, "succeeded", pgRb.Status)
	require.Equal(t, "succeeded", svRb.Status)
	require.False(t, pgRb.CreatedAt.Before(svRb.CreatedAt), "boundary rollback follows the failed component")
	require.Contains(t, bdSwitchRelease(t, pgRb), "2.0.0-1", "rollback switches to the old release")

	// 4. Upgrade to v4 whose frontend readiness fails: past the boundary
	// only the independent system-web rolls back; postgres/system-server
	// keep the new version running while the product is failed.
	bdUpgrade(t, e, "agora", "4.0.0")
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "failed" && v.CurrentStage == "frontend"
	})
	require.Equal(t, "2.0.0", view.BundleVersion)
	bdRequireComponent(t, view, "postgres", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-server", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-web", "rolled_back", "2.0.0", "")
	bdRequireNode(t, e, "agora-postgres", "running", "4.0.0")
	bdRequireNode(t, e, "agora-system-server", "running", "4.0.0")
	bdRequireNode(t, e, "agora-system-web", "rolled_back", "2.0.0")
	requireSymlink(t, pgBase+"/current", pgBase+"/releases/4.0.0-1")
	requireSymlink(t, svBase+"/current", svBase+"/releases/4.0.0-1")
	requireSymlink(t, webBase+"/current", webBase+"/releases/2.0.0-1")

	// D-31 gating: past the boundary non-independent components must not
	// roll back (old data formats against new libraries); the rolled-back
	// web has no previous version left.
	raw = bdPost(t, e, "/api/v1/products/agora/components/system-server/rollback", nil, http.StatusConflict)
	require.Contains(t, raw, "越过回滚边界")
	raw = bdPost(t, e, "/api/v1/products/agora/components/postgres/rollback", nil, http.StatusConflict)
	require.Contains(t, raw, "越过回滚边界")
	raw = bdPost(t, e, "/api/v1/products/agora/components/system-web/rollback", nil, http.StatusConflict)
	require.Contains(t, raw, "previous version")
	view = bdGetProduct(t, e, "agora")
	bdRequireComponent(t, view, "system-server", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "postgres", "running", "4.0.0", "2.0.0")

	// 5. Repair: the publisher re-releases system-web 4.0.0 as revision 2
	// with readiness restored. Resume recovers the in-flight target (4.0.0)
	// from the upgraded components' state and continues from the failed
	// frontend stage only. (A new bundle version cannot be the resume
	// target while the failed one stays registered: both would match the
	// component-version signals, making the target ambiguous.)
	repairID := importDepPackage(t, serverDir,
		bdStubManifest("system-web", "4.0.0", "true", bdStubOpts{revision: 2}),
		"app.tgz", deployArtifact(t), map[string][]byte{"templates/app.conf.tmpl": []byte(bdStubTemplate)})
	require.Equal(t, "system-web-4.0.0-2", repairID)

	bdPost(t, e, "/api/v1/products/agora/resume", nil, http.StatusAccepted)
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "running" && v.BundleVersion == "4.0.0"
	})
	require.Empty(t, view.CurrentStage)
	require.Empty(t, view.Error)
	bdRequireComponent(t, view, "postgres", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-server", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-web", "running", "4.0.0", "2.0.0")
	// The succeeded middleware/backend stages were not replayed.
	require.Equal(t, 5, len(depInstanceTasks(t, e, "agora-postgres")), "resume must not replay middleware")
	require.Equal(t, 5, len(depInstanceTasks(t, e, "agora-system-server")), "resume must not replay backend")
	require.Equal(t, 5, len(depInstanceTasks(t, e, "agora-system-web")), "install + v2 + failed v4 + auto rollback + resume")
	require.Equal(t, "system-web-4.0.0-2", bdDepByName(t, e, "agora-system-web").PackageID)
	requireSymlink(t, webBase+"/current", webBase+"/releases/4.0.0-2")

	// Resume is only valid on failed products; a running product is past
	// every boundary, so the non-independent gate still applies.
	bdPost(t, e, "/api/v1/products/agora/resume", nil, http.StatusConflict)
	raw = bdPost(t, e, "/api/v1/products/agora/components/system-server/rollback", nil, http.StatusConflict)
	require.Contains(t, raw, "越过回滚边界")

	// 6. Upgrade to v5: postgres/system-server keep their versions and
	// dispatch no task (unchanged-version skip); only system-web upgrades.
	bdImportProductBundle(t, serverDir, bdUpgradeBundle("5.0.0", "4.0.0", "4.0.0", "5.0.0"),
		[][]byte{bdStubManifest("system-web", "5.0.0", "true", bdStubOpts{})})
	bdUpgrade(t, e, "agora", "5.0.0")
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "running" && v.BundleVersion == "5.0.0"
	})
	require.Empty(t, view.CurrentStage)
	require.Empty(t, view.Error)
	bdRequireComponent(t, view, "postgres", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-server", "running", "4.0.0", "2.0.0")
	bdRequireComponent(t, view, "system-web", "running", "5.0.0", "4.0.0")
	require.Equal(t, 5, len(depInstanceTasks(t, e, "agora-postgres")), "unchanged version skips the task")
	require.Equal(t, 5, len(depInstanceTasks(t, e, "agora-system-server")), "unchanged version skips the task")
	require.Equal(t, 6, len(depInstanceTasks(t, e, "agora-system-web")))
	bdRequireNode(t, e, "agora-system-web", "running", "5.0.0")
	requireSymlink(t, webBase+"/current", webBase+"/releases/5.0.0-1")

	// Every task of the three instances carries a complete event stream;
	// exactly the v3 backend and v4 frontend upgrades failed, both at the
	// health.wait step.
	var failed int
	for _, inst := range []string{"agora-postgres", "agora-system-server", "agora-system-web"} {
		for _, task := range depInstanceTasks(t, e, inst) {
			requireDepTaskEvents(t, e, task)
			if task.Status != "failed" {
				continue
			}
			failed++
			_, events := taskGet(t, e, task.ID)
			var healthFailed bool
			for _, ev := range events {
				if ev.StepID == "health.wait" && ev.Type == "step_failed" {
					healthFailed = true
				}
			}
			require.True(t, healthFailed, "failed upgrade must fail at health.wait")
		}
	}
	require.Equal(t, 2, failed, "v3 backend + v4 frontend")

	// The orchestration actions are audited.
	logs, _ := fetchAdminAuditLogs(t, e.client, e.base)
	for _, action := range []string{"product.install", "product.upgrade", "product.resume"} {
		_, ok := findAdminAuditEntry(logs, action)
		require.True(t, ok, "audit must record %s", action)
	}
}

// TestBundleBackupConfirm verifies the D-35 external backup confirmation
// on every platform: the postgres component is replaced by a TCP-stub
// external service and system-server (bound to it) declares upgrade.before
// [backup] in v2 → the upgrade pauses in awaiting_backup before any
// component dispatches → pending-backups lists the external database →
// resume/re-upgrade are hard-blocked → confirm-backup with a backup
// identifier is audited with the operator and continues the upgrade. On
// root Linux the continuation settles running; on the other platforms it
// fails at the platform boundary (no deployed release to upgrade from).
func TestBundleBackupConfirm(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	host, port := sbTCPStub(t)
	const extPW = "s3cret-pw"
	sbRegisterExt(t, e, sbExtManifest("customer-pg", port, "agora_prod", ""), extPW)

	comps := []bdComp{
		{name: "postgres", pkg: "postgres", version: "1.0.0", replaceable: true},
		{name: "system-server", pkg: "system-server", version: "1.0.0"},
	}
	stages := []bdStage{
		{name: "middleware", comps: []string{"postgres"}},
		{name: "backend", comps: []string{"system-server"}},
	}
	bindings := map[string]map[string]string{"system-server": {"db": "postgres"}}
	v1 := bdBundleManifest("agora", "1.0.0", comps, stages, bindings, nil, "")
	comps[1].version = "2.0.0"
	v2 := bdBundleManifest("agora", "2.0.0", comps, stages, bindings, []string{">=1.0.0"}, "")
	bdImportProductBundle(t, serverDir, v1, [][]byte{
		bdStubManifest("postgres", "1.0.0", "true", bdStubOpts{}),
		bdStubManifest("system-server", "1.0.0", "true", bdStubOpts{requiresDB: true}),
	})
	// v2 carries only the new system-server package; postgres 1.0.0 is
	// already in the library (and externally replaced anyway).
	bdImportProductBundle(t, serverDir, v2, [][]byte{
		bdStubManifest("system-server", "2.0.0", "true", bdStubOpts{requiresDB: true, before: []string{"backup"}}),
	})

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "agora-system-server", "opsx-system-server")

	replacements := map[string]any{"replacements": map[string]string{"postgres": "customer-pg"}}
	code, raw := bdInstall(t, e, "agora", "1.0.0", replacements)
	if sbRootLinux() {
		require.Equal(t, http.StatusCreated, code, "install: %s", raw)
		view := bdParseProduct(t, raw)
		require.Equal(t, "running", view.Status)
		bdRequireComponent(t, view, "system-server", "running", "1.0.0", "")
	} else {
		require.Equal(t, http.StatusBadRequest, code, "install: %s", raw)
		require.Contains(t, raw, "stage backend component system-server")
		view := bdGetProduct(t, e, "agora")
		require.Equal(t, "failed", view.Status)
		require.Equal(t, "backend", view.CurrentStage)
		bdRequireComponent(t, view, "system-server", "failed", "", "")
		bdRequireInstallBoundary(t, e, "agora-system-server")
	}
	// The replaced component is recorded running against the external
	// version on every platform; its bind was rewritten at install.
	view := bdGetProduct(t, e, "agora")
	bdRequireComponent(t, view, "postgres", "running", "16.4", "")
	require.Empty(t, bdComponent(t, view, "postgres").DeploymentID)
	require.Equal(t, map[string]string{"db": "customer-pg"}, bdDepByName(t, e, "agora-system-server").Bind)

	// The upgrade pauses awaiting backup confirmation before dispatching
	// any component upgrade (the pause precedes the platform boundary).
	bdUpgrade(t, e, "agora", "2.0.0")
	view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
		return v.Status == "awaiting_backup" && v.CurrentStage == "backend"
	})
	require.Equal(t, "1.0.0", view.BundleVersion)
	require.Empty(t, view.Error)
	svCurrent := ""
	if sbRootLinux() {
		svCurrent = "1.0.0"
	}
	bdRequireComponent(t, view, "system-server", "awaiting_backup", svCurrent, "")
	require.Equal(t, 1, len(depInstanceTasks(t, e, "agora-system-server")), "no upgrade dispatched while paused")

	// pending-backups lists the external service and database name.
	backups := bdPendingBackups(t, e, "agora")
	require.Equal(t, []bdBackupRequest{{Component: "system-server", ExternalService: "customer-pg", Database: "agora_prod"}}, backups)

	// D-35 hard block: resume and re-upgrade refuse the paused state.
	raw = bdPost(t, e, "/api/v1/products/agora/resume", nil, http.StatusConflict)
	require.Contains(t, raw, "备份")
	bdPost(t, e, "/api/v1/products/agora/upgrade", map[string]any{"version": "2.0.0"}, http.StatusConflict)

	// Validation branches: an empty backup identifier and an unknown
	// component are rejected without changing the state.
	bdPost(t, e, "/api/v1/products/agora/confirm-backup",
		map[string]any{"component": "system-server", "backup_id": ""}, http.StatusBadRequest)
	bdPost(t, e, "/api/v1/products/agora/confirm-backup",
		map[string]any{"component": "no-such-comp", "backup_id": "x"}, http.StatusNotFound)
	require.Equal(t, "awaiting_backup", bdGetProduct(t, e, "agora").Status)

	// A valid confirmation continues the upgrade synchronously and is
	// audited with the operator, component and backup identifier. On root
	// Linux the continuation settles running (204, audit success); on the
	// other platforms it fails closed at the platform boundary (400, audit
	// failure) — the failed install left no deployed release to upgrade
	// from, so no task is created. The confirmation itself is recorded
	// either way (the component leaves awaiting_backup).
	const backupID = "agora_prod-20261119.dump"
	confirmBody := map[string]any{"component": "system-server", "backup_id": backupID}
	if sbRootLinux() {
		bdPost(t, e, "/api/v1/products/agora/confirm-backup", confirmBody, http.StatusNoContent)
		params := bdConfirmBackupAudit(t, e, "agora", "success", backupID)
		require.Equal(t, "admin", params["operator"])
		require.Equal(t, "system-server", params["component"])
		require.Equal(t, backupID, params["backup_id"])

		view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
			return v.Status == "running" && v.BundleVersion == "2.0.0"
		})
		require.Empty(t, view.CurrentStage)
		require.Empty(t, view.Error)
		bdRequireComponent(t, view, "system-server", "running", "2.0.0", "1.0.0")
		bdRequireNode(t, e, "agora-system-server", "running", "2.0.0")
		tasks := sbInstanceTasks(t, e, "agora-system-server")
		require.Len(t, tasks, 2, "install + confirmed upgrade")
		require.Equal(t, "succeeded", tasks[0].Status)
		content := sbFileContent(t, tasks[0], "shared/app.conf")
		require.Contains(t, content, fmt.Sprintf("db=%s:%d/agora_prod pw=%s", host, port, extPW))
	} else {
		raw := bdPost(t, e, "/api/v1/products/agora/confirm-backup", confirmBody, http.StatusBadRequest)
		require.Contains(t, raw, "stage backend component system-server")
		params := bdConfirmBackupAudit(t, e, "agora", "failure", backupID)
		require.Equal(t, "admin", params["operator"])
		require.Equal(t, "system-server", params["component"])
		require.Equal(t, backupID, params["backup_id"])

		view = bdWaitProduct(t, e, "agora", 60*time.Second, func(v bdProductView) bool {
			return v.Status == "failed" && v.CurrentStage == "backend"
		})
		require.Equal(t, "1.0.0", view.BundleVersion)
		require.Contains(t, view.Error, "stage backend component system-server")
		bdRequireComponent(t, view, "system-server", "failed", "", "")
		require.Equal(t, 1, len(depInstanceTasks(t, e, "agora-system-server")), "upgrade failed before dispatch")
	}

	// Once confirmed, the product no longer has pending backups.
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/agora/pending-backups", "", nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, "pending backups after confirm: %s", raw)
}

// TestBundleRouteConflict verifies the D-32 gateway route precheck on
// every platform: two components declaring the same path (after
// trailing-slash normalization) block the install with 409 before any
// record is created; a registered custom GatewayRoute participates in the
// same check; the root route "/" is a static fallback and never counts as
// prefix nesting, so a root+subpath bundle passes the precheck (and then
// settles per the platform matrix).
func TestBundleRouteConflict(t *testing.T) {
	e, serverDir := startPackageEnv(t)

	// 1. Identical paths across two components block the install.
	conflictBundle := bdBundleManifest("e2e-conflict", "1.0.0",
		[]bdComp{
			{name: "server", pkg: "route-server", version: "1.0.0"},
			{name: "web", pkg: "route-web", version: "1.0.0"},
		},
		[]bdStage{
			{name: "backend", comps: []string{"server"}},
			{name: "frontend", comps: []string{"web"}},
		}, nil, nil, "")
	bdImportProductBundle(t, serverDir, conflictBundle, [][]byte{
		bdStubManifest("route-server", "1.0.0", "true", bdStubOpts{routes: []string{"/system-api/"}}),
		bdStubManifest("route-web", "1.0.0", "true", bdStubOpts{routes: []string{"/system-api"}}),
	})
	code, raw := bdInstall(t, e, "e2e-conflict", "1.0.0", nil)
	require.Equal(t, http.StatusConflict, code, "install: %s", raw)
	require.Contains(t, raw, "gateway route conflict")
	require.Contains(t, raw, "server and web")
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/e2e-conflict", "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "rejected install must leave no product: %s", raw)
	require.Empty(t, bdDepList(t, e), "rejected install must create no deployments")
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks?node_id="+e.nodeID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var tasks struct {
		Tasks []e2eTask `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &tasks))
	require.Empty(t, tasks.Tasks, "rejected install must dispatch no tasks")

	// 2. A customer-registered GatewayRoute participates in the check.
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/gateway-routes", e.csrf, map[string]any{
		"manifest": `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata:
  name: legacy-api
path: /custom-api
port: 8080
upstream: legacy
`,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "register gateway route: %s", raw)
	customBundle := bdBundleManifest("e2e-conflict-custom", "1.0.0",
		[]bdComp{{name: "api", pkg: "route-api", version: "1.0.0"}},
		[]bdStage{{name: "backend", comps: []string{"api"}}}, nil, nil, "")
	bdImportProductBundle(t, serverDir, customBundle, [][]byte{
		bdStubManifest("route-api", "1.0.0", "true", bdStubOpts{routes: []string{"/custom-api/"}}),
	})
	code, raw = bdInstall(t, e, "e2e-conflict-custom", "1.0.0", nil)
	require.Equal(t, http.StatusConflict, code, "install: %s", raw)
	require.Contains(t, raw, "legacy-api")
	resp, _ = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/e2e-conflict-custom", "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// 3. The root route "/" shadows everything by design: nesting against
	// it never warns or blocks, so the precheck passes and the install
	// proceeds to the platform's rollout outcome.
	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "e2e-root-edge", "opsx-root-edge")
	sbCleanupInstance(t, "e2e-root-api", "opsx-root-api")
	rootBundle := bdBundleManifest("e2e-root", "1.0.0",
		[]bdComp{
			{name: "edge", pkg: "root-edge", version: "1.0.0"},
			{name: "api", pkg: "root-api", version: "1.0.0"},
		},
		[]bdStage{
			{name: "backend", comps: []string{"edge"}},
			{name: "frontend", comps: []string{"api"}},
		}, nil, nil, "")
	bdImportProductBundle(t, serverDir, rootBundle, [][]byte{
		bdStubManifest("root-edge", "1.0.0", "true", bdStubOpts{routes: []string{"/"}}),
		bdStubManifest("root-api", "1.0.0", "true", bdStubOpts{routes: []string{"/system-api"}}),
	})
	code, raw = bdInstall(t, e, "e2e-root", "1.0.0", nil)
	if sbRootLinux() {
		require.Equal(t, http.StatusCreated, code, "root route must not block: %s", raw)
		view := bdParseProduct(t, raw)
		require.Equal(t, "running", view.Status)
		bdRequireNode(t, e, "e2e-root-edge", "running", "1.0.0")
		bdRequireNode(t, e, "e2e-root-api", "running", "1.0.0")
	} else {
		require.Equal(t, http.StatusBadRequest, code, "install: %s", raw)
		require.Contains(t, raw, "stage backend", "the failure must be the platform boundary, not a route conflict")
		require.NotContains(t, raw, "route conflict")
		bdRequireInstallBoundary(t, e, "e2e-root-edge")
	}
}

// TestBundleExternalReplacement verifies the external replacement flow on
// every platform: a replaceable_by_external postgres component substituted
// by a registered TCP-stub external service creates no postgres Deployment,
// records the component running against the external version and rewrites
// the consumer's bind to the external name (the rendered config carries
// the real database address and decrypted password). Non-replaceable
// components and unknown external services are rejected before anything
// is created.
func TestBundleExternalReplacement(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	host, port := sbTCPStub(t)
	const extPW = "s3cret-pw"
	sbRegisterExt(t, e, sbExtManifest("customer-pg", port, "agora_prod", ""), extPW)

	bundle := bdBundleManifest("agora", "2.3.0",
		[]bdComp{
			{name: "postgres", pkg: "postgres", version: "17.5.0", replaceable: true},
			{name: "system-server", pkg: "system-server", version: "1.4.0"},
		},
		[]bdStage{
			{name: "middleware", comps: []string{"postgres"}},
			{name: "backend", comps: []string{"system-server"}},
		},
		map[string]map[string]string{"system-server": {"db": "postgres"}}, nil, "")
	bdImportProductBundle(t, serverDir, bundle, [][]byte{
		bdStubManifest("postgres", "17.5.0", "true", bdStubOpts{}),
		bdStubManifest("system-server", "1.4.0", "true", bdStubOpts{requiresDB: true}),
	})

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "agora-system-server", "opsx-system-server")

	// Replacing a non-replaceable component or naming an unknown external
	// service is rejected before any product record is created.
	code, raw := bdInstall(t, e, "agora", "2.3.0",
		map[string]any{"replacements": map[string]string{"system-server": "customer-pg"}})
	require.Equal(t, http.StatusBadRequest, code, "install: %s", raw)
	require.Contains(t, raw, "replaceable")
	code, raw = bdInstall(t, e, "agora", "2.3.0",
		map[string]any{"replacements": map[string]string{"postgres": "no-such-ext"}})
	require.Equal(t, http.StatusNotFound, code, "unknown external service: %s", raw)
	resp, _ := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/products/agora", "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.Empty(t, bdDepList(t, e))

	// The valid replacement installs: no postgres Deployment, the bind
	// points at the external service and the component is recorded running
	// against the external version.
	code, raw = bdInstall(t, e, "agora", "2.3.0",
		map[string]any{"replacements": map[string]string{"postgres": "customer-pg"}})
	if sbRootLinux() {
		require.Equal(t, http.StatusCreated, code, "install: %s", raw)
		view := bdParseProduct(t, raw)
		require.Equal(t, "running", view.Status)
		require.Equal(t, "2.3.0", view.BundleVersion)
		bdRequireComponent(t, view, "system-server", "running", "1.4.0", "")
		bdRequireNode(t, e, "agora-system-server", "running", "1.4.0")
	} else {
		require.Equal(t, http.StatusBadRequest, code, "install: %s", raw)
		require.Contains(t, raw, "stage backend component system-server")
		view := bdGetProduct(t, e, "agora")
		require.Equal(t, "failed", view.Status)
		require.Equal(t, "backend", view.CurrentStage)
		bdRequireComponent(t, view, "system-server", "failed", "", "")
		bdRequireInstallBoundary(t, e, "agora-system-server")
	}
	view := bdGetProduct(t, e, "agora")
	require.Equal(t, map[string]string{"postgres": "customer-pg"}, view.Replacements)
	bdRequireComponent(t, view, "postgres", "running", "16.4", "")
	require.Empty(t, bdComponent(t, view, "postgres").DeploymentID)
	deps := bdDepList(t, e)
	require.Len(t, deps, 1, "the replaced component must not create a Deployment")
	require.Equal(t, "agora-system-server", deps[0].Name)
	require.Equal(t, map[string]string{"db": "customer-pg"}, deps[0].Bind)
	require.Empty(t, depInstanceTasks(t, e, "agora-postgres"), "no postgres task may dispatch")

	// The dispatched config carries the real external outputs, including
	// the decrypted secretRef password (the task spec travels over mTLS).
	tasks := sbInstanceTasks(t, e, "agora-system-server")
	require.Len(t, tasks, 1)
	content := sbFileContent(t, tasks[0], "shared/app.conf")
	require.Contains(t, content, fmt.Sprintf("db=%s:%d/agora_prod pw=%s", host, port, extPW))
	require.NotContains(t, content, "{{", "templates must be fully rendered")
	sbRequireDiskContent(t, "agora-system-server", content)
}
