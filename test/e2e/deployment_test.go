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

// End-to-end deployment instance flow (M3-P1): a signed systemd package
// imported through the CLI → Deployment created over the management API
// → deploy → running with the current symlink on the release directory
// → upgrade → version switch with the previous release remembered →
// failed upgrade (readiness exec false) → automatic switch rollback →
// manual rollback (both the no-previous error branch and the success
// branch). The compose runtime is exercised against a real docker daemon
// when one is available (image tar built offline, docker load + compose
// up, never a pull). Preview runs on every platform.
//
// The harness (startPackageEnv/runPackageAgent, bundle construction,
// adminCall, task helpers) is shared with deploy_test.go/package_test.go.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// depSystemdManifest renders the systemd package manifest of the
// deployment e2e tests: one extracted stub artifact, one shared config
// template, a unit referencing the current symlink and an exec readiness
// probe. healthCmd ("true"/"false") decides whether readiness passes;
// rollback is the upgrade.rollback strategy. windows/amd64 is listed so
// the preview path can be exercised on Windows development machines.
func depSystemdManifest(version, healthCmd, rollback string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: e2e-deploy
  version: %s
  revision: 1
platforms:
  - linux/amd64
  - linux/arm64
  - linux/loong64
  - windows/amd64
scope: node
runtimes:
  systemd:
    artifacts:
      - src: app.tgz
        dest: bin/
        extract: true
    files:
      - template: templates/config.json.tmpl
        dest: shared/config.json
    unit:
      name: opsx-e2e-deploy
      exec: "{{ .Instance.Current }}/bin/app"
      restart: on-failure
health:
  readiness:
    exec:
      command: [%q]
    period: 200ms
    timeout: 10s
    failures: 2
upgrade:
  rollback: %s
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`, version, healthCmd, rollback))
}

// depComposeManifest renders the compose package manifest of the
// deployment e2e tests: one image imported from an artifact tar (never
// pulled) and one compose file referencing it.
func depComposeManifest() []byte {
	return []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: e2e-compose
  version: 1.0.0
  revision: 1
platforms:
  - linux/amd64
  - linux/arm64
  - linux/loong64
  - windows/amd64
scope: node
runtimes:
  compose:
    images:
      - ref: e2e-stub:latest
        artifact: image.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
health:
  readiness:
    exec:
      command: ["true"]
    period: 200ms
    timeout: 10s
    failures: 2
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`)
}

// depComposeTemplate is the compose file template shared by the preview
// and the real compose deploy. /stub is the executable carried by the
// stub image layer (see buildStubImageTar); "-test.run=^$" makes it exit
// 0 without running any test, so the container starts cleanly even
// though the image has no base distribution.
func depComposeTemplate() []byte {
	return []byte("services:\n  stub:\n    image: e2e-stub:latest\n    command: [\"/stub\", \"-test.run=^$\"]\n    restart: \"no\"\n")
}

// depPkgArchive builds the signed-package content (manifest, lock and
// templates) for the deployment tests. Members are written in sorted
// name order, mirroring buildDeployPkgArchive.
func depPkgArchive(t *testing.T, manifest []byte, entries map[string]pkgformat.LockEntry, templates map[string][]byte) []byte {
	t.Helper()
	lock, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	files := map[string][]byte{
		"package.yaml":   manifest,
		"artifacts.lock": lock,
	}
	for name, data := range templates {
		files[name] = data
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range pkgSortedKeys(files) {
		data := files[name]
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// importDepPackage signs and imports one single-package bundle through
// the CLI and returns the imported package ID (name-version-revision).
func importDepPackage(t *testing.T, serverDir string, manifest []byte, artifactName string, artifact []byte, templates map[string][]byte) string {
	t.Helper()
	pkg, err := pkgformat.ParsePackage(manifest)
	require.NoError(t, err)
	_, priv := addPkgTrustedKey(t, serverDir)
	sha := pkgSumHex(artifact)
	entries := map[string]pkgformat.LockEntry{
		artifactName: {SHA256: sha, Size: int64(len(artifact)), Arch: "amd64"},
	}
	archive := depPkgArchive(t, manifest, entries, templates)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	files := map[string][]byte{
		"bundle.yaml": []byte(fmt.Sprintf("metadata:\n  name: %s-bundle\n  version: \"2026.11\"\n", pkg.Metadata.Name)),
		"packages/" + pkg.Metadata.Name + ".opsx":     archive,
		"packages/" + pkg.Metadata.Name + ".opsx.sig": sig,
		"artifacts/" + sha:                            artifact,
	}
	bundle := pkgMakeBundleTar(t, files, priv)
	path := writePkgBundleFile(t, bundle)
	var out bytes.Buffer
	require.NoError(t, runServerCLI(t, &out, "pkg", "import-bundle", path, "--data-dir", serverDir))
	require.Contains(t, out.String(), pkg.ID())
	return pkg.ID()
}

// importDepSystemdPackage imports one version of the e2e-deploy systemd
// package with the given readiness command and rollback strategy.
func importDepSystemdPackage(t *testing.T, serverDir, version, healthCmd, rollback string) string {
	t.Helper()
	templates := map[string][]byte{
		"templates/config.json.tmpl": []byte("{\"log_level\":\"{{ .Params.log_level }}\"}\n"),
	}
	return importDepPackage(t, serverDir, depSystemdManifest(version, healthCmd, rollback), "app.tgz", deployArtifact(t), templates)
}

// importDepComposePackage imports the e2e-compose package carrying
// imageTar as its image artifact.
func importDepComposePackage(t *testing.T, serverDir string, imageTar []byte) string {
	t.Helper()
	templates := map[string][]byte{
		"templates/docker-compose.yml.tmpl": depComposeTemplate(),
	}
	return importDepPackage(t, serverDir, depComposeManifest(), "image.tar", imageTar, templates)
}

// depNodeView mirrors one node entry of the deployment API responses.
type depNodeView struct {
	NodeID          string `json:"node_id"`
	CurrentVersion  string `json:"current_version"`
	PreviousVersion string `json:"previous_version"`
	Status          string `json:"status"`
	ReleaseDir      string `json:"release_dir"`
}

// depView mirrors the deployment object of the management API.
type depView struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	PackageID string        `json:"package_id"`
	Runtime   string        `json:"runtime"`
	Nodes     []depNodeView `json:"nodes"`
}

// depCreate creates a deployment targeting the env's single node.
func depCreate(t *testing.T, e *taskEnv, name, pkgID, runtime string, values map[string]any) depView {
	t.Helper()
	body := map[string]any{
		"name":       name,
		"package_id": pkgID,
		"runtime":    runtime,
		"targets":    map[string]any{"nodes": []string{e.nodeID}},
	}
	if values != nil {
		body["values"] = values
	}
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/deployments", e.csrf, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create deployment: %s", raw)
	var view depView
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	require.NotEmpty(t, view.ID)
	require.Empty(t, view.Nodes, "a fresh deployment has no node state yet")
	return view
}

// depGet reads one deployment with its node state.
func depGet(t *testing.T, e *taskEnv, id string) depView {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+id, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get deployment: %s", raw)
	var view depView
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	return view
}

// depWaitNode polls the deployment until its single node reaches the
// wanted status AND current version. Matching the version too avoids
// catching the previous running state in the window between the 202
// answer and the async rollout marking the node deploying.
func depWaitNode(t *testing.T, e *taskEnv, id, status, version string, timeout time.Duration) depView {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		view := depGet(t, e, id)
		if len(view.Nodes) == 1 && view.Nodes[0].Status == status && view.Nodes[0].CurrentVersion == version {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("deployment %s node never reached status %q version %q; last state: %+v", id, status, version, view.Nodes)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// depPost posts one deployment action (deploy/upgrade/rollback) and
// requires the wanted HTTP status, returning the raw body.
func depPost(t *testing.T, e *taskEnv, id, action string, body any, wantCode int) string {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/deployments/"+id+"/"+action, e.csrf, body)
	require.Equal(t, wantCode, resp.StatusCode, "%s: %s", action, raw)
	return raw
}

// depPlanView mirrors the deployment preview response.
type depPlanView struct {
	Steps []struct {
		ID     string          `json:"id"`
		Module string          `json:"module"`
		Args   json.RawMessage `json:"args"`
	} `json:"steps"`
	Files []struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		Mode    string `json:"mode"`
	} `json:"files"`
	Changes   []string          `json:"changes"`
	Preflight []json.RawMessage `json:"preflight"`
}

// depPreview fetches the deployment preview of one package.
func depPreview(t *testing.T, e *taskEnv, depID, pkgID string) depPlanView {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+depID+"/preview?package_id="+pkgID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "preview: %s", raw)
	var plan depPlanView
	require.NoError(t, json.Unmarshal([]byte(raw), &plan))
	return plan
}

// depInstanceTasks lists the env node's tasks belonging to one
// deployment instance (the task instance is the deployment name).
func depInstanceTasks(t *testing.T, e *taskEnv, instance string) []e2eTask {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks?node_id="+e.nodeID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list tasks: %s", raw)
	var parsed struct {
		Tasks []e2eTask `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	var out []e2eTask
	for _, task := range parsed.Tasks {
		if task.Instance == instance {
			out = append(out, task)
		}
	}
	return out
}

// requireDepTaskEvents asserts the task's event stream is complete and
// ordered, starting with task_started and ending with the terminal event
// matching the task status.
func requireDepTaskEvents(t *testing.T, e *taskEnv, task e2eTask) {
	t.Helper()
	got, events := taskGet(t, e, task.ID)
	require.Equal(t, task.Status, got.Status)
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	terminal := map[string]string{
		"succeeded": "task_succeeded",
		"failed":    "task_failed",
		"cancelled": "task_cancelled",
	}[task.Status]
	require.Equal(t, terminal, events[len(events)-1].Type, "task %s terminal event", task.ID)
}

// requireSymlink asserts link is a symlink pointing exactly at target.
func requireSymlink(t *testing.T, link, target string) {
	t.Helper()
	got, err := os.Readlink(link)
	require.NoError(t, err, "read symlink %s", link)
	require.Equal(t, target, got, "symlink %s", link)
}

// requireSharedMarker asserts the shared-directory marker survived a
// version switch: rollbacks only move the current symlink, shared/ data
// outside the package's declared files must stay untouched.
func requireSharedMarker(t *testing.T, path string) {
	t.Helper()
	blob, err := os.ReadFile(path)
	require.NoError(t, err, "shared marker must survive version switches")
	require.Equal(t, "shared-payload", string(blob))
}

// TestDeploymentPreview verifies the deployment preview on every
// platform: rendered files and step sequence, the first-deploy / upgrade
// / config-only change lists and the zero-side-effect guarantee. The
// node's current version (which the change list compares against) is
// seeded directly in the store for the upgrade/config-only branches —
// a real deploy needs Linux, and the e2e suite already reads the live
// store elsewhere (restore/admin tests).
func TestDeploymentPreview(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	v1 := importDepSystemdPackage(t, serverDir, "1.0.0", "true", "switch")
	v2 := importDepSystemdPackage(t, serverDir, "2.0.0", "true", "switch")
	dep := depCreate(t, e, "e2e-deploy-preview", v1, "systemd", map[string]any{"log_level": "debug"})

	// First-deploy preview: full step sequence and rendered files.
	plan := depPreview(t, e, dep.ID, v1)
	require.NotEmpty(t, plan.Steps)
	modules := make(map[string]bool)
	for _, s := range plan.Steps {
		modules[s.Module] = true
	}
	for _, m := range []string{"artifact.fetch", "file.extract", "file.write", "release.switch", "systemd.install", "systemd.start", "health.wait"} {
		require.True(t, modules[m], "preview must contain the %s step", m)
	}
	var configFound, unitFound bool
	for _, f := range plan.Files {
		require.NotContains(t, f.Content, "{{", "rendered file must not contain template syntax")
		switch {
		case strings.HasSuffix(f.Path, "shared/config.json"):
			configFound = true
			require.Contains(t, f.Content, `"debug"`, "values must be rendered into the config")
		case strings.HasSuffix(f.Path, "opsx-e2e-deploy.service"):
			unitFound = true
			// scope:node → the instance directory is the package name;
			// the unit references the current symlink, not a release.
			require.Contains(t, f.Content, "ExecStart=/opt/opsx/apps/e2e-deploy/current/bin/app")
		}
	}
	require.True(t, configFound, "preview must include the rendered shared/config.json")
	require.True(t, unitFound, "preview must include the generated unit file")
	require.Contains(t, plan.Changes, "首次部署 1.0.0")
	for _, f := range plan.Files {
		require.Contains(t, plan.Changes, "新文件/变更文件: "+f.Path)
	}

	// Preview has zero side effects: no task was created.
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var tasks struct {
		Tasks []e2eTask `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &tasks))
	require.Empty(t, tasks.Tasks, "preview must not create tasks")

	// Error branches: missing package_id → 400, unknown package → 404.
	resp, _ = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+dep.ID+"/preview", "", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+dep.ID+"/preview?package_id=no-such-pkg", "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Seed the node's current version so the cross-version and
	// same-version preview branches can be exercised without a deploy.
	st, err := store.Open(context.Background(), filepath.Join(serverDir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID:   dep.ID,
		NodeID:         e.nodeID,
		Status:         store.DeploymentNodeStatusRunning,
		CurrentVersion: "1.0.0",
		ReleaseDir:     "/opt/opsx/apps/e2e-deploy/releases/1.0.0-1",
		UpdatedAt:      time.Now(),
	}))
	require.NoError(t, st.Close())

	// Cross-version preview: an upgrade listing every rendered file.
	plan = depPreview(t, e, dep.ID, v2)
	require.Contains(t, plan.Changes, "升级到 2.0.0")
	modules = make(map[string]bool)
	for _, s := range plan.Steps {
		modules[s.Module] = true
	}
	require.True(t, modules["artifact.fetch"], "upgrade preview keeps artifact delivery")

	// Same-version preview: config-only, artifact delivery steps skipped.
	plan = depPreview(t, e, dep.ID, v1)
	require.Contains(t, plan.Changes, "仅配置变更（版本 1.0.0 不变）")
	modules = make(map[string]bool)
	for _, s := range plan.Steps {
		modules[s.Module] = true
	}
	require.False(t, modules["artifact.fetch"], "config-only preview skips artifact.fetch")
	require.False(t, modules["file.extract"], "config-only preview skips file.extract")
	require.True(t, modules["file.write"], "config-only preview keeps file rendering")
	require.True(t, modules["release.switch"], "config-only preview keeps the release switch")

	// Compose preview (cross-platform: steps are projected, docker never
	// runs): image import + compose up steps and the new-image change.
	composePkg := importDepComposePackage(t, serverDir, []byte("stub-image-tar"))
	cdep := depCreate(t, e, "e2e-compose-preview", composePkg, "compose", nil)
	cplan := depPreview(t, e, cdep.ID, composePkg)
	cmodules := make(map[string]bool)
	for _, s := range cplan.Steps {
		cmodules[s.Module] = true
	}
	for _, m := range []string{"artifact.fetch", "docker.load", "file.write", "release.switch", "compose.up", "health.wait"} {
		require.True(t, cmodules[m], "compose preview must contain the %s step", m)
	}
	require.Contains(t, cplan.Changes, "首次部署 1.0.0")
	require.Contains(t, cplan.Changes, "新镜像: e2e-stub:latest")
	var composeFound bool
	for _, f := range cplan.Files {
		require.NotContains(t, f.Content, "{{")
		if strings.HasSuffix(f.Path, "docker-compose.yml") {
			composeFound = true
			require.Contains(t, f.Content, "e2e-stub:latest")
		}
	}
	require.True(t, composeFound, "compose preview must include the rendered compose file")
}

// TestSystemdDeployUpgradeRollback runs the real deployment chain on
// Linux through a manage-mode agent: v1 deploy → running/current=v1 →
// v2 upgrade → current=v2/previous=v1 → v3 upgrade with a failing
// readiness probe → automatic switch rollback to v1 (rolled_back) →
// manual rollback error branch (no previous) → manual rollback success
// branch after re-upgrading. As an unprivileged user (the usual WSL
// case) the rollout fails at the filesystem/systemd permission boundary
// and the node settles failed with a complete task event stream.
func TestSystemdDeployUpgradeRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real systemd deployment requires Linux")
	}
	e, serverDir := startPackageEnv(t)
	v1 := importDepSystemdPackage(t, serverDir, "1.0.0", "true", "switch")
	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	dep := depCreate(t, e, "e2e-deploy", v1, "systemd", map[string]any{"log_level": "debug"})

	const (
		base     = "/opt/opsx/apps/e2e-deploy"
		current  = base + "/current"
		relV1    = base + "/releases/1.0.0-1"
		relV2    = base + "/releases/2.0.0-1"
		relV3    = base + "/releases/3.0.0-1"
		unitFile = "/etc/systemd/system/opsx-e2e-deploy.service"
	)

	if os.Geteuid() != 0 {
		// Unprivileged: the chain fails at the permission boundary; the
		// node settles failed and rollback has no previous version.
		depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
		view := depWaitNode(t, e, dep.ID, "failed", "", 60*time.Second)
		require.Equal(t, relV1, view.Nodes[0].ReleaseDir, "failed deploy records the attempted release")
		tasks := depInstanceTasks(t, e, "e2e-deploy")
		require.Len(t, tasks, 1)
		requireDepTaskEvents(t, e, tasks[0])
		depPost(t, e, dep.ID, "rollback", nil, http.StatusConflict)
		return
	}

	// Root: clean up the installed unit and instance directory so
	// repeated runs (-count=N) start from a pristine node.
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "disable", "--now", "opsx-e2e-deploy.service").Run()
		_ = os.Remove(unitFile)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = os.RemoveAll(base)
	})

	// 1. Initial deploy → running on v1; the current symlink is created
	// on first install and the unit references it.
	raw := depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	require.Contains(t, raw, "deploying")
	view := depWaitNode(t, e, dep.ID, "running", "1.0.0", 60*time.Second)
	require.Equal(t, v1, view.PackageID)
	require.Equal(t, relV1, view.Nodes[0].ReleaseDir)
	require.Empty(t, view.Nodes[0].PreviousVersion)
	requireSymlink(t, current, relV1)
	cfg, err := os.ReadFile(filepath.Join(base, "shared", "config.json"))
	require.NoError(t, err)
	require.Contains(t, string(cfg), `"debug"`, "values must be rendered into the shared config")
	unit, err := os.ReadFile(unitFile)
	require.NoError(t, err, "unit file must be installed")
	require.Contains(t, string(unit), "ExecStart="+current+"/bin/app")
	// A marker outside the package's declared files: upgrades and
	// rollbacks must never touch it (shared data survives switches).
	marker := filepath.Join(base, "shared", "marker.txt")
	require.NoError(t, os.WriteFile(marker, []byte("shared-payload"), 0o644))

	// 2. Upgrade to v2 → current=v2, previous=v1, deployment rebound.
	v2 := importDepSystemdPackage(t, serverDir, "2.0.0", "true", "switch")
	depPost(t, e, dep.ID, "upgrade", map[string]any{"package_id": v2}, http.StatusAccepted)
	view = depWaitNode(t, e, dep.ID, "running", "2.0.0", 60*time.Second)
	require.Equal(t, v2, view.PackageID)
	require.Equal(t, relV2, view.Nodes[0].ReleaseDir)
	require.Equal(t, "1.0.0", view.Nodes[0].PreviousVersion)
	requireSymlink(t, current, relV2)
	requireSharedMarker(t, marker)

	// 3. Upgrade to v3 whose readiness always fails → automatic switch
	// rollback: current back to v1, status rolled_back, previous cleared.
	v3 := importDepSystemdPackage(t, serverDir, "3.0.0", "false", "switch")
	depPost(t, e, dep.ID, "upgrade", map[string]any{"package_id": v3}, http.StatusAccepted)
	view = depWaitNode(t, e, dep.ID, "rolled_back", "1.0.0", 60*time.Second)
	require.Equal(t, v2, view.PackageID, "a failed upgrade must not rebind the deployment package")
	require.Equal(t, relV1, view.Nodes[0].ReleaseDir)
	require.Empty(t, view.Nodes[0].PreviousVersion, "auto rollback clears the previous fields")
	requireSymlink(t, current, relV1)
	requireSharedMarker(t, marker)
	_, err = os.Stat(relV3)
	require.NoError(t, err, "the v3 release must have been materialized before the health failure")

	// 4. Manual rollback with no previous version → 409.
	depPost(t, e, dep.ID, "rollback", nil, http.StatusConflict)

	// 5. Manual rollback success branch: re-upgrade to v2, then roll back
	// manually → rolled_back on v1 with the previous fields cleared.
	depPost(t, e, dep.ID, "upgrade", map[string]any{"package_id": v2}, http.StatusAccepted)
	depWaitNode(t, e, dep.ID, "running", "2.0.0", 60*time.Second)
	raw = depPost(t, e, dep.ID, "rollback", nil, http.StatusAccepted)
	require.Contains(t, raw, "rolling_back")
	view = depWaitNode(t, e, dep.ID, "rolled_back", "1.0.0", 60*time.Second)
	require.Equal(t, relV1, view.Nodes[0].ReleaseDir)
	require.Empty(t, view.Nodes[0].PreviousVersion)
	requireSymlink(t, current, relV1)
	requireSharedMarker(t, marker)

	// 6. Every task of the instance carries a complete event stream; the
	// failed v3 upgrade failed at the health.wait step.
	tasks := depInstanceTasks(t, e, "e2e-deploy")
	require.Len(t, tasks, 6, "deploy + upgrade v2 + upgrade v3 + auto rollback + re-upgrade v2 + manual rollback")
	var failedSeen bool
	for _, task := range tasks {
		requireDepTaskEvents(t, e, task)
		if task.Status != "failed" {
			continue
		}
		failedSeen = true
		_, events := taskGet(t, e, task.ID)
		var healthFailed bool
		for _, ev := range events {
			if ev.StepID == "health.wait" && ev.Type == "step_failed" {
				healthFailed = true
			}
		}
		require.True(t, healthFailed, "the v3 upgrade must fail at the health.wait step")
	}
	require.True(t, failedSeen, "the v3 upgrade task must be failed")
}

// buildStubImageTar constructs a minimal docker-save-format image tar
// offline (no docker save, no pull): one layer carrying the static e2e
// test binary as /stub, a config whose rootfs.diff_ids matches the
// layer's sha256 and a manifest tagging it e2e-stub:latest. The compose
// service runs "/stub -test.run=^$", which exits 0 without running any
// test, so the container starts cleanly on a scratch-like layer. The
// test is skipped when the test binary is dynamically linked (it could
// not execute without a base distribution).
func buildStubImageTar(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	f, err := elf.Open(exe)
	require.NoError(t, err)
	var dynamic bool
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			dynamic = true
		}
	}
	require.NoError(t, f.Close())
	if dynamic {
		t.Skip("e2e test binary is dynamically linked; cannot build a self-contained stub image")
	}
	bin, err := os.ReadFile(exe)
	require.NoError(t, err)

	// layer.tar: the single executable file.
	var layerBuf bytes.Buffer
	ltw := tar.NewWriter(&layerBuf)
	require.NoError(t, ltw.WriteHeader(&tar.Header{Name: "stub", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg}))
	_, err = ltw.Write(bin)
	require.NoError(t, err)
	require.NoError(t, ltw.Close())
	layer := layerBuf.Bytes()
	sum := sha256.Sum256(layer)
	diffID := "sha256:" + hex.EncodeToString(sum[:])

	config, err := json.Marshal(map[string]any{
		"architecture": runtime.GOARCH,
		"os":           "linux",
		"config":       map[string]any{},
		"rootfs":       map[string]any{"type": "layers", "diff_ids": []string{diffID}},
	})
	require.NoError(t, err)
	manifest, err := json.Marshal([]map[string]any{{
		"Config":   "config.json",
		"RepoTags": []string{"e2e-stub:latest"},
		"Layers":   []string{"layer.tar"},
	}})
	require.NoError(t, err)
	return pkgMakeTar(t, map[string][]byte{
		"manifest.json": manifest,
		"config.json":   config,
		"layer.tar":     layer,
	})
}

// TestComposeDeploy runs the compose deployment chain on Linux against a
// real docker daemon: an offline-built image tar is imported with the
// package, deployed through docker load + compose up (never a pull) and
// the node settles running. Without docker (the Windows development
// machine, or a daemon-less host) the test skips. As an unprivileged
// user the rollout fails at the /opt/opsx/apps permission boundary
// before any docker step, mirroring the systemd test's branch.
func TestComposeDeploy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real compose deployment requires Linux")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer probeCancel()
	if err := exec.CommandContext(probeCtx, "docker", "info").Run(); err != nil {
		t.Skip("docker daemon is not reachable")
	}
	if err := exec.CommandContext(probeCtx, "docker", "compose", "version").Run(); err != nil {
		t.Skip("docker compose plugin is not available")
	}
	imageTar := buildStubImageTar(t)

	e, serverDir := startPackageEnv(t)
	pkgID := importDepComposePackage(t, serverDir, imageTar)
	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	dep := depCreate(t, e, "e2e-compose", pkgID, "compose", nil)

	const (
		base    = "/opt/opsx/apps/e2e-compose"
		current = base + "/current"
		relV1   = base + "/releases/1.0.0-1"
	)

	if os.Geteuid() != 0 {
		depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
		view := depWaitNode(t, e, dep.ID, "failed", "", 60*time.Second)
		require.Equal(t, relV1, view.Nodes[0].ReleaseDir)
		tasks := depInstanceTasks(t, e, "e2e-compose")
		require.Len(t, tasks, 1)
		requireDepTaskEvents(t, e, tasks[0])
		return
	}

	// Root: tear the project down and remove the test residue afterwards.
	t.Cleanup(func() {
		_ = exec.Command("docker", "compose", "-p", "e2e-compose", "-f", filepath.Join(relV1, "docker-compose.yml"), "down", "--remove-orphans").Run()
		_ = exec.Command("docker", "rmi", "e2e-stub:latest").Run()
		_ = os.RemoveAll(base)
	})

	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	view := depWaitNode(t, e, dep.ID, "running", "1.0.0", 120*time.Second)
	require.Equal(t, relV1, view.Nodes[0].ReleaseDir)
	requireSymlink(t, current, relV1)
	composeBlob, err := os.ReadFile(filepath.Join(relV1, "docker-compose.yml"))
	require.NoError(t, err)
	require.Contains(t, string(composeBlob), "e2e-stub:latest")

	// The image was imported from the artifact (docker load, no pull)...
	out, err := exec.Command("docker", "image", "inspect", "e2e-stub:latest").CombinedOutput()
	require.NoError(t, err, "docker load must have imported the stub image: %s", out)
	// ...and compose up created the project's container.
	out, err = exec.Command("docker", "ps", "-a", "--filter", "label=com.docker.compose.project=e2e-compose", "--format", "{{.Names}}").CombinedOutput()
	require.NoError(t, err, "docker ps: %s", out)
	require.Contains(t, string(out), "stub", "compose up must have created the stub container")

	// The deploy task succeeded with a complete event stream including
	// the docker.load and compose.up steps.
	tasks := depInstanceTasks(t, e, "e2e-compose")
	require.Len(t, tasks, 1)
	requireDepTaskEvents(t, e, tasks[0])
	_, events := taskGet(t, e, tasks[0].ID)
	succeeded := make(map[string]bool)
	for _, ev := range events {
		if ev.Type == "step_succeeded" {
			succeeded[ev.StepID] = true
		}
	}
	require.True(t, succeeded["docker.load:image.tar"], "docker.load step must have succeeded")
	require.True(t, succeeded["compose.up"], "compose.up step must have succeeded")
}
