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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
)

// deploySystemdManifest is a minimal systemd-runtime package used by the
// deploy e2e tests. windows/amd64 is listed so the preview path can be
// exercised on Windows development machines; the Linux deploy test runs
// the real installation chain.
func deploySystemdManifest() []byte {
	return []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: e2e-systemd
  version: 1.0.0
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
      name: opsx-e2e-app
      exec: "{{ .Instance.Release }}/bin/app"
      restart: on-failure
health:
  readiness:
    exec:
      command: ["true"]
    period: 1s
    timeout: 10s
    failures: 3
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`)
}

// buildDeployPkgArchive builds the signed-package content (manifest,
// lock, one template) for the deploy tests.
func buildDeployPkgArchive(t *testing.T, entries map[string]pkgformat.LockEntry) []byte {
	t.Helper()
	lock, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	files := map[string][]byte{
		"package.yaml":               deploySystemdManifest(),
		"artifacts.lock":             lock,
		"templates/config.json.tmpl": []byte("{\"log_level\":\"{{ .Params.log_level }}\"}\n"),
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

// deployArtifact builds the app.tgz artifact: a tar.gz holding a stub
// "app" file, so file.extract has something to unpack.
func deployArtifact(t *testing.T) []byte {
	t.Helper()
	stub := []byte("#!/bin/sh\nexit 0\n")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "app", Mode: 0o755, Size: int64(len(stub)), Typeflag: tar.TypeReg}))
	_, err := tw.Write(stub)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// importDeployPackage signs and imports the e2e-systemd bundle through
// the CLI and returns the package ID, artifact sha256 and artifact bytes.
func importDeployPackage(t *testing.T, serverDir string) (string, string, []byte) {
	t.Helper()
	_, priv := addPkgTrustedKey(t, serverDir)
	content := deployArtifact(t)
	sha := pkgSumHex(content)
	entries := map[string]pkgformat.LockEntry{
		"app.tgz": {SHA256: sha, Size: int64(len(content)), Arch: "amd64"},
	}
	archive := buildDeployPkgArchive(t, entries)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	files := map[string][]byte{
		"bundle.yaml":                   []byte("metadata:\n  name: e2e-deploy-bundle\n  version: \"2026.11\"\n"),
		"packages/e2e-systemd.opsx":     archive,
		"packages/e2e-systemd.opsx.sig": sig,
		"artifacts/" + sha:              content,
	}
	bundle := pkgMakeBundleTar(t, files, priv)
	path := writePkgBundleFile(t, bundle)
	var out bytes.Buffer
	require.NoError(t, runServerCLI(t, &out, "pkg", "import-bundle", path, "--data-dir", serverDir))
	return "e2e-systemd-1.0.0-1", sha, content
}

// TestDeployPreviewEndToEnd imports a systemd package and verifies the
// preview endpoint renders steps and files without creating any task.
// Runs on every platform (the package lists windows/amd64 for this).
func TestDeployPreviewEndToEnd(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	pkgID, _, _ := importDeployPackage(t, serverDir)

	resp, body := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/packages/deploy/preview", e.csrf,
		map[string]any{"package_id": pkgID, "node_id": e.nodeID, "params": map[string]any{"log_level": "debug"}})
	require.Equal(t, http.StatusOK, resp.StatusCode, "preview: %s", body)
	var preview struct {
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
		Preflight []json.RawMessage `json:"preflight"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &preview))
	require.NotEmpty(t, preview.Steps, "preview must contain the install steps")
	require.NotEmpty(t, preview.Files, "preview must contain rendered files")

	var configFound bool
	for _, f := range preview.Files {
		require.NotContains(t, f.Content, "{{", "rendered file must not contain template syntax")
		if strings.HasSuffix(f.Path, "shared/config.json") {
			configFound = true
			require.Contains(t, f.Content, `"debug"`, "params must be rendered into the config")
		}
	}
	require.True(t, configFound, "preview must include the rendered shared/config.json")

	// Preview has zero side effects: no task was created.
	resp, body = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var tasks struct {
		Tasks []e2eTask `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tasks))
	require.Empty(t, tasks.Tasks, "preview must not create tasks")
}

// TestDeployEndToEnd runs the real deployment chain on Linux. As root
// the task succeeds and the unit file is installed; as an unprivileged
// user (the usual WSL case) the chain runs until the filesystem/
// systemd permission boundary and fails with a complete event stream.
func TestDeployEndToEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real systemd deployment requires Linux")
	}
	e, serverDir := startPackageEnv(t)
	pkgID, _, _ := importDeployPackage(t, serverDir)
	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))

	resp, body := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/packages/deploy", e.csrf,
		map[string]any{"package_id": pkgID, "node_ids": []string{e.nodeID}})
	require.Equal(t, http.StatusOK, resp.StatusCode, "deploy: %s", body)
	var deployResp struct {
		Tasks []struct {
			NodeID string `json:"node_id"`
			TaskID string `json:"task_id"`
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &deployResp))
	require.Len(t, deployResp.Tasks, 1)
	require.Equal(t, e.nodeID, deployResp.Tasks[0].NodeID)
	require.Empty(t, deployResp.Tasks[0].Error, "deploy target must be accepted")
	require.NotEmpty(t, deployResp.Tasks[0].TaskID)

	if os.Geteuid() == 0 {
		task, events := taskWaitStatus(t, e, deployResp.Tasks[0].TaskID, "succeeded", 30*time.Second)
		require.Equal(t, "e2e-systemd", task.Instance)
		requireSeqUnbroken(t, events)
		_, err := os.Stat("/etc/systemd/system/opsx-e2e-app.service")
		require.NoError(t, err, "unit file must be installed")
		return
	}
	// Unprivileged: the chain fails at the permission boundary with a
	// complete, ordered event stream.
	_, events := taskWaitStatus(t, e, deployResp.Tasks[0].TaskID, "failed", 30*time.Second)
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_failed", events[len(events)-1].Type)
}

// TestSSELogsEndToEnd verifies the SSE endpoint's authentication and
// offline behavior on every platform; on Linux it additionally opens a
// real journald stream through a running agent.
func TestSSELogsEndToEnd(t *testing.T) {
	e := startTaskEnv(t)
	logsURL := e.base + "/api/v1/nodes/" + e.nodeID + "/logs?source=journald&unit=opsx-e2e-test&tail=5"

	// Without a session the endpoint demands authentication.
	anon := initFlowClient(t)
	resp, body := getBody(t, anon, logsURL)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "anon logs: %s", body)

	// The agent joined but is not running: no live session → 503.
	resp, body = getBody(t, e.client, logsURL)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "offline logs: %s", body)

	if runtime.GOOS != "linux" {
		return
	}
	// With a running agent the stream opens (the test unit does not
	// exist, so journalctl yields no lines; a missing journalctl binary
	// surfaces as an SSE error event — both prove the stream plumbing).
	e.runAgent(t, t.TempDir(), nil)
	resp, err := e.client.Get(logsURL)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "text/event-stream")
	// Give the stream a moment then disconnect; the handler must return
	// (leak-free) when the client goes away.
	time.Sleep(300 * time.Millisecond)
}

// TestCLITaskRunEndToEnd exercises the M2-P4 CLI commands against a
// live control plane: login (session file) → task run (file.write) →
// succeeded → task cancel of a long health.wait task → cancelled.
func TestCLITaskRunEndToEnd(t *testing.T) {
	e := startTaskEnv(t)
	workDir := t.TempDir()
	e.runAgent(t, workDir, nil)

	// Fetch the site CA for the CLI's --ca-file.
	resp, err := e.client.Get(e.base + "/api/v1/agent/ca")
	require.NoError(t, err)
	caPEM, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))

	t.Setenv("OPSX_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))
	t.Setenv("OPSX_PASSWORD", testAdminPassword)
	var loginOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &loginOut, "login",
		"--server", e.base, "--username", "admin", "--ca-file", caFile))
	require.Contains(t, loginOut.String(), "登录成功")

	// task run with a file.write step.
	dest := filepath.Join(workDir, "cli-written.txt")
	steps := []e2eTaskStep{fileWriteStep("s1", "cli-k1", dest, "hello-from-cli")}
	specBlob, err := json.Marshal(steps)
	require.NoError(t, err)
	specFile := filepath.Join(t.TempDir(), "steps.json")
	require.NoError(t, os.WriteFile(specFile, specBlob, 0o600))

	var runOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &runOut, "task", "run",
		"--node", e.nodeID, "--spec", specFile, "--ca-file", caFile))
	out := runOut.String()
	require.Contains(t, out, "任务已创建")
	taskID := strings.TrimSpace(strings.SplitN(strings.SplitN(out, "任务已创建：", 2)[1], "（", 2)[0])
	require.NotEmpty(t, taskID)

	taskWaitStatus(t, e, taskID, "succeeded", 10*time.Second)
	content, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, "hello-from-cli", string(content))

	// Cancel a long-running health.wait task through the CLI.
	longTask := taskCreate(t, e, "cli-cancel", []e2eTaskStep{{
		ID:             "wait",
		IdempotencyKey: "cli-wait",
		Module:         "health.wait",
		Args: map[string]any{
			"type": "tcp", "addr": "127.0.0.1:1",
			"period": "1s", "timeout": "60s", "failures": 100,
		},
	}})
	taskWaitStatus(t, e, longTask.ID, "running", 10*time.Second)
	var cancelOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &cancelOut, "task", "cancel", longTask.ID, "--ca-file", caFile))
	require.Contains(t, cancelOut.String(), longTask.ID)
	taskWaitStatus(t, e, longTask.ID, "cancelled", 10*time.Second)
}
