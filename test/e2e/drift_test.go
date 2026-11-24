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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// driftPkgManifest is a systemd package whose shared config carries a
// secret parameter. windows/amd64 is listed so the control plane will
// build the plan on a Windows agent; release.switch still fails there,
// after file.write has already landed the config.
func driftPkgManifest(name, version string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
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
      name: opsx-%s
      exec: "{{ .Instance.Current }}/bin/app"
health:
  readiness:
    exec:
      command: ["true"]
    period: 200ms
    timeout: 5s
    failures: 1
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
    token:
      type: string
      secret: true
      default: unset-token
`, name, version, name))
}

func driftConfigPath(pkgName string) string {
	return "/opt/opsx/apps/" + pkgName + "/shared/config.json"
}

func startDriftAgent(t *testing.T) (*taskEnv, string) {
	t.Helper()
	e, serverDir := startPackageEnv(t)
	runPackageAgent(t, e, "/opt/opsx/apps", e.agentDir+"/cache")
	return e, serverDir
}

func importDriftPackage(t *testing.T, serverDir, name string) string {
	t.Helper()
	templates := map[string][]byte{
		"templates/config.json.tmpl": []byte("{\"log_level\":\"{{ .Params.log_level }}\",\"token\":\"{{ .Params.token }}\"}\n"),
	}
	return importDepPackage(t, serverDir, driftPkgManifest(name, "1.0.0"), "app.tgz", deployArtifact(t), templates)
}

func waitNodeSettled(t *testing.T, e *taskEnv, id string) depView {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last depView
	for {
		last = depGet(t, e, id)
		if len(last.Nodes) == 1 {
			switch last.Nodes[0].Status {
			case "running", "failed", "rolled_back":
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("deployment %s did not settle; last=%+v", id, last.Nodes)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitNodeIdle(t *testing.T, e *taskEnv) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks?node_id="+e.nodeID, "", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, raw)
		var parsed struct {
			Tasks []e2eTask `json:"tasks"`
		}
		require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
		busy := false
		for _, tk := range parsed.Tasks {
			if tk.Status == "pending" || tk.Status == "running" {
				busy = true
				break
			}
		}
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("node %s stayed busy: %s", e.nodeID, raw)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitFileLoses(t *testing.T, path, needle string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	var err error
	for {
		var blob []byte
		blob, err = os.ReadFile(path)
		if err == nil {
			last = string(blob)
			if !strings.Contains(last, needle) {
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("file %s still contains %q (last %q, err %v)", path, needle, last, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitFileContains(t *testing.T, path, needle string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for {
		blob, err := os.ReadFile(path)
		if err == nil {
			last = string(blob)
			if needle == "" || strings.Contains(last, needle) {
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("file %s never contained %q (last %q, err %v)", path, needle, last, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type driftAPIRecord struct {
	ID              string `json:"id"`
	Path            string `json:"path"`
	Status          string `json:"status"`
	ActualContent   string `json:"actual_content"`
	ExpectedContent string `json:"expected_content"`
}

func listDriftAPI(t *testing.T, e *taskEnv, query string) []driftAPIRecord {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/drift?"+query, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
	var body struct {
		Drift []driftAPIRecord `json:"drift"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	return body.Drift
}

func waitOpenDrift(t *testing.T, e *taskEnv, depID, path string) driftAPIRecord {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		for _, rec := range listDriftAPI(t, e, "deployment_id="+depID+"&status=open") {
			if rec.Path == path {
				return rec
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("open drift for %s never appeared", path)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func putChangeSettings(t *testing.T, e *taskEnv, settings map[string]string) {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPut, e.base+"/api/v1/settings", e.csrf,
		map[string]any{"settings": settings})
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
}

func TestDriftDetectAcceptOverwrite(t *testing.T) {
	const pkgName = "e2e-drift"
	conf := driftConfigPath(pkgName)
	t.Cleanup(func() { _ = os.RemoveAll("/opt/opsx/apps/" + pkgName) })

	e, serverDir := startDriftAgent(t)
	pkgID := importDriftPackage(t, serverDir, pkgName)
	dep := depCreate(t, e, "e2e-drift-app", pkgID, "systemd", map[string]any{
		"log_level": "info",
		"token":     "s3cr3t-value",
	})
	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	waitNodeSettled(t, e, dep.ID)
	original := waitFileContains(t, conf, "log_level", 20*time.Second)
	require.Contains(t, original, "s3cr3t-value")
	waitNodeIdle(t, e)

	manual := original + "manual-edit\n"
	require.NoError(t, os.WriteFile(conf, []byte(manual), 0o644))
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/check-now", e.csrf,
		map[string]any{"node_id": e.nodeID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	open := waitOpenDrift(t, e, dep.ID, conf)
	require.Contains(t, open.ActualContent, "manual-edit")
	require.NotContains(t, open.ActualContent, "s3cr3t-value")
	require.Contains(t, open.ActualContent, "******")

	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/"+open.ID+"/accept", e.csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, raw)
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+dep.ID+"/patches", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
	require.Contains(t, raw, conf)
	require.NotContains(t, raw, "s3cr3t-value")

	waitNodeIdle(t, e)
	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	kept := waitFileContains(t, conf, "manual-edit", 30*time.Second)
	require.NotContains(t, kept, "third-edit")
	waitNodeSettled(t, e, dep.ID)
	waitNodeIdle(t, e)

	require.NoError(t, os.WriteFile(conf, []byte(kept+"third-edit\n"), 0o644))
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/check-now", e.csrf,
		map[string]any{"node_id": e.nodeID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	again := waitOpenDrift(t, e, dep.ID, conf)
	require.Contains(t, again.ActualContent, "third-edit")

	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/"+again.ID+"/overwrite", e.csrf, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	restored := waitFileLoses(t, conf, "third-edit", 30*time.Second)
	require.Contains(t, restored, "manual-edit")
	waitNodeSettled(t, e, dep.ID)
	waitNodeIdle(t, e)

	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/drift/"+again.ID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
	var after driftAPIRecord
	require.NoError(t, json.Unmarshal([]byte(raw), &after))
	view := depGet(t, e, dep.ID)
	if len(view.Nodes) == 1 && view.Nodes[0].Status == "running" {
		require.Equal(t, "overwritten", after.Status, "a finished redeploy marks the drift overwritten")
	} else {
		// release.switch / systemd are unsupported off Linux, so Deploy
		// fails and the record must stay open. file.write still restored
		// the accepted patch before that failure.
		require.Equal(t, "open", after.Status)
	}
}

func TestDriftSkipsBusy(t *testing.T) {
	const pkgName = "e2e-driftbusy"
	t.Cleanup(func() { _ = os.RemoveAll("/opt/opsx/apps/" + pkgName) })
	e, serverDir := startDriftAgent(t)
	pkgID := importDriftPackage(t, serverDir, pkgName)
	dep := depCreate(t, e, "e2e-drift-busy", pkgID, "systemd", map[string]any{
		"log_level": "info",
		"token":     "s3cr3t-value",
	})
	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	_ = waitFileContains(t, driftConfigPath(pkgName), "log_level", 30*time.Second)
	waitNodeSettled(t, e, dep.ID)
	waitNodeIdle(t, e)

	cmd := []string{"sleep", "20"}
	if runtime.GOOS == "windows" {
		cmd = []string{"ping", "-n", "20", "127.0.0.1"}
	}
	created := taskCreate(t, e, "e2e-hold", []e2eTaskStep{{
		ID: "hold", IdempotencyKey: "hold-1", Module: "exec.command",
		Args: map[string]any{"command": cmd}, TimeoutSeconds: 30,
	}})
	require.Eventually(t, func() bool {
		got, _ := taskGet(t, e, created.ID)
		return got.Status == "running"
	}, 10*time.Second, 100*time.Millisecond)

	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/check-now", e.csrf,
		map[string]any{"node_id": e.nodeID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	time.Sleep(500 * time.Millisecond)
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks?node_id="+e.nodeID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
	require.NotContains(t, raw, `"instance":"drift-`)
	_, _ = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/tasks/"+created.ID+"/cancel", e.csrf, nil)
}

func TestChangeWindowFreeze(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	pkgID := importDriftPackage(t, serverDir, "e2e-driftwin")
	dep := depCreate(t, e, "e2e-drift-win", pkgID, "systemd", map[string]any{
		"log_level": "info",
		"token":     "s3cr3t-value",
	})

	now := time.Now()
	startH := (now.Hour() + 3) % 24
	endH := (startH + 1) % 24
	putChangeSettings(t, e, map[string]string{
		"change_window": fmt.Sprintf(`{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"%02d:00","end":"%02d:00"}`, startH, endH),
		"change_freeze": `{"frozen":false,"reason":""}`,
	})
	depPost(t, e, dep.ID, "deploy", nil, http.StatusForbidden)
	raw := depPost(t, e, dep.ID, "deploy?override=true", nil, http.StatusAccepted)
	require.Contains(t, raw, "deploying")

	logs := fetchDriftAudit(t, e)
	var overrideOK bool
	for _, entry := range logs {
		if entry.Action == "change.override" && entry.Result == "success" && entry.TargetID == dep.ID {
			overrideOK = true
		}
	}
	require.True(t, overrideOK, "missing change.override audit: %+v", logs)

	// 22:00–06:00 crosses midnight. The end minute is exclusive.
	putChangeSettings(t, e, map[string]string{
		"change_window": `{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`,
	})
	hour := time.Now().Hour()
	inside := hour >= 22 || hour < 6
	want := http.StatusForbidden
	if inside {
		want = http.StatusAccepted
	}
	depPost(t, e, dep.ID, "deploy", nil, want)

	putChangeSettings(t, e, map[string]string{
		"change_freeze": `{"frozen":true,"reason":"维护冻结"}`,
	})
	raw = depPost(t, e, dep.ID, "deploy?override=true", nil, http.StatusForbidden)
	require.Contains(t, raw, "维护冻结")
}

func TestDriftMasksSecrets(t *testing.T) {
	const pkgName = "e2e-driftsec"
	conf := driftConfigPath(pkgName)
	t.Cleanup(func() { _ = os.RemoveAll("/opt/opsx/apps/" + pkgName) })
	e, serverDir := startDriftAgent(t)
	pkgID := importDriftPackage(t, serverDir, pkgName)
	dep := depCreate(t, e, "e2e-drift-sec", pkgID, "systemd", map[string]any{
		"log_level": "info",
		"token":     "s3cr3t-value",
	})
	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	body := waitFileContains(t, conf, "s3cr3t-value", 30*time.Second)
	waitNodeSettled(t, e, dep.ID)
	waitNodeIdle(t, e)
	require.NoError(t, os.WriteFile(conf, []byte(body+"leaked\n"), 0o644))
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/drift/check-now", e.csrf,
		map[string]any{"node_id": e.nodeID})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	rec := waitOpenDrift(t, e, dep.ID, conf)
	require.NotContains(t, rec.ActualContent, "s3cr3t-value")
	require.Contains(t, rec.ActualContent, "******")
	require.Contains(t, rec.ActualContent, "leaked")
}

func fetchDriftAudit(t *testing.T, e *taskEnv) []adminAuditEntry {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/audit/logs?limit=100", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, raw)
	var body struct {
		Logs []adminAuditEntry `json:"logs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	return body.Logs
}
