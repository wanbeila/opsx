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

// End-to-end site-secret and binding flow (M3-P2): a signed consumer
// package (requires db / uses cg / secret params) imported through the
// CLI → external service registered against a reachable TCP stub →
// config group saved → Deployment created with a bind → deploy renders
// the real dependency outputs, config group values and injected secrets
// into the file.write payload → redeploy/upgrade reuse the site secrets
// → rotate:dual keeps the previous value until clear-previous → config
// group apply redeploys only the affected instances. Secret plaintexts
// never surface in the deployment API, previews, task event messages or
// audit logs (they travel only in the dispatched task spec, over mTLS).
//
// Platform matrix (mirrors deployment_test.go): on Linux as root the
// rollout settles running and the rendered file is asserted on disk; as
// an unprivileged user it fails at the /opt/opsx/apps permission
// boundary; on Windows it fails at release.switch (systemd/release
// modules are Linux-only) after the rendered files were written. The
// rendered-content assertions read the task spec, so they hold on every
// platform. TestExternalPGRegister additionally needs a real docker
// daemon and a locally present postgres:16-alpine image (never pulled).
//
// Templates guard .Deps/.Config/secret .Params references with hasKey:
// import-time validation renders against an empty binding context with
// missingkey=error, while deploy/preview render the fully resolved
// context (internal/deployment/resolve.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// sbSecretsManifest renders the consumer package of the secrets/binding
// tests: one extracted stub artifact, one shared config template, a
// postgres dependency (version-constrained), the cg config group and
// three secret params — an immutable site-scoped random32, a site-scoped
// rotate:dual hex64 and a write-only user-provided token. healthCmd
// decides the readiness probe outcome; windows/amd64 is listed so the
// dispatch path runs on Windows development machines too.
func sbSecretsManifest(version, healthCmd string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: e2e-secrets
  version: %s
  revision: 1
platforms:
  - linux/amd64
  - linux/arm64
  - linux/loong64
  - windows/amd64
scope: instance
requires:
  db: { provides: postgres, version: ">=15" }
uses: [cg]
runtimes:
  systemd:
    artifacts:
      - src: app.tgz
        dest: bin/
        extract: true
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      name: opsx-e2e-secrets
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
  rollback: switch
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
    site_secret:
      type: string
      secret: true
      scope: site
      siteKey: e2e-site-secret
      generate: random32
      immutable: true
    dual_key:
      type: string
      secret: true
      scope: site
      siteKey: e2e-dual-key
      generate: hex64
      rotate: dual
    api_token:
      type: string
      secret: true
`, version, healthCmd))
}

// sbSecretsTemplate renders every binding source into one config file:
// the bound dependency outputs (host/port/database plus the decrypted
// secretRef password), the config group value, the node IP and the three
// secret params. The rotate:dual previous branch renders <none> while no
// previous value is kept. hasKey guards keep the template renderable
// against the empty import-validation context.
func sbSecretsTemplate() []byte {
	return []byte(`log_level={{ .Params.log_level }}
node_ip={{ .Node.IP }}
db={{ if hasKey .Deps "db" }}{{ .Deps.db.host }}:{{ .Deps.db.port }}/{{ .Deps.db.database }} pw={{ .Deps.db.password }}{{ else }}<unbound>{{ end }}
feature={{ if hasKey .Config "cg" }}{{ .Config.cg.feature_flag }}{{ else }}<none>{{ end }}
site_secret={{ if hasKey .Params "site_secret" }}{{ .Params.site_secret }}{{ else }}<pending>{{ end }}
api_token={{ if hasKey .Params "api_token" }}{{ .Params.api_token }}{{ else }}<pending>{{ end }}
dual_current={{ if hasKey .Params "dual_key" }}{{ .Params.dual_key.current }}{{ else }}<pending>{{ end }}
dual_previous={{ if hasKey .Params "dual_key" }}{{ if .Params.dual_key.previous }}{{ .Params.dual_key.previous }}{{ else }}<none>{{ end }}{{ else }}<pending>{{ end }}
`)
}

// sbSimpleManifest renders a minimal systemd consumer used by the config
// group apply test: the cg variant references the group via uses, the
// bare variant (uses "") does not and must stay untouched by an apply.
func sbSimpleManifest(name, version, uses string) []byte {
	usesLine := ""
	if uses != "" {
		usesLine = "uses: " + uses + "\n"
	}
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
scope: instance
%sruntimes:
  systemd:
    artifacts:
      - src: app.tgz
        dest: bin/
        extract: true
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      name: opsx-%s
      exec: "{{ .Instance.Current }}/bin/app"
      restart: on-failure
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
`, name, version, usesLine, name))
}

// sbSimpleTemplate is the config file of the sbSimpleManifest packages.
func sbSimpleTemplate() []byte {
	return []byte(`log_level={{ .Params.log_level }}
feature={{ if hasKey .Config "cg" }}{{ .Config.cg.feature_flag }}{{ else }}<none>{{ end }}
`)
}

// sbImport signs and imports one consumer package version carrying the
// stub app.tgz artifact and the shared app.conf template.
func sbImport(t *testing.T, serverDir string, manifest, template []byte) string {
	t.Helper()
	return importDepPackage(t, serverDir, manifest, "app.tgz", deployArtifact(t),
		map[string][]byte{"templates/app.conf.tmpl": template})
}

// sbTCPStub starts a reachable TCP listener for external-service probes
// and returns its host and port. Connections are accepted and closed so
// repeated registration/health probes never fill the listen backlog.
func sbTCPStub(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := l.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// sbExtManifest renders an ExternalService manifest for a postgres
// service at 127.0.0.1:port with literal host/port/database outputs and
// a secretRef password. An empty username omits the output, so the
// registration probe degrades to TCP-only (no full account declared);
// a non-empty username enables the full pgx database/privilege check.
func sbExtManifest(name string, port int, database, username string) []byte {
	usernameLine := ""
	if username != "" {
		usernameLine = fmt.Sprintf("  username: %s\n", username)
	}
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: %s }
provides: postgres
version: "16.4"
outputs:
  host: 127.0.0.1
  port: %d
  database: %s
%s  password: { secretRef: %s-password }
health:
  tcp: { host: 127.0.0.1, port: %d }
`, name, port, database, usernameLine, name, port))
}

// sbRegisterExt registers one external service through the API with the
// given password plaintext and requires the masked 201 response: the
// secretRef output reads back as the mask, never the plaintext.
func sbRegisterExt(t *testing.T, e *taskEnv, manifest []byte, password string) {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/external-services", e.csrf,
		map[string]any{"manifest": string(manifest), "secrets": map[string]string{"password": password}})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "register external service: %s", raw)
	var view struct {
		Outputs map[string]any `json:"outputs"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	require.Equal(t, "******", view.Outputs["password"], "secretRef output must be masked")
	require.Equal(t, "127.0.0.1", view.Outputs["host"], "literal outputs pass through")
	sbRequireNoSecrets(t, raw, password)
}

// sbSaveCG creates the cg config group with one feature_flag value.
func sbSaveCG(t *testing.T, e *taskEnv, name, value string) {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/config-groups", e.csrf,
		map[string]any{"name": name, "schema": sbCGSchema(), "values": map[string]any{"feature_flag": value}})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create config group: %s", raw)
}

// sbUpdateCG updates the cg config group's feature_flag in place.
func sbUpdateCG(t *testing.T, e *taskEnv, name, value string) {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodPut, e.base+"/api/v1/config-groups/"+name, e.csrf,
		map[string]any{"schema": sbCGSchema(), "values": map[string]any{"feature_flag": value}})
	require.Equal(t, http.StatusOK, resp.StatusCode, "update config group: %s", raw)
}

// sbCGSchema is the JSON Schema subset of the cg config group.
func sbCGSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"feature_flag": map[string]any{"type": "string"},
		},
	}
}

// sbCreateDep creates a deployment targeting the env's single node with
// optional values and bind sections, returning the view and raw body
// (the create response already masks write-only secret values).
func sbCreateDep(t *testing.T, e *taskEnv, name, pkgID string, values, bind map[string]string) (depView, string) {
	t.Helper()
	body := map[string]any{
		"name":       name,
		"package_id": pkgID,
		"runtime":    "systemd",
		"targets":    map[string]any{"nodes": []string{e.nodeID}},
	}
	if values != nil {
		body["values"] = values
	}
	if bind != nil {
		body["bind"] = bind
	}
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/deployments", e.csrf, body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create deployment: %s", raw)
	var view depView
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	require.NotEmpty(t, view.ID)
	return view, raw
}

// sbStepView mirrors one step of a task API response (args stay raw JSON).
type sbStepView struct {
	ID     string          `json:"id"`
	Module string          `json:"module"`
	Args   json.RawMessage `json:"args"`
}

// sbTaskView mirrors the task fields the binding tests assert on.
type sbTaskView struct {
	ID        string       `json:"id"`
	Instance  string       `json:"instance"`
	Status    string       `json:"status"`
	Steps     []sbStepView `json:"steps"`
	CreatedAt time.Time    `json:"created_at"`
}

// sbInstanceTasks lists the env node's tasks of one instance, newest
// first (the API orders by created_at DESC).
func sbInstanceTasks(t *testing.T, e *taskEnv, instance string) []sbTaskView {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks?node_id="+e.nodeID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list tasks: %s", raw)
	var parsed struct {
		Tasks []sbTaskView `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	var out []sbTaskView
	for _, task := range parsed.Tasks {
		if task.Instance == instance {
			out = append(out, task)
		}
	}
	return out
}

// sbFileContent returns the rendered content of the task's file.write
// step whose path ends with suffix (the dispatch payload carries the
// real plaintexts; masking applies to previews/events/API views only).
func sbFileContent(t *testing.T, task sbTaskView, suffix string) string {
	t.Helper()
	for _, s := range task.Steps {
		if s.Module != "file.write" {
			continue
		}
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		require.NoError(t, json.Unmarshal(s.Args, &args))
		if strings.HasSuffix(args.Path, suffix) {
			return args.Content
		}
	}
	t.Fatalf("task %s has no file.write step for %s", task.ID, suffix)
	return ""
}

// sbField extracts the value of a "key=value" line of the rendered
// app.conf, failing when the line is absent.
func sbField(t *testing.T, content, key string) string {
	t.Helper()
	for _, line := range strings.Split(content, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	t.Fatalf("rendered config has no %s line:\n%s", key, content)
	return ""
}

// sbRequireNoSecrets asserts none of the secret plaintexts appears in
// raw (empty secrets are skipped).
func sbRequireNoSecrets(t *testing.T, raw string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" {
			require.NotContains(t, raw, s, "secret plaintext must never surface")
		}
	}
}

// sbRootLinux reports whether real systemd rollouts can settle running
// here (Linux with root privileges, the usual WSL root case).
func sbRootLinux() bool {
	return runtime.GOOS == "linux" && os.Geteuid() == 0
}

// sbCleanupInstance removes the instance directory after the test and,
// on root Linux, the installed unit as well, so -count=N runs start
// pristine. On Windows the /opt/... path resolves against the current
// drive, where the file.write steps landed before release.switch failed.
func sbCleanupInstance(t *testing.T, instance, unit string) {
	t.Helper()
	base := filepath.Join("/opt/opsx/apps", instance)
	t.Cleanup(func() {
		if sbRootLinux() {
			_ = exec.Command("systemctl", "disable", "--now", unit+".service").Run()
			_ = os.Remove(filepath.Join("/etc/systemd/system", unit+".service"))
			_ = exec.Command("systemctl", "daemon-reload").Run()
		}
		_ = os.RemoveAll(base)
	})
}

// sbRequireDiskContent asserts the on-node shared config carries exactly
// the rendered content. It runs where the file.write steps execute to
// completion: root Linux (full rollout) and Windows (files are written
// before release.switch fails). Unprivileged Linux fails at the first
// artifact.fetch, before any file lands.
func sbRequireDiskContent(t *testing.T, instance, want string) {
	t.Helper()
	if !sbRootLinux() && runtime.GOOS != "windows" {
		return
	}
	blob, err := os.ReadFile(filepath.Join("/opt/opsx/apps", instance, "shared", "app.conf"))
	require.NoError(t, err, "rendered config must exist on the node")
	require.Equal(t, want, string(blob), "on-node config must match the dispatched content")
}

// sbAwaitRollout waits for a new instance task (more than prevCount) to
// reach the platform's terminal status, settles the node state and
// returns the rendered app.conf content carried by the task spec. Root
// Linux settles running/succeeded; every other platform fails closed at
// its boundary (unprivileged Linux: artifact.fetch permissions; Windows:
// release.switch unsupported) with a complete event stream.
func sbAwaitRollout(t *testing.T, e *taskEnv, depID, instance, version string, prevCount int) (string, sbTaskView) {
	t.Helper()
	var tasks []sbTaskView
	require.Eventually(t, func() bool {
		tasks = sbInstanceTasks(t, e, instance)
		return len(tasks) > prevCount
	}, 60*time.Second, 100*time.Millisecond, "no new task for instance %s", instance)
	task := tasks[0]

	wantStatus, nodeStatus, nodeVersion := "failed", "failed", ""
	if sbRootLinux() {
		wantStatus, nodeStatus, nodeVersion = "succeeded", "running", version
	}
	taskWaitStatus(t, e, task.ID, wantStatus, 60*time.Second)
	depWaitNode(t, e, depID, nodeStatus, nodeVersion, 60*time.Second)
	requireDepTaskEvents(t, e, e2eTask{ID: task.ID, NodeID: e.nodeID, Instance: instance, Status: wantStatus})

	if runtime.GOOS == "windows" {
		// The rendered files were written before the Linux-only
		// release.switch step failed: assert both halves of the boundary.
		_, events := taskGet(t, e, task.ID)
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
	}

	content := sbFileContent(t, task, "shared/app.conf")
	require.NotContains(t, content, "{{", "templates must be fully rendered")
	return content, task
}

// sbDeploySettle posts the deploy action and waits for the rollout to
// settle (see sbAwaitRollout).
func sbDeploySettle(t *testing.T, e *taskEnv, depID, instance, version string, prevCount int) (string, sbTaskView) {
	t.Helper()
	depPost(t, e, depID, "deploy", nil, http.StatusAccepted)
	return sbAwaitRollout(t, e, depID, instance, version, prevCount)
}

// sbEventMessages asserts no task event message carries any of the
// secret plaintexts (ingestion masking, spec 04 section 8).
func sbEventMessages(t *testing.T, e *taskEnv, taskID string, secrets ...string) {
	t.Helper()
	_, events := taskGet(t, e, taskID)
	for _, ev := range events {
		sbRequireNoSecrets(t, ev.Message, secrets...)
	}
}

// TestSecretsBindingDeploy walks the full binding chain on every
// platform: stub package (requires db + uses cg + site secret random32 +
// rotate:dual hex64 + write-only user token) → TCP-stub external service
// (postgres without a full account degrades to the TCP probe) → config
// group → deployment with bind → deploy renders the real DB address,
// config value and secret plaintexts into the file.write payload →
// redeploy and upgrade reuse the site secrets unchanged → deployment
// values, external outputs, previews, event messages and audit logs
// never carry a plaintext.
func TestSecretsBindingDeploy(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	host, port := sbTCPStub(t)
	const extPW = "s3cret-pw"
	const apiToken = "tok-e2e-bind-7f3a"
	pkgV1 := sbImport(t, serverDir, sbSecretsManifest("1.0.0", "true"), sbSecretsTemplate())
	sbRegisterExt(t, e, sbExtManifest("customer-pg", port, "agora", ""), extPW)
	sbSaveCG(t, e, "cg", "alpha")
	dep, createRaw := sbCreateDep(t, e, "e2e-secrets-app", pkgV1,
		map[string]string{"log_level": "debug", "api_token": apiToken},
		map[string]string{"db": "customer-pg"})
	// The create response already masks the write-only secret value.
	require.Contains(t, createRaw, `"api_token":"******"`)
	sbRequireNoSecrets(t, createRaw, apiToken)

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "e2e-secrets-app", "opsx-e2e-secrets")

	// 1. Deploy: the rendered config carries the bound dependency
	// outputs (including the decrypted secretRef password), the config
	// group value and every injected secret.
	content1, task1 := sbDeploySettle(t, e, dep.ID, "e2e-secrets-app", "1.0.0", 0)
	require.Contains(t, content1, fmt.Sprintf("db=%s:%d/agora pw=%s", host, port, extPW))
	require.Contains(t, content1, "feature=alpha")
	require.Contains(t, content1, "log_level=debug")
	require.Contains(t, content1, "api_token="+apiToken)
	require.NotEmpty(t, sbField(t, content1, "node_ip"))
	siteSecret := sbField(t, content1, "site_secret")
	require.Len(t, siteSecret, 43, "random32 renders 43 base64url chars")
	dualCurrent := sbField(t, content1, "dual_current")
	require.Len(t, dualCurrent, 64, "hex64 renders 64 hex chars")
	require.Equal(t, "<none>", sbField(t, content1, "dual_previous"), "no previous before the first rotation")
	sbRequireDiskContent(t, "e2e-secrets-app", content1)

	secrets := []string{siteSecret, dualCurrent, apiToken, extPW}
	sbEventMessages(t, e, task1.ID, secrets...)

	// 2. Deployment API: secret values are write-only, plain values pass
	// through; generated secrets never appear in values at all.
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+dep.ID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get deployment: %s", raw)
	var view struct {
		Values map[string]any `json:"values"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &view))
	require.Equal(t, "******", view.Values["api_token"])
	require.Equal(t, "debug", view.Values["log_level"])
	require.NotContains(t, view.Values, "site_secret")
	require.NotContains(t, view.Values, "dual_key")
	sbRequireNoSecrets(t, raw, secrets...)

	// 3. External service reads stay masked; the site-secret listing
	// carries metadata only (no value field, no plaintext).
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/external-services/customer-pg", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get external service: %s", raw)
	sbRequireNoSecrets(t, raw, extPW)
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/site-secrets", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "list site secrets: %s", raw)
	var metas struct {
		Secrets []struct {
			Name        string     `json:"name"`
			Generate    string     `json:"generate"`
			Immutable   bool       `json:"immutable"`
			Dual        bool       `json:"dual"`
			HasPrevious bool       `json:"has_previous"`
			RotatedAt   *time.Time `json:"rotated_at"`
		} `json:"secrets"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &metas))
	byName := make(map[string]int)
	for i, m := range metas.Secrets {
		byName[m.Name] = i
	}
	for _, name := range []string{"site:e2e-site-secret", "site:e2e-dual-key", "dep:" + dep.ID + ":api_token", "dep:ext:customer-pg:password"} {
		require.Contains(t, byName, name, "site-secret metadata must list %s", name)
	}
	require.True(t, metas.Secrets[byName["site:e2e-site-secret"]].Immutable)
	require.Equal(t, "random32", metas.Secrets[byName["site:e2e-site-secret"]].Generate)
	require.True(t, metas.Secrets[byName["site:e2e-dual-key"]].Dual)
	require.False(t, metas.Secrets[byName["site:e2e-dual-key"]].HasPrevious)
	require.NotContains(t, raw, `"value"`, "metadata must never carry values")
	sbRequireNoSecrets(t, raw, secrets...)

	// 4. Preview renders the real bindings but masks every secret in
	// both the files and the step args.
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/deployments/"+dep.ID+"/preview?package_id="+pkgV1, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "preview: %s", raw)
	sbRequireNoSecrets(t, raw, secrets...)
	plan := depPreview(t, e, dep.ID, pkgV1)
	var configFound bool
	for _, f := range plan.Files {
		if strings.HasSuffix(f.Path, "shared/app.conf") {
			configFound = true
			require.Contains(t, f.Content, "******", "preview must mask secrets")
			require.Contains(t, f.Content, fmt.Sprintf("db=%s:%d/agora", host, port), "preview renders real dependency outputs")
			require.Contains(t, f.Content, "feature=alpha")
		}
	}
	require.True(t, configFound, "preview must include the rendered config")

	// 5. Audit logs carry no plaintext either (registration secrets and
	// secret-valued request fields are masked at ingest).
	_, auditRaw := fetchAdminAuditLogs(t, e.client, e.base)
	sbRequireNoSecrets(t, auditRaw, secrets...)

	// 6. Redeploy: the site secrets are reused, never regenerated.
	content2, _ := sbDeploySettle(t, e, dep.ID, "e2e-secrets-app", "1.0.0", 1)
	require.Equal(t, siteSecret, sbField(t, content2, "site_secret"), "redeploy must reuse the site secret")
	require.Equal(t, dualCurrent, sbField(t, content2, "dual_current"), "redeploy must reuse the dual secret")
	sbRequireDiskContent(t, "e2e-secrets-app", content2)

	// 7. Upgrade to a second package version sharing the same siteKeys:
	// the values still survive (real rollouts need root Linux; the other
	// platforms have no deployed release to upgrade from).
	if sbRootLinux() {
		pkgV2 := sbImport(t, serverDir, sbSecretsManifest("2.0.0", "true"), sbSecretsTemplate())
		depPost(t, e, dep.ID, "upgrade", map[string]any{"package_id": pkgV2}, http.StatusAccepted)
		content3, _ := sbAwaitRollout(t, e, dep.ID, "e2e-secrets-app", "2.0.0", 2)
		require.Equal(t, siteSecret, sbField(t, content3, "site_secret"), "upgrade must reuse the site secret")
		require.Equal(t, dualCurrent, sbField(t, content3, "dual_current"), "upgrade must reuse the dual secret")
		require.Contains(t, content3, "feature=alpha")
		sbRequireDiskContent(t, "e2e-secrets-app", content3)
	}
}

// TestConfigGroupApply verifies the config group apply flow on every
// platform: update the group → POST apply answers 202 listing exactly
// the affected deployments → the affected instance is redeployed with
// the new value rendered into its config while the unaffected instance
// keeps its task count.
func TestConfigGroupApply(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	cgPkg := sbImport(t, serverDir, sbSimpleManifest("e2e-cgapp", "1.0.0", "[cg]"), sbSimpleTemplate())
	barePkg := sbImport(t, serverDir, sbSimpleManifest("e2e-bare", "1.0.0", ""), sbSimpleTemplate())
	sbSaveCG(t, e, "cg", "alpha")
	dep, _ := sbCreateDep(t, e, "e2e-cg-app", cgPkg, map[string]string{"log_level": "debug"}, nil)
	bare, _ := sbCreateDep(t, e, "e2e-bare-app", barePkg, nil, nil)

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "e2e-cg-app", "opsx-e2e-cgapp")
	sbCleanupInstance(t, "e2e-bare-app", "opsx-e2e-bare")

	content1, _ := sbDeploySettle(t, e, dep.ID, "e2e-cg-app", "1.0.0", 0)
	require.Contains(t, content1, "feature=alpha")
	sbDeploySettle(t, e, bare.ID, "e2e-bare-app", "1.0.0", 0)
	bareTasks := len(sbInstanceTasks(t, e, "e2e-bare-app"))

	// Update the group and apply: only the uses-referencing deployment
	// is affected and redeployed asynchronously.
	sbUpdateCG(t, e, "cg", "beta")
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/config-groups/cg/apply", e.csrf, map[string]any{})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "apply config group: %s", raw)
	var applyResp struct {
		Status   string   `json:"status"`
		Affected []string `json:"affected"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &applyResp))
	require.Equal(t, "applying", applyResp.Status)
	require.Equal(t, []string{"e2e-cg-app"}, applyResp.Affected)

	content2, _ := sbAwaitRollout(t, e, dep.ID, "e2e-cg-app", "1.0.0", 1)
	require.Contains(t, content2, "feature=beta", "apply must render the updated config group value")
	require.NotContains(t, content2, "feature=alpha")
	require.Contains(t, content2, "log_level=debug", "unrelated values survive the apply")
	sbRequireDiskContent(t, "e2e-cg-app", content2)
	require.Len(t, sbInstanceTasks(t, e, "e2e-bare-app"), bareTasks, "apply must not redeploy unaffected instances")

	// On root Linux the running node makes the same-version preview a
	// config-only change (artifact delivery skipped).
	if sbRootLinux() {
		plan := depPreview(t, e, dep.ID, cgPkg)
		require.Contains(t, plan.Changes, "仅配置变更（版本 1.0.0 不变）")
		modules := make(map[string]bool)
		for _, s := range plan.Steps {
			modules[s.Module] = true
		}
		require.False(t, modules["artifact.fetch"], "config-only preview skips artifact.fetch")
		require.True(t, modules["file.write"], "config-only preview keeps file rendering")
	}
}

// TestSiteSecretRotateDual verifies the rotate:dual lifecycle on every
// platform: first deploy renders current only → rotate demotes the old
// value to previous and the next deploy renders both → clear-previous
// drops it and the following deploy renders <none> again. The immutable
// site secret rejects rotation and stays unchanged throughout.
func TestSiteSecretRotateDual(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	// This test proves dual rotation. An empty policy leaves that path
	// on the status codes it already asserted.
	{
		resp, raw := adminCall(t, e.client, http.MethodPut, e.base+"/api/v1/approvals/policy", e.csrf, map[string]any{
			"operations": []string{},
		})
		require.Equal(t, http.StatusOK, resp.StatusCode, "approval policy: %s", raw)
	}
	_, port := sbTCPStub(t)
	pkgID := sbImport(t, serverDir, sbSecretsManifest("1.0.0", "true"), sbSecretsTemplate())
	sbRegisterExt(t, e, sbExtManifest("customer-pg", port, "agora", ""), "s3cret-pw")
	sbSaveCG(t, e, "cg", "alpha")
	dep, _ := sbCreateDep(t, e, "e2e-rotate-app", pkgID,
		map[string]string{"api_token": "tok-e2e-rotate"}, map[string]string{"db": "customer-pg"})

	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "e2e-rotate-app", "opsx-e2e-secrets")

	// 1. First deploy: current only, no previous.
	content1, _ := sbDeploySettle(t, e, dep.ID, "e2e-rotate-app", "1.0.0", 0)
	key1 := sbField(t, content1, "dual_current")
	require.Len(t, key1, 64)
	require.Equal(t, "<none>", sbField(t, content1, "dual_previous"))
	siteSecret := sbField(t, content1, "site_secret")

	// 2. Rotate through the API; the immutable site secret rejects it.
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/site-secrets/e2e-dual-key/rotate", e.csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "rotate: %s", raw)
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/site-secrets/e2e-site-secret/rotate", e.csrf, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "immutable secret must reject rotation: %s", raw)

	// 3. Redeploy renders the new current AND the retained previous.
	content2, _ := sbDeploySettle(t, e, dep.ID, "e2e-rotate-app", "1.0.0", 1)
	key2 := sbField(t, content2, "dual_current")
	require.Len(t, key2, 64)
	require.NotEqual(t, key1, key2, "rotation must generate a fresh value")
	require.Equal(t, key1, sbField(t, content2, "dual_previous"), "rotation must keep the old value as previous")
	sbRequireDiskContent(t, "e2e-rotate-app", content2)
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/site-secrets", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, raw, `"name":"site:e2e-dual-key"`)
	var metas struct {
		Secrets []struct {
			Name        string     `json:"name"`
			HasPrevious bool       `json:"has_previous"`
			RotatedAt   *time.Time `json:"rotated_at"`
		} `json:"secrets"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &metas))
	for _, m := range metas.Secrets {
		if m.Name == "site:e2e-dual-key" {
			require.True(t, m.HasPrevious, "metadata must report the retained previous")
			require.NotNil(t, m.RotatedAt, "metadata must report the rotation time")
		}
	}
	sbRequireNoSecrets(t, raw, key1, key2, siteSecret)

	// 4. Clear previous: the next deploy renders <none> again while the
	// current value and the immutable site secret stay unchanged.
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/site-secrets/e2e-dual-key/clear-previous", e.csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "clear-previous: %s", raw)
	content3, _ := sbDeploySettle(t, e, dep.ID, "e2e-rotate-app", "1.0.0", 2)
	require.Equal(t, key2, sbField(t, content3, "dual_current"))
	require.Equal(t, "<none>", sbField(t, content3, "dual_previous"), "clear-previous must drop the previous value")
	require.Equal(t, siteSecret, sbField(t, content3, "site_secret"), "the immutable site secret never changes")
	sbRequireDiskContent(t, "e2e-rotate-app", content3)
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/site-secrets", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, json.Unmarshal([]byte(raw), &metas))
	for _, m := range metas.Secrets {
		if m.Name == "site:e2e-dual-key" {
			require.False(t, m.HasPrevious, "metadata must report the cleared previous")
		}
	}
}

// TestExternalPGRegister runs the real postgres registration chain on
// Linux against a docker daemon: a locally present postgres:16-alpine
// image (never pulled) is started → registration with a full account
// passes the pgx database/privilege validation → the generated SQL
// script is executed through docker exec psql → registering the
// script-created account passes too (its CONNECT/CREATE grants suffice)
// → a deployment bound to it renders the real database address and
// password. Without docker, a daemon or the image the test skips.
func TestExternalPGRegister(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real postgres registration requires Linux")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not installed")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer probeCancel()
	if err := exec.CommandContext(probeCtx, "docker", "info").Run(); err != nil {
		t.Skip("docker daemon is not reachable")
	}
	if err := exec.CommandContext(probeCtx, "docker", "image", "inspect", "postgres:16-alpine").Run(); err != nil {
		t.Skip("postgres:16-alpine image is not present locally (the test never pulls)")
	}

	const adminPW = "e2e-Admin-Pw-1"
	const appPW = "e2e-App-Pw-1"
	name := fmt.Sprintf("opsx-e2e-pg-%d", time.Now().UnixNano())
	out, err := exec.Command("docker", "run", "-d", "--name", name,
		"-e", "POSTGRES_PASSWORD="+adminPW, "-p", "127.0.0.1::5432", "postgres:16-alpine").CombinedOutput()
	require.NoError(t, err, "docker run postgres: %s", out)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	out, err = exec.Command("docker", "port", name, "5432").CombinedOutput()
	require.NoError(t, err, "docker port: %s", out)
	addr := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	host, portStr, err := net.SplitHostPort(addr)
	require.NoError(t, err, "parse docker port mapping %q", addr)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	// docker-proxy binds the host port at container start, so a host TCP
	// dial alone can succeed while initdb still runs against the
	// socket-only temporary server. pg_isready over TCP inside the
	// container only passes once the final server finished initdb and
	// listens; the host dial afterwards proves the port mapping.
	require.Eventually(t, func() bool {
		readyCtx, readyCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer readyCancel()
		return exec.CommandContext(readyCtx, "docker", "exec", name,
			"pg_isready", "-U", "postgres", "-h", "127.0.0.1").Run() == nil
	}, 60*time.Second, 500*time.Millisecond, "postgres never became ready in container %s", name)
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, portStr), time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 10*time.Second, 200*time.Millisecond, "postgres never became reachable at %s", addr)

	e, serverDir := startPackageEnv(t)
	pkgID := sbImport(t, serverDir, sbSecretsManifest("1.0.0", "true"), sbSecretsTemplate())
	sbSaveCG(t, e, "cg", "alpha")

	// 1. Register with the administrator account: the full pgx check
	// (database exists, CONNECT/CREATE granted) must pass.
	sbRegisterExt(t, e, sbExtManifest("customer-pg", port, "postgres", "postgres"), adminPW)
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/external-services/customer-pg/check", e.csrf, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "check customer-pg: %s", raw)
	var check struct {
		Reachable         bool     `json:"reachable"`
		DatabaseExists    bool     `json:"database_exists"`
		MissingPrivileges []string `json:"missing_privileges"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &check))
	require.True(t, check.Reachable)
	require.True(t, check.DatabaseExists)
	require.Empty(t, check.MissingPrivileges)

	// 2. Generate the provisioning script for the consumer and execute
	// it through docker exec psql with the administrator account (the
	// DBA path of decision D-26; :password replaced beforehand).
	resp, raw = adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/external-services/customer-pg/sql-script?consumers=e2e-pg-app", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "sql-script: %s", raw)
	var scriptResp struct {
		Script string `json:"script"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &scriptResp))
	require.Contains(t, scriptResp.Script, `CREATE DATABASE "e2e-pg-app"`)
	require.Contains(t, scriptResp.Script, `CREATE USER "e2e-pg-app_app"`)
	require.Contains(t, scriptResp.Script, `GRANT ALL PRIVILEGES ON DATABASE "e2e-pg-app" TO "e2e-pg-app_app"`)
	psql := exec.Command("docker", "exec", "-i", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1")
	psql.Stdin = strings.NewReader(strings.ReplaceAll(scriptResp.Script, ":password", appPW))
	out, err = psql.CombinedOutput()
	require.NoError(t, err, "execute provisioning script: %s", out)

	// 3. Register the script-created account: its database grants must
	// satisfy the same validation without any administrator access.
	sbRegisterExt(t, e, sbExtManifest("e2e-app-db", port, "e2e-pg-app", "e2e-pg-app_app"), appPW)
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/external-services/e2e-app-db/check", e.csrf, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "check e2e-app-db: %s", raw)
	require.NoError(t, json.Unmarshal([]byte(raw), &check))
	require.True(t, check.Reachable)
	require.True(t, check.DatabaseExists)
	require.Empty(t, check.MissingPrivileges)

	// 4. Bind a deployment to the script-created service and deploy: the
	// rendered config carries the real database address and password.
	dep, _ := sbCreateDep(t, e, "e2e-pg-app", pkgID,
		map[string]string{"api_token": "tok-e2e-pg"}, map[string]string{"db": "e2e-app-db"})
	runPackageAgent(t, e, "/opt/opsx/apps", filepath.Join(e.agentDir, "cache"))
	sbCleanupInstance(t, "e2e-pg-app", "opsx-e2e-secrets")
	content, task := sbDeploySettle(t, e, dep.ID, "e2e-pg-app", "1.0.0", 0)
	require.Contains(t, content, fmt.Sprintf("db=%s:%d/e2e-pg-app pw=%s", host, port, appPW))
	require.Contains(t, content, "feature=alpha")
	sbRequireDiskContent(t, "e2e-pg-app", content)
	sbEventMessages(t, e, task.ID, adminPW, appPW, "tok-e2e-pg",
		sbField(t, content, "site_secret"), sbField(t, content, "dual_current"))
}
