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
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- fakes & helpers ---

// deploymentAgentClient is a baselineAgentClient whose RunTask streams
// task_started plus a terminal event: succeeded by default, failed when
// failIf matches the spec. It lets one fake agent fail a bad upgrade task
// while the automatic rollback task (old package, "true" readiness)
// succeeds.
type deploymentAgentClient struct {
	*baselineAgentClient
	failIf func(*agentv1.TaskSpec) bool
}

func (c *deploymentAgentClient) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	c.mu.Lock()
	c.runSpec = in
	c.mu.Unlock()
	terminal := task.EventTaskSucceeded
	if c.failIf != nil && c.failIf(in) {
		terminal = task.EventTaskFailed
	}
	now := time.Now().UnixMilli()
	return &baselineRunStream{ctx: ctx, events: []*agentv1.TaskEvent{
		{TaskId: in.GetTaskId(), Seq: 1, Type: task.EventTaskStarted, Timestamp: now},
		{TaskId: in.GetTaskId(), Seq: 2, Type: terminal, Timestamp: now},
	}}, nil
}

// healthWaitFalse reports whether the spec's health.wait step runs the
// "false" command — the must-fail readiness of bad upgrade packages.
func healthWaitFalse(spec *agentv1.TaskSpec) bool {
	for _, s := range spec.GetSteps() {
		if s.GetModule() != "health.wait" {
			continue
		}
		var args struct {
			Command []string `json:"command"`
		}
		if json.Unmarshal(s.GetArgs(), &args) == nil && len(args.Command) > 0 && args.Command[0] == "false" {
			return true
		}
	}
	return false
}

// newDeploymentTestRouter wires a task service and a deployment service
// over the same store and sessions, with a millisecond poll interval so
// asynchronous rollouts settle quickly in tests.
func newDeploymentTestRouter(t *testing.T, st *store.Store, sessions task.SessionLookup) (http.Handler, *deployment.Service, *task.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, nil)
	svc := deployment.NewService(st, tasks, sessions, nil, nil, nil, nil)
	svc.PollInterval = 5 * time.Millisecond
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: tasks, Deployments: svc})
	return h, svc, tasks
}

// putDeploymentTestPackage imports a minimal scope:instance systemd
// package (one fake artifact, one template, a clock preflight and an exec
// readiness) with the given version and readiness command ("false" must
// fail), returning its package ID.
func putDeploymentTestPackage(t *testing.T, st *store.Store, arts *artifact.Service, name, version, readyCmd string) string {
	t.Helper()
	artName := "app-" + version + ".tgz"
	meta, err := arts.Put(context.Background(), artName, bytes.NewReader([]byte("fake app binaries "+version)))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		artName: {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	manifest := []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
  version: %s
  revision: 1
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    greeting: { type: string, default: hello }
runtimes:
  systemd:
    artifacts:
      - src: "app-{{ .Version }}.tgz"
        dest: bin/
        extract: true
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      name: opsx-%s
      exec: "{{ .Instance.Current }}/bin/app --config {{ .Instance.Shared }}/app.conf"
preflight:
  - clock: {}
health:
  readiness:
    exec:
      command: ["%s"]
`, name, version, name, readyCmd))
	archive := buildDeployArchive(t, map[string][]byte{
		"package.yaml":            manifest,
		"artifacts.lock":          lockBytes,
		"templates/app.conf.tmpl": []byte("greeting={{ .Params.greeting }}\nversion={{ .Version }}\n"),
	})
	im := pkgimport.NewImporter(st, arts, true)
	p, err := im.ImportPackage(context.Background(), archive, nil)
	require.NoError(t, err)
	require.Equal(t, name+"-"+version+"-1", p.ID())
	return p.ID()
}

// deploymentCreateBody builds a minimal create request body.
func deploymentCreateBody(name, pkgID string, targets map[string]any) map[string]any {
	return map[string]any{
		"name":       name,
		"package_id": pkgID,
		"runtime":    "systemd",
		"targets":    targets,
	}
}

// decodeDeploymentView extracts the bare deployment object of a
// create/get response (no wrapper, per the UI contract).
func decodeDeploymentView(t *testing.T, w *httptest.ResponseRecorder) deploymentView {
	t.Helper()
	var view deploymentView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view), "body: %s", w.Body.String())
	return view
}

// waitDeploymentNode polls GET /api/v1/deployments/{id} until the node
// reaches the wanted status AND current version, returning its final
// view. Matching the version too avoids settling on the previous
// rollout's state (e.g. "running" before an upgrade has started).
func waitDeploymentNode(t *testing.T, h http.Handler, sess *auth.Session, depID, nodeID, wantStatus, wantVersion string) deploymentNodeView {
	t.Helper()
	var got deploymentNodeView
	require.Eventually(t, func() bool {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/deployments/"+depID, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			return false
		}
		var view deploymentView
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			return false
		}
		for _, n := range view.Nodes {
			if n.NodeID == nodeID {
				got = n
				return n.Status == wantStatus && n.CurrentVersion == wantVersion
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond, "node %s never reached status %s version %s", nodeID, wantStatus, wantVersion)
	return got
}

// --- tests ---

func TestDeploymentAPICRUD(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, ""))
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	h, _, _ := newDeploymentTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// Create: 201 with the bare record object, sections as JSON objects.
	body := deploymentCreateBody("myapp", pkgID, map[string]any{"nodes": []string{"node-1"}})
	body["values"] = map[string]any{"greeting": "howdy"}
	body["rollout"] = map[string]any{"batch": 2, "max_failures": 1}
	body["replicas"] = 2
	w := postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	created := decodeDeploymentView(t, w)
	require.NotEmpty(t, created.ID)
	require.Equal(t, "myapp", created.Name)
	require.Equal(t, pkgID, created.PackageID)
	require.Equal(t, "systemd", created.Runtime)
	require.Equal(t, 2, created.Replicas)
	require.False(t, created.CreatedAt.IsZero())
	require.False(t, created.UpdatedAt.IsZero())
	require.NotNil(t, created.Nodes)
	require.Empty(t, created.Nodes)

	var raw map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
	require.IsType(t, map[string]any{}, raw["targets"], "targets must be a parsed JSON object")
	require.IsType(t, map[string]any{}, raw["values"], "values must be a parsed JSON object")
	require.IsType(t, map[string]any{}, raw["rollout"], "rollout must be a parsed JSON object")
	require.IsType(t, []any{}, raw["nodes"])
	require.Equal(t, map[string]any{"nodes": []any{"node-1"}}, raw["targets"])
	require.Equal(t, map[string]any{"greeting": "howdy"}, raw["values"])
	require.Equal(t, map[string]any{"batch": float64(2), "max_failures": float64(1)}, raw["rollout"])

	// Duplicate name: 409.
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("myapp", pkgID, map[string]any{"nodes": []string{"node-1"}}))
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// Minimal create: values/rollout default to parsed objects.
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("minimal", pkgID, map[string]any{"group": "prod"}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	minimal := decodeDeploymentView(t, w)
	var mTargets, mValues, mRollout map[string]any
	require.NoError(t, json.Unmarshal(minimal.Targets, &mTargets))
	require.NoError(t, json.Unmarshal(minimal.Values, &mValues))
	require.NoError(t, json.Unmarshal(minimal.Rollout, &mRollout))
	require.Equal(t, map[string]any{"group": "prod"}, mTargets)
	require.Equal(t, map[string]any{}, mValues)
	require.Equal(t, map[string]any{"batch": float64(1), "max_failures": float64(0)}, mRollout)

	// Request-level validation: 400.
	for _, bad := range []map[string]any{
		{"name": "x", "package_id": pkgID, "runtime": "docker", "targets": map[string]any{"group": "prod"}},
		{"package_id": pkgID, "runtime": "systemd", "targets": map[string]any{"group": "prod"}},
		{"name": "x", "runtime": "systemd", "targets": map[string]any{"group": "prod"}},
		{"name": "x", "package_id": pkgID, "runtime": "systemd"},
		{"name": "x", "package_id": pkgID, "runtime": "systemd", "targets": map[string]any{}},
		{"name": "x", "package_id": pkgID, "runtime": "systemd", "targets": "node-1"},
		{"name": "x", "package_id": pkgID, "runtime": "systemd", "targets": map[string]any{"group": "prod"}, "values": []string{"a"}},
		{"name": "x", "package_id": pkgID, "runtime": "systemd", "targets": map[string]any{"group": "prod"}, "rollout": 3},
		{"name": "x", "package_id": pkgID, "runtime": "systemd", "targets": map[string]any{"group": "prod"}, "replicas": -1},
	} {
		w = postTask(t, h, sess, "/api/v1/deployments", bad)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %v", bad)
	}

	// List: {"deployments":[record+nodes]}, newest first.
	w = getTask(t, h, sess, "/api/v1/deployments")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var list struct {
		Deployments []deploymentView `json:"deployments"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Deployments, 2)
	require.Equal(t, "minimal", list.Deployments[0].Name)
	require.Equal(t, "myapp", list.Deployments[1].Name)
	for _, d := range list.Deployments {
		require.NotNil(t, d.Nodes)
	}

	// Get: the bare record object, same shape as create.
	w = getTask(t, h, sess, "/api/v1/deployments/"+created.ID)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	got := decodeDeploymentView(t, w)
	require.Equal(t, created.ID, got.ID)
	require.Equal(t, "myapp", got.Name)
	require.Equal(t, created.Targets, got.Targets)
	require.Equal(t, created.Values, got.Values)
	require.Equal(t, created.Rollout, got.Rollout)

	// Unknown id: 404.
	w = getTask(t, h, sess, "/api/v1/deployments/no-such-deployment")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Delete: 204, then 404 on get and repeat delete.
	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/deployments/"+created.ID, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())

	w = getTask(t, h, sess, "/api/v1/deployments/"+created.ID)
	require.Equal(t, http.StatusNotFound, w.Code)

	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/deployments/"+created.ID, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestDeploymentAPIDeployUpgradeRollback(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	v2 := putDeploymentTestPackage(t, st, arts, "testapp", "2.0.0", "true")
	v3Bad := putDeploymentTestPackage(t, st, arts, "testapp", "3.0.0", "false")
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}, failIf: healthWaitFalse}
	h, _, _ := newDeploymentTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	w := postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("myapp", v1, map[string]any{"nodes": []string{"node-1"}}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID := decodeDeploymentView(t, w).ID

	// Deploy: 202 immediately, node settles to running asynchronously.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	var accepted map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &accepted))
	require.Equal(t, "deploying", accepted["status"])
	n := waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Empty(t, n.PreviousVersion)
	require.Equal(t, "/opt/opsx/apps/myapp/releases/1.0.0-1", n.ReleaseDir)
	require.Equal(t, "myapp", client.spec().GetInstance(), "tasks run under the deployment instance name")

	// Upgrade without package_id: 400.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Upgrade to v2: 202, node runs v2 remembering v1 for rollback.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	n = waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "2.0.0")
	require.Equal(t, "2.0.0", n.CurrentVersion)
	require.Equal(t, "1.0.0", n.PreviousVersion)
	require.Equal(t, "/opt/opsx/apps/myapp/releases/2.0.0-1", n.ReleaseDir)
	// The record rebinds to the new package.
	got := decodeDeploymentView(t, getTask(t, h, sess, "/api/v1/deployments/"+depID))
	require.Equal(t, v2, got.PackageID)

	// Manual rollback: 202, node switches back to v1.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/rollback", nil)
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	n = waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRolledBack, "1.0.0")
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Equal(t, "/opt/opsx/apps/myapp/releases/1.0.0-1", n.ReleaseDir)
	require.Empty(t, n.PreviousVersion)

	// A second rollback has no previous release: synchronous 409.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/rollback", nil)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// Upgrade again to v2, then to the must-fail v3: the failed upgrade
	// auto-rolls back to v2 (errors are logged, the API stays 202).
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "2.0.0")
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{"package_id": v3Bad})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	n = waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRolledBack, "2.0.0")
	require.Equal(t, "2.0.0", n.CurrentVersion, "auto rollback restores the pre-upgrade release")

	// Unknown deployment id: 404 on every action.
	for _, path := range []string{
		"/api/v1/deployments/no-such/deploy",
		"/api/v1/deployments/no-such/upgrade",
		"/api/v1/deployments/no-such/rollback",
	} {
		w = postTask(t, h, sess, path, map[string]any{"package_id": v2})
		require.Equal(t, http.StatusNotFound, w.Code, "path %s", path)
	}
}

func TestDeploymentAPIPreview(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}
	h, _, tasks := newDeploymentTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	body := deploymentCreateBody("myapp", v1, map[string]any{"nodes": []string{"node-1"}})
	body["values"] = map[string]any{"greeting": "howdy"}
	w := postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID := decodeDeploymentView(t, w).ID

	// First-deploy preview: steps, rendered files, changes, preflight.
	w = getTask(t, h, sess, "/api/v1/deployments/"+depID+"/preview?package_id="+v1)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var plan struct {
		Steps []struct {
			ID     string         `json:"id"`
			Module string         `json:"module"`
			Args   map[string]any `json:"args"`
		} `json:"steps"`
		Files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
			Mode    string `json:"mode"`
		} `json:"files"`
		Changes          []string `json:"changes"`
		OverwrittenDrift []string `json:"overwritten_drift"`
		AppliedPatches   []string `json:"applied_patches"`
		Preflight        []struct {
			Type string         `json:"type"`
			Args map[string]any `json:"args"`
		} `json:"preflight"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &plan))
	require.NotEmpty(t, plan.Steps)
	require.Equal(t, "artifact.fetch", plan.Steps[0].Module)
	var conf string
	for _, f := range plan.Files {
		require.NotContains(t, f.Content, "{{", "template syntax must be rendered away")
		if f.Path == "/opt/opsx/apps/myapp/shared/app.conf" {
			conf = f.Content
		}
	}
	require.Equal(t, "greeting=howdy\nversion=1.0.0\n", conf, "values override must reach the rendered config")
	require.Contains(t, plan.Changes, "首次部署 1.0.0")
	require.Contains(t, plan.Changes, "新文件/变更文件: /opt/opsx/apps/myapp/shared/app.conf")
	require.Len(t, plan.Preflight, 1)
	require.Equal(t, "clock", plan.Preflight[0].Type)
	require.NotNil(t, plan.OverwrittenDrift)
	require.NotNil(t, plan.AppliedPatches)

	// Preview has no side effects: no task, no probe, no dispatch.
	list, err := tasks.List(ctx, "", "")
	require.NoError(t, err)
	require.Empty(t, list)
	require.Empty(t, client.probes())
	require.Nil(t, client.spec())

	// Missing package_id: 400; unknown package or deployment: 404.
	w = getTask(t, h, sess, "/api/v1/deployments/"+depID+"/preview")
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = getTask(t, h, sess, "/api/v1/deployments/"+depID+"/preview?package_id=no-such-package")
	require.Equal(t, http.StatusNotFound, w.Code)
	w = getTask(t, h, sess, "/api/v1/deployments/no-such/preview?package_id="+v1)
	require.Equal(t, http.StatusNotFound, w.Code)

	// After deploying v1, the same-version preview is config-only: the
	// artifact delivery steps are skipped.
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")
	w = getTask(t, h, sess, "/api/v1/deployments/"+depID+"/preview?package_id="+v1)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &plan))
	require.Contains(t, plan.Changes, "仅配置变更（版本 1.0.0 不变）")
	for _, s := range plan.Steps {
		require.NotContains(t, []string{"artifact.fetch", "file.extract", "docker.load"}, s.Module)
	}
}

func TestDeploymentAPIAudit(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, ""))
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	v2 := putDeploymentTestPackage(t, st, arts, "testapp", "2.0.0", "true")
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}
	h, _, _ := newDeploymentTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	w := postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("myapp", v1, map[string]any{"nodes": []string{"node-1"}}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID := decodeDeploymentView(t, w).ID

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "2.0.0")

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/rollback", nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRolledBack, "1.0.0")

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/deployments/"+depID, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)

	// The middleware wrote one record per mutating deployment route.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	byAction := make(map[string]audit.StoredEntry, len(entries))
	for _, e := range entries {
		byAction[e.Action] = e
	}
	for _, action := range []string{
		"deployment.create", "deployment.deploy", "deployment.upgrade", "deployment.rollback", "deployment.delete",
	} {
		e, ok := byAction[action]
		require.True(t, ok, "missing audit action %s (have %v)", action, byAction)
		require.Equal(t, "deployment", e.TargetType)
		require.Equal(t, "admin", e.Actor)
		require.Equal(t, "success", e.Result)
		if action != "deployment.create" {
			require.Equal(t, depID, e.TargetID)
		}
	}
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestDeploymentAPINotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	// Every deployment route reports 501 until the service is wired in.
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/deployments"},
		{http.MethodGet, "/api/v1/deployments/dep-1"},
		{http.MethodGet, "/api/v1/deployments/dep-1/preview?package_id=pkg-1"},
		{http.MethodPost, "/api/v1/deployments"},
		{http.MethodDelete, "/api/v1/deployments/dep-1"},
		{http.MethodPost, "/api/v1/deployments/dep-1/deploy"},
		{http.MethodPost, "/api/v1/deployments/dep-1/upgrade"},
		{http.MethodPost, "/api/v1/deployments/dep-1/rollback"},
	} {
		var req *http.Request
		if rt.method == http.MethodPost {
			req = httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{}`)))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(rt.method, rt.path, nil)
		}
		withSession(req, sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotImplemented, w.Code, "%s %s", rt.method, rt.path)
	}
}

// TestDeploymentSecretValuesMaskedOverHTTP asserts the write-only secret
// contract end to end: create/get/list responses never echo a secret
// parameter's plaintext (spec 03 section 5, Review Focus 2).
func TestDeploymentSecretValuesMaskedOverHTTP(t *testing.T) {
	st := openTestStore(t)
	h, _, _ := newDeploymentTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: secretapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    greeting: { type: string, default: hello }
    api_token: { type: string, secret: true }
runtimes:
  systemd:
    unit:
      exec: /bin/true
`)
	pkg, err := pkgformat.ParsePackage(manifest)
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}})
	require.NoError(t, err)
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: pkg.ID(), Name: pkg.Metadata.Name, Version: pkg.Metadata.Version, Revision: pkg.Metadata.Revision,
		Manifest: manifest, Lock: lockBytes, Templates: []byte(`{}`), Trust: "unsigned", CreatedAt: time.Now(),
	}))

	body := deploymentCreateBody("secretapp", pkg.ID(), map[string]any{"nodes": []string{"node-1"}})
	body["values"] = map[string]any{"greeting": "howdy", "api_token": "http-secret-token"}
	w := postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "http-secret-token", "create response must not echo the secret")
	created := decodeDeploymentView(t, w)
	var values map[string]any
	require.NoError(t, json.Unmarshal(created.Values, &values))
	require.Equal(t, "******", values["api_token"])
	require.Equal(t, "howdy", values["greeting"])

	w = getTask(t, h, sess, "/api/v1/deployments/"+created.ID)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "http-secret-token", "get response must not echo the secret")
	got := decodeDeploymentView(t, w)
	require.NoError(t, json.Unmarshal(got.Values, &values))
	require.Equal(t, "******", values["api_token"])
	require.Equal(t, "howdy", values["greeting"])

	w = getTask(t, h, sess, "/api/v1/deployments")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "http-secret-token", "list response must not echo the secret")
}

func TestDeploymentRejectsSSHNodesAndEnforcesDirectPolicy(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putDeploymentTestPackage(t, st, arts, "policyapp", "1.0.0", "true")
	v2 := putDeploymentTestPackage(t, st, arts, "policyapp", "2.0.0", "true")
	h, _, _ := newDeploymentTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)
	ctx := context.Background()

	agentNode := testAPINode("node-agent-1", store.StatusOnline, "agent-grp")
	createTestNode(t, st, agentNode)

	sshNode := testAPINode("node-ssh-1", store.StatusOnline, "ssh-grp")
	sshNode.AccessMode = store.AccessModeSSH
	sshNode.SSH = store.NodeSSHConfig{Host: "10.60.0.10", Port: 22, User: "root"}
	createTestNode(t, st, sshNode)

	// Creating deployment targeting an SSH-only node by explicit node ID yields 400.
	w := postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("ssh-explicit", v1, map[string]any{"nodes": []string{"node-ssh-1"}}))
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "SSH 无 Agent 节点不支持托管部署实例编排")

	// Creating deployment targeting a group containing an SSH-only node yields 400.
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("ssh-group", v1, map[string]any{"group": "ssh-grp"}))
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "SSH 无 Agent 节点不支持托管部署实例编排")

	// Creating deployment targeting an agent node succeeds.
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("agent-ok", v1, map[string]any{"nodes": []string{"node-agent-1"}}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID := decodeDeploymentView(t, w).ID

	// Disabling "direct" delivery mode blocks deploy, upgrade, and rollback with 403.
	require.NoError(t, st.PutSetting(ctx, SettingAllowedDeliveryModes, "push_bundle,export_bundle"))
	require.NoError(t, st.PutSetting(ctx, SettingDefaultDeliveryMode, "push_bundle"))

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/rollback", nil)
	require.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())
}
