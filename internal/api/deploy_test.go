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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- helpers ---

// dockerRelease is the on-node release directory of the built-in
// docker-engine package (instance = package name, scope:node).
const dockerRelease = "/opt/opsx/apps/docker-engine/releases/29.9.3-1"

// dockerCurrent is the instance's current symlink, switched to the
// release directory by release.switch before the units are installed.
const dockerCurrent = "/opt/opsx/apps/docker-engine/current"

// putDockerArtifacts simulates an offline bundle import of the
// docker-engine artifacts: fake per-arch binaries are stored and the
// built-in package's lock is replaced with entries keyed by the rendered
// artifact names. It returns the per-arch artifact sha256 hashes.
func putDockerArtifacts(t *testing.T, st *store.Store) map[string]string {
	t.Helper()
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	entries := make(map[string]pkgformat.LockEntry)
	shas := make(map[string]string)
	for _, arch := range []string{"amd64", "arm64", "loong64"} {
		name := "docker-29.9.3-" + arch + ".tgz"
		meta, err := arts.Put(context.Background(), name,
			bytes.NewReader([]byte("fake docker static binaries for "+arch)))
		require.NoError(t, err)
		entries[name] = pkgformat.LockEntry{SHA256: meta.SHA256, Size: meta.Size, Arch: arch}
		shas[arch] = meta.SHA256
	}
	setDockerLock(t, st, entries)
	return shas
}

// setDockerLock replaces the built-in docker-engine package's lock.
func setDockerLock(t *testing.T, st *store.Store, entries map[string]pkgformat.LockEntry) {
	t.Helper()
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	rec, err := st.GetPackage(context.Background(), builtin.DockerPackageID)
	require.NoError(t, err)
	rec.Lock = lockBytes
	require.NoError(t, st.PutPackage(context.Background(), rec))
}

// saveNodeFacts stores a facts blob (protobuf, as ReportFacts does) so
// the deploy API can resolve the node's platform.
func saveNodeFacts(t *testing.T, st *store.Store, nodeID, osName, arch string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{Os: osName, Arch: arch})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}

// decodeDeployResults extracts the per-node results of a deploy response.
func decodeDeployResults(t *testing.T, w *httptest.ResponseRecorder) []deployNodeResult {
	t.Helper()
	var body struct {
		Tasks []deployNodeResult `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	return body.Tasks
}

// deployPreviewBody is the decoded preview response.
type deployPreviewBody struct {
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
	Preflight []struct {
		Type string         `json:"type"`
		Args map[string]any `json:"args"`
	} `json:"preflight"`
	Note string `json:"note"`
}

// decodeDeployPreview extracts the preview response body.
func decodeDeployPreview(t *testing.T, w *httptest.ResponseRecorder) deployPreviewBody {
	t.Helper()
	var body deployPreviewBody
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	return body
}

// findWriteStep returns the args of the file.write step whose path ends
// with suffix, failing the test when absent.
func findWriteStep(t *testing.T, steps []*agentv1.Step, suffix string) map[string]any {
	t.Helper()
	for _, s := range steps {
		if s.GetModule() != "file.write" {
			continue
		}
		var args map[string]any
		require.NoError(t, json.Unmarshal(s.GetArgs(), &args))
		if path, _ := args["path"].(string); strings.HasSuffix(path, suffix) {
			return args
		}
	}
	t.Fatalf("no file.write step with path suffix %q", suffix)
	return nil
}

// buildDeployArchive writes files into a .opsx tar.gz, sorted by name.
func buildDeployArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range names {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// testappManifest returns a minimal systemd package manifest with one
// artifact, one template and a clock preflight, for the imported-package
// deploy tests.
func testappManifest(name, scope string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
  version: 1.0.0
  revision: 1
platforms: [linux/amd64]
scope: %s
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
      exec: "{{ .Instance.Release }}/bin/app --config {{ .Instance.Shared }}/app.conf"
preflight:
  - clock: {}
health:
  readiness:
    exec:
      command: ["true"]
`, name, scope, name))
}

// importTestapp builds and imports a test systemd package (one fake
// artifact, one template) and returns the artifact's sha256.
func importTestapp(t *testing.T, st *store.Store, arts *artifact.Service, name, scope string) string {
	t.Helper()
	meta, err := arts.Put(context.Background(), "app-1.0.0.tgz", bytes.NewReader([]byte("fake app binaries")))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"app-1.0.0.tgz": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	archive := buildDeployArchive(t, map[string][]byte{
		"package.yaml":            testappManifest(name, scope),
		"artifacts.lock":          lockBytes,
		"templates/app.conf.tmpl": []byte("greeting={{ .Params.greeting }}\nversion={{ .Version }}\n"),
	})
	im := pkgimport.NewImporter(st, arts, true)
	p, err := im.ImportPackage(context.Background(), archive, nil)
	require.NoError(t, err)
	require.Equal(t, name+"-1.0.0-1", p.ID())
	return meta.SHA256
}

// --- tests ---

func TestBatchDeployCreatesPerNodeTasks(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	shas := putDockerArtifacts(t, st)
	c1, c2 := &baselineAgentClient{}, &baselineAgentClient{}
	svc := task.NewService(st, baselineSessions{
		"node-1": {client: c1},
		"node-2": {client: c2},
	}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
	saveNodeFacts(t, st, "node-2", "linux", "arm64")

	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_ids":   []string{"node-1", "node-2"},
		"params":     map[string]any{"data_root": "/srv/docker"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 2)
	for i, nodeID := range []string{"node-1", "node-2"} {
		require.Equal(t, nodeID, results[i].NodeID)
		require.NotEmpty(t, results[i].TaskID)
		require.Equal(t, store.TaskStatusPending, results[i].Status)
		require.Empty(t, results[i].Error)
		require.Empty(t, results[i].Note, "facts present: no platform fallback")
	}

	// One task per node, instance = package name, full systemd sequence.
	wantModules := []string{
		"artifact.fetch", "file.extract",
		"file.write", "file.write", "file.write",
		"release.switch",
		"systemd.install", "systemd.install",
		"systemd.start", "systemd.start",
		"health.wait",
	}
	for i, nodeID := range []string{"node-1", "node-2"} {
		stored, steps := storedBaselineSteps(t, st, results[i].TaskID)
		require.Equal(t, nodeID, stored.NodeID)
		require.Equal(t, "docker-engine", stored.Instance)
		require.Equal(t, wantModules, stepModules(steps))
		requireBaselineKeys(t, steps)
	}

	// Each node fetches its own architecture's artifact.
	_, steps1 := storedBaselineSteps(t, st, results[0].TaskID)
	_, steps2 := storedBaselineSteps(t, st, results[1].TaskID)
	var fetch1, fetch2 map[string]any
	require.NoError(t, json.Unmarshal(steps1[0].GetArgs(), &fetch1))
	require.NoError(t, json.Unmarshal(steps2[0].GetArgs(), &fetch2))
	require.Equal(t, shas["amd64"], fetch1["sha256"])
	require.Equal(t, shas["arm64"], fetch2["sha256"])
	require.Equal(t, dockerRelease+"/docker-29.9.3-amd64.tgz", fetch1["dest"])

	// Params override reached the rendered daemon.json.
	daemonArgs := findWriteStep(t, steps1, "shared/daemon.json")
	require.Contains(t, daemonArgs["content"], `"data-root": "/srv/docker"`)

	// release.switch points current at the release before install.
	require.Equal(t, "release.switch", steps1[5].GetId())
	var swArgs map[string]any
	require.NoError(t, json.Unmarshal(steps1[5].GetArgs(), &swArgs))
	require.Equal(t, dockerRelease, swArgs["release"])
	require.Equal(t, dockerCurrent, swArgs["current"])

	// containerd is installed and started before dockerd.
	require.Equal(t, "systemd.install:opsx-containerd.service", steps1[6].GetId())
	require.Equal(t, "systemd.install:opsx-docker.service", steps1[7].GetId())
	require.Equal(t, "systemd.start:opsx-containerd.service", steps1[8].GetId())
	require.Equal(t, "systemd.start:opsx-docker.service", steps1[9].GetId())

	// The package preflight (4 items) ran on each node before dispatch.
	for _, c := range []*baselineAgentClient{c1, c2} {
		probes := c.probes()
		require.Len(t, probes, 1)
		require.Len(t, probes[0].GetItems(), 4)
	}
	require.Eventually(t, func() bool { return c1.spec() != nil && c2.spec() != nil }, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, results[0].TaskID, c1.spec().GetTaskId())
	require.Equal(t, "docker-engine", c1.spec().GetInstance())

	// The middleware wrote exactly one package.deploy audit record.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "package.deploy", entries[0].Action)
	require.Equal(t, "package", entries[0].TargetType)
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
	require.NoError(t, audit.VerifyChain(ctx, st))

	// A second deploy conflicts on each node's instance lock (the first
	// tasks are still pending); the batch reports per-node errors.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_ids":   []string{"node-1", "node-2"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results = decodeDeployResults(t, w)
	require.Len(t, results, 2)
	for _, res := range results {
		require.Empty(t, res.TaskID)
		require.Contains(t, res.Error, "active task")
	}
}

func TestBatchDeployIsolatesFailures(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	putDockerArtifacts(t, st)
	okClient1, okClient3 := &baselineAgentClient{}, &baselineAgentClient{}
	// node-4's agent fails the kernel preflight check.
	badProbeClient := &baselineAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		outs := make([]*agentv1.ProbeOutcome, 0, len(req.GetItems()))
		for _, it := range req.GetItems() {
			o := &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true}
			if it.GetType() == "kernel" {
				o.Ok = false
				o.Message = "kernel 3.10 does not satisfy >=4.18"
			}
			outs = append(outs, o)
		}
		return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
	}}
	svc := task.NewService(st, baselineSessions{
		"node-1": {client: okClient1},
		"node-3": {client: okClient3},
		"node-4": {client: badProbeClient},
		// node-2 is offline: no session.
	}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOffline, "prod"))
	createTestNode(t, st, testAPINode("node-3", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-4", store.StatusOnline, "prod"))
	for _, id := range []string{"node-1", "node-2", "node-3", "node-4"} {
		saveNodeFacts(t, st, id, "linux", "amd64")
	}

	// One request mixes healthy nodes, an offline node, an unknown node
	// and a node whose preflight fails.
	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_ids":   []string{"node-1", "node-2", "ghost", "node-3", "node-4"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 5)

	byNode := make(map[string]deployNodeResult, len(results))
	for _, res := range results {
		byNode[res.NodeID] = res
	}
	// Healthy nodes proceed.
	for _, id := range []string{"node-1", "node-3"} {
		res := byNode[id]
		require.NotEmpty(t, res.TaskID, "node %s", id)
		require.Equal(t, store.TaskStatusPending, res.Status, "node %s", id)
		require.Empty(t, res.Error, "node %s", id)
	}
	// The offline node gets a failed task with the offline reason.
	offline := byNode["node-2"]
	require.NotEmpty(t, offline.TaskID)
	require.Equal(t, store.TaskStatusFailed, offline.Status)
	require.Contains(t, offline.Error, "offline")
	// The unknown node is a per-node error without a task.
	ghost := byNode["ghost"]
	require.Empty(t, ghost.TaskID)
	require.Equal(t, "node not found", ghost.Error)
	// The preflight-failing node gets a failed task naming the check.
	bad := byNode["node-4"]
	require.NotEmpty(t, bad.TaskID)
	require.Equal(t, store.TaskStatusFailed, bad.Status)
	require.Contains(t, bad.Error, "kernel")

	// The failed tasks carry task_failed events; the healthy ones are
	// dispatched and remain pending (the fake agents report no events).
	for _, res := range []deployNodeResult{offline, bad} {
		got, evs, err := svc.Get(ctx, res.TaskID)
		require.NoError(t, err)
		require.Equal(t, store.TaskStatusFailed, got.Status)
		require.Len(t, evs, 1)
		require.Equal(t, task.EventTaskFailed, evs[0].Type)
	}
	require.Eventually(t, func() bool { return okClient1.spec() != nil && okClient3.spec() != nil }, 2*time.Second, 10*time.Millisecond)
	require.Empty(t, badProbeClient.spec(), "failed preflight must not dispatch")
}

func TestDeployByGroup(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	putDockerArtifacts(t, st)
	svc := task.NewService(st, baselineSessions{
		"node-1": {client: &baselineAgentClient{}},
		"node-2": {client: &baselineAgentClient{}},
		"node-3": {client: &baselineAgentClient{}},
	}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-3", store.StatusOnline, "dev"))
	for _, id := range []string{"node-1", "node-2", "node-3"} {
		saveNodeFacts(t, st, id, "linux", "amd64")
	}

	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID,
		"group":      "prod",
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 2)
	require.Equal(t, "node-1", results[0].NodeID)
	require.Equal(t, "node-2", results[1].NodeID)
	for _, res := range results {
		require.NotEmpty(t, res.TaskID)
		require.Equal(t, store.TaskStatusPending, res.Status)
		require.Empty(t, res.Error)
	}
	// The dev node was not targeted.
	devTasks, err := svc.List(ctx, "node-3", "")
	require.NoError(t, err)
	require.Empty(t, devTasks)

	// Selector validation: both, neither, empty list, unknown group.
	for _, body := range []map[string]any{
		{"package_id": builtin.DockerPackageID, "node_ids": []string{"node-1"}, "group": "prod"},
		{"package_id": builtin.DockerPackageID},
		{"package_id": builtin.DockerPackageID, "node_ids": []string{}},
		{"package_id": builtin.DockerPackageID, "group": "no-such-group"},
	} {
		w = postTask(t, h, sess, "/api/v1/packages/deploy", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %v", body)
	}
}

func TestDeployPreviewNoSideEffects(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	putDockerArtifacts(t, st)
	client := &baselineAgentClient{}
	svc := task.NewService(st, baselineSessions{"node-1": {client: client}}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	before, err := svc.List(ctx, "", "")
	require.NoError(t, err)
	require.Empty(t, before)

	w := postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_id":    "node-1",
		"params":     map[string]any{"data_root": "/srv/docker"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	// No task created, no preflight probe, no dispatch.
	after, err := svc.List(ctx, "", "")
	require.NoError(t, err)
	require.Empty(t, after)
	require.Empty(t, client.probes())
	require.Nil(t, client.spec())

	// Request-level errors.
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "no-such-package", "node_id": "node-1",
	})
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID, "node_id": "no-such-node",
	})
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID,
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// The preview works without a task service; deploy then reports 501.
	h2 := NewRouter(st, RouterOptions{CSRFEnabled: true})
	w = postTask(t, h2, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID, "node_id": "node-1",
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	w = postTask(t, h2, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID, "node_ids": []string{"node-1"},
	})
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestDeployPreviewRendersFiles(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	shas := putDockerArtifacts(t, st)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: task.NewService(st, offlineSessions{}, nil)})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	w := postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_id":    "node-1",
		"params": map[string]any{
			"data_root":        "/srv/docker",
			"registry_mirrors": []string{"https://mirror.example.com"},
			"log_max_size":     "50m",
			"log_max_file":     5,
		},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	body := decodeDeployPreview(t, w)

	// Steps: the full rendered sequence, args as JSON objects.
	require.Len(t, body.Steps, 11)
	require.Equal(t, "artifact.fetch", body.Steps[0].Module)
	require.Equal(t, shas["amd64"], body.Steps[0].Args["sha256"])
	require.Equal(t, dockerRelease+"/docker-29.9.3-amd64.tgz", body.Steps[0].Args["dest"])
	require.Equal(t, "file.extract", body.Steps[1].Module)
	require.Equal(t, "release.switch", body.Steps[5].Module)
	require.Equal(t, dockerRelease, body.Steps[5].Args["release"])
	require.Equal(t, dockerCurrent, body.Steps[5].Args["current"])
	require.Equal(t, "health.wait", body.Steps[10].Module)

	// Files: daemon.json, containerd unit, main unit — all rendered once.
	require.Len(t, body.Files, 3)
	byPath := make(map[string]struct{ content, mode string }, len(body.Files))
	for _, f := range body.Files {
		require.NotContains(t, f.Content, "{{", "template syntax must be rendered away")
		byPath[f.Path] = struct{ content, mode string }{f.Content, f.Mode}
	}
	daemon, ok := byPath["/opt/opsx/apps/docker-engine/shared/daemon.json"]
	require.True(t, ok, "daemon.json must be rendered into the shared dir: %v", byPath)
	var daemonJSON map[string]any
	require.NoError(t, json.Unmarshal([]byte(daemon.content), &daemonJSON), "daemon.json must be valid JSON")
	require.Equal(t, "/srv/docker", daemonJSON["data-root"])
	require.Equal(t, []any{"https://mirror.example.com"}, daemonJSON["registry-mirrors"])
	logOpts, _ := daemonJSON["log-opts"].(map[string]any)
	require.Equal(t, "50m", logOpts["max-size"])
	require.Equal(t, "5", logOpts["max-file"])
	require.Equal(t, "0644", daemon.mode)

	containerd := byPath[dockerRelease+"/units/opsx-containerd.service"]
	require.Contains(t, containerd.content, "ExecStart="+dockerCurrent+"/bin/containerd")
	mainUnit := byPath[dockerRelease+"/units/opsx-docker.service"]
	require.Contains(t, mainUnit.content,
		"ExecStart="+dockerCurrent+"/bin/dockerd --config-file /opt/opsx/apps/docker-engine/shared/daemon.json")
	require.Contains(t, mainUnit.content, "opsx-containerd.service", "After must declare the containerd dependency")

	// Preflight: the package's four checks, rendered for the node.
	require.Len(t, body.Preflight, 4)
	types := make([]string, 0, len(body.Preflight))
	for _, item := range body.Preflight {
		types = append(types, item.Type)
	}
	require.Equal(t, []string{"kernel", "cgroup", "conflicts", "disk_free"}, types)
	require.Equal(t, ">=4.18", body.Preflight[0].Args["constraint"])
	require.Equal(t, "/srv/docker", body.Preflight[3].Args["path"], "disk_free path must render the params override")
	require.Equal(t, "5Gi", body.Preflight[3].Args["min"])
	require.Empty(t, body.Note, "facts present: no platform fallback")
}

func TestDeployImportedPackageTemplates(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	sha := importTestapp(t, st, arts, "testapp", "node")
	ctx := context.Background()

	// Import stored the templates/ contents as a JSON map.
	rec, err := st.GetPackage(ctx, "testapp-1.0.0-1")
	require.NoError(t, err)
	require.NotEmpty(t, rec.Templates)
	var storedTemplates map[string]string
	require.NoError(t, json.Unmarshal(rec.Templates, &storedTemplates))
	require.Equal(t, "greeting={{ .Params.greeting }}\nversion={{ .Version }}\n",
		storedTemplates["templates/app.conf.tmpl"])

	client := &baselineAgentClient{}
	svc := task.NewService(st, baselineSessions{"node-1": {client: client}}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	// Preview renders the stored template with the params override.
	w := postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "testapp-1.0.0-1",
		"node_id":    "node-1",
		"params":     map[string]any{"greeting": "howdy"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	body := decodeDeployPreview(t, w)
	require.Len(t, body.Files, 2) // app.conf + main unit
	require.Equal(t, "/opt/opsx/apps/testapp/shared/app.conf", body.Files[0].Path)
	require.Equal(t, "greeting=howdy\nversion=1.0.0\n", body.Files[0].Content)
	require.Equal(t, "artifact.fetch", body.Steps[0].Module)
	require.Equal(t, sha, body.Steps[0].Args["sha256"])
	require.Len(t, body.Preflight, 1)
	require.Equal(t, "clock", body.Preflight[0].Type)

	// Deploy uses the same stored templates.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "testapp-1.0.0-1",
		"node_ids":   []string{"node-1"},
		"params":     map[string]any{"greeting": "deployed"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.NotEmpty(t, results[0].TaskID)
	require.Equal(t, store.TaskStatusPending, results[0].Status)
	require.Empty(t, results[0].Error)

	stored, steps := storedBaselineSteps(t, st, results[0].TaskID)
	require.Equal(t, "testapp", stored.Instance)
	confArgs := findWriteStep(t, steps, "shared/app.conf")
	require.Equal(t, "greeting=deployed\nversion=1.0.0\n", confArgs["content"])
	unitArgs := findWriteStep(t, steps, "units/opsx-testapp.service")
	require.Contains(t, unitArgs["content"],
		"ExecStart=/opt/opsx/apps/testapp/releases/1.0.0-1/bin/app --config /opt/opsx/apps/testapp/shared/app.conf")

	// The imported package's clock preflight ran before dispatch.
	probes := client.probes()
	require.Len(t, probes, 1)
	require.Len(t, probes[0].GetItems(), 1)
	require.Equal(t, "clock", probes[0].GetItems()[0].GetType())
}

func TestDeployValidation(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	putDockerArtifacts(t, st)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	importTestapp(t, st, arts, "testapp-inst", "instance")
	svc := task.NewService(st, baselineSessions{
		"node-1":       {client: &baselineAgentClient{}},
		"node-riscv":   {client: &baselineAgentClient{}},
		"node-nofacts": {client: &baselineAgentClient{}},
	}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-riscv", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-nofacts", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
	saveNodeFacts(t, st, "node-riscv", "linux", "riscv64")
	// node-nofacts intentionally has no facts: platform fallback.

	// Missing/unknown package and malformed body.
	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{"node_ids": []string{"node-1"}})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "no-such-package", "node_ids": []string{"node-1"},
	})
	require.Equal(t, http.StatusNotFound, w.Code)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/deploy", strings.NewReader("{not json")), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID, "node_ids": []string{" "},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// The baseline package has neither systemd nor compose runtime: not deployable.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.BaselinePackageID, "node_ids": []string{"node-1"},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "no systemd or compose runtime")

	// scope:instance requires an explicit instance name.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "testapp-inst-1.0.0-1", "node_ids": []string{"node-1"},
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "instance is required")
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "testapp-inst-1.0.0-1", "node_id": "node-1",
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	// With an instance name the task uses it.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "testapp-inst-1.0.0-1", "node_ids": []string{"node-1"}, "instance": "inst-a",
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.Empty(t, results[0].Error)
	stored, err := st.GetTask(context.Background(), results[0].TaskID)
	require.NoError(t, err)
	require.Equal(t, "inst-a", stored.Instance)

	// Unsupported platform: per-node error in deploy, 400 in preview.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID, "node_ids": []string{"node-riscv"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results = decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.Empty(t, results[0].TaskID)
	require.Contains(t, results[0].Error, "does not support platform linux/riscv64")
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID, "node_id": "node-riscv",
	})
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Missing facts: linux/amd64 fallback recorded as a note, task created.
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID, "node_ids": []string{"node-nofacts"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results = decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.NotEmpty(t, results[0].TaskID)
	require.Empty(t, results[0].Error)
	require.Contains(t, results[0].Note, "defaulted to linux/amd64")
	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": builtin.DockerPackageID, "node_id": "node-nofacts",
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Contains(t, decodeDeployPreview(t, w).Note, "defaulted to linux/amd64")

	// Lock artifact present but bytes missing from the store: per-node
	// error before any task is created.
	setDockerLock(t, st, map[string]pkgformat.LockEntry{
		"docker-29.9.3-amd64.tgz": {SHA256: strings.Repeat("ab", 32), Size: 10, Arch: "amd64"},
	})
	w = postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID, "node_ids": []string{"node-1"},
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results = decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.Empty(t, results[0].TaskID)
	require.Contains(t, results[0].Error, "missing from store")
}

func TestScriptedDeployNeedsApproval(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	importTestapp(t, st, arts, "testapp", "node")
	ctx := context.Background()
	rec, err := st.GetPackage(ctx, "testapp-1.0.0-1")
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\nhooks:\n  backup: { builtin: postgres.dump }\n")...)
	require.NoError(t, st.PutPackage(ctx, rec))

	client := &baselineAgentClient{}
	svc := task.NewService(st, baselineSessions{"node-1": {client: client}}, nil)
	h := NewRouter(st, RouterOptions{Tasks: svc})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
	body := map[string]any{
		"package_id": "testapp-1.0.0-1",
		"node_ids":   []string{"node-1"},
		"params":     map[string]any{"greeting": "hi"},
	}

	w := postTask(t, h, sess, "/api/v1/packages/deploy", body)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"approval_required":true`)
	tasks, err := st.ListTasks(ctx, "", "")
	require.NoError(t, err)
	require.Empty(t, tasks)

	rec, err = st.GetPackage(ctx, "testapp-1.0.0-1")
	require.NoError(t, err)
	plain := bytes.ReplaceAll(rec.Manifest, []byte("\nhooks:\n  backup: { builtin: postgres.dump }\n"), nil)
	rec.Manifest = plain
	require.NoError(t, st.PutPackage(ctx, rec))
	w = postTask(t, h, sess, "/api/v1/packages/deploy", body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	tasks, err = st.ListTasks(ctx, "", "")
	require.NoError(t, err)
	require.Len(t, tasks, 1)
}

// TestDeployOpenAPICoverage keeps the hand-maintained spec in sync with
// the two deploy routes.
func TestDeployOpenAPICoverage(t *testing.T) {
	// TestDeployOpenAPICoverage keeps the hand-maintained spec in sync with
	// the two deploy routes.
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/packages/deploy"},
		{http.MethodPost, "/api/v1/packages/deploy/preview"},
	} {
		pathItem, ok := doc.Paths[rt.path]
		require.True(t, ok, "missing path %s", rt.path)
		opRaw, ok := pathItem[strings.ToLower(rt.method)]
		require.True(t, ok, "missing operation %s %s", rt.method, rt.path)
		var op struct {
			Responses map[string]json.RawMessage `json:"responses"`
		}
		require.NoError(t, json.Unmarshal(opRaw, &op))
		require.NotEmpty(t, op.Responses)
	}
}

func TestDeployIgnoreSoftPreflightSkipsOnlySoftProbes(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	putDockerArtifacts(t, st)
	c := &baselineAgentClient{}
	svc := task.NewService(st, baselineSessions{"node-1": {client: c}}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id":            builtin.DockerPackageID,
		"node_ids":              []string{"node-1"},
		"ignore_soft_preflight": true,
	})
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.Empty(t, results[0].Error)

	// Confirm soft probes (disk_free, kernel) were skipped while hard blockers
	// (cgroup, conflicts) were still executed on the agent.
	seen := map[string]bool{}
	for _, req := range c.probes() {
		for _, item := range req.Items {
			seen[item.Type] = true
		}
	}
	require.False(t, seen["disk_free"], "soft preflight disk_free should be skipped")
	require.False(t, seen["kernel"], "soft preflight kernel should be skipped")
	require.True(t, seen["cgroup"], "hard preflight cgroup must still run")
	require.True(t, seen["conflicts"], "hard preflight conflicts must still run")
}
