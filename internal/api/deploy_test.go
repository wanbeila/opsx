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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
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

// fakeSSHDeployClient records SSH deploy operations for unit tests without
// opening any network sockets.
type fakeSSHDeployClient struct {
	mu           sync.Mutex
	probedItems  []pkgformat.PreflightItem
	probeResults []sshdeploy.PreflightResult
	probeErr     error

	deployInputs            []sshdeploy.DeployInput
	deployErr               error
	failDeployIf            func(sshdeploy.DeployInput) error
	failAfterSwitch         bool
	deployHold              chan struct{}
	deployEntered           chan struct{}
	actionErr               error
	beforeActionReturn      func()
	rollbackCalls           int
	rollbackErr             error
	rollbackVerifyErr       error
	rollbackVerifyFailAfter int

	dockerInstalls []struct {
		mirror   string
		dataRoot string
	}
	dockerErr error

	statusDir    string
	statusRes    []sshdeploy.ContainerStatus
	statusByDir  map[string][]sshdeploy.ContainerStatus
	statusErr    error
	occupiedPort map[int]string

	activeRelease    sshdeploy.ActiveRelease
	activeReleaseErr error
	imageIDs         map[string]string

	logsDir  string
	logsTail int
	logsOut  string
	logsErr  error
}

func (f *fakeSSHDeployClient) Close() error { return nil }

func (f *fakeSSHDeployClient) RunPriv(_ context.Context, _ string) (string, error) {
	return "", nil
}

func (f *fakeSSHDeployClient) Probe(_ context.Context, items []pkgformat.PreflightItem) ([]sshdeploy.PreflightResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probedItems = append(f.probedItems, items...)
	if f.probeErr != nil {
		return nil, f.probeErr
	}
	if len(f.probeResults) > 0 {
		return f.probeResults, nil
	}
	res := make([]sshdeploy.PreflightResult, 0, len(items))
	for i, it := range items {
		ok, msg := true, "ok"
		if it.Type == "port_free" && len(f.occupiedPort) > 0 {
			var args struct {
				Port int `json:"port"`
			}
			_ = json.Unmarshal(it.Args, &args)
			if owner, taken := f.occupiedPort[args.Port]; taken {
				ok = false
				msg = fmt.Sprintf("port %d is in use", args.Port)
				if owner != "" {
					msg += " by " + owner
				}
			}
		}
		res = append(res, sshdeploy.PreflightResult{
			ID:      fmt.Sprintf("%s-%d", it.Type, i),
			Type:    it.Type,
			OK:      ok,
			Message: msg,
		})
	}
	return res, nil
}

func (f *fakeSSHDeployClient) DeployCompose(_ context.Context, in sshdeploy.DeployInput) error {
	f.mu.Lock()
	f.deployInputs = append(f.deployInputs, in)
	err := f.deployErr
	if f.failDeployIf != nil {
		if ferr := f.failDeployIf(in); ferr != nil {
			err = ferr
		}
	}
	hold, entered := f.deployHold, f.deployEntered
	f.mu.Unlock()
	if entered != nil {
		select {
		case <-entered:
		default:
			close(entered)
		}
	}
	if hold != nil {
		<-hold
	}
	if in.Emit != nil {
		in.Emit("prepare", "准备实例目录 "+in.DeployRoot+"/"+in.Instance)
		if err == nil || f.failAfterSwitch {
			in.Emit("compose.activate", "候选配置已就绪，切换到实例目录")
			in.Emit("compose.up", "启动 Compose 实例 "+in.Instance)
			in.Emit("compose.up", "Container "+in.Instance+" Started")
		}
	}
	return err
}

func (f *fakeSSHDeployClient) ReadActiveRelease(_ context.Context, _ string) (sshdeploy.ActiveRelease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.activeReleaseErr != nil {
		return sshdeploy.ActiveRelease{}, f.activeReleaseErr
	}
	if f.activeRelease.Version == "" && f.activeRelease.Instance == "" {
		return sshdeploy.ActiveRelease{}, sshdeploy.ErrActiveReleaseMissing
	}
	return f.activeRelease, nil
}

func (f *fakeSSHDeployClient) ContainerImageID(_ context.Context, containerName string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id, ok := f.imageIDs[containerName]; ok {
		return id, nil
	}
	for svc, id := range f.activeRelease.Images {
		if strings.Contains(containerName, svc) {
			return id, nil
		}
	}
	return "", fmt.Errorf("no image id for %s", containerName)
}

func (f *fakeSSHDeployClient) ComposeStatus(_ context.Context, instanceDir string) ([]sshdeploy.ContainerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusDir = instanceDir
	if f.statusByDir != nil {
		if res, ok := f.statusByDir[instanceDir]; ok {
			return res, f.statusErr
		}
	}
	return f.statusRes, f.statusErr
}

func (f *fakeSSHDeployClient) ComposeLogs(_ context.Context, instanceDir string, tail int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logsDir = instanceDir
	f.logsTail = tail
	return f.logsOut, f.logsErr
}

func (f *fakeSSHDeployClient) ComposeAction(_ context.Context, _ string, _ string, _ bool) (string, error) {
	if f.beforeActionReturn != nil {
		f.beforeActionReturn()
	}
	return "ok", f.actionErr
}

func (f *fakeSSHDeployClient) RollbackCompose(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rollbackCalls++
	if f.rollbackErr != nil {
		return "", f.rollbackErr
	}
	return "rolled back", nil
}

func (f *fakeSSHDeployClient) RollbackAndVerify(_ context.Context, _ string, _ *sshdeploy.HealthCheck) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rollbackCalls++
	if f.rollbackErr != nil {
		return f.rollbackErr
	}
	if f.rollbackVerifyFailAfter > 0 {
		if f.rollbackCalls > f.rollbackVerifyFailAfter {
			if f.rollbackVerifyErr != nil {
				return f.rollbackVerifyErr
			}
			return fmt.Errorf("node rollback probe failed")
		}
		return nil
	}
	return f.rollbackVerifyErr
}

func (f *fakeSSHDeployClient) rollbackCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rollbackCalls
}

func (f *fakeSSHDeployClient) InstallDockerOnline(_ context.Context, mirror, dataRoot string, emit func(string)) error {
	return f.InstallDockerOnlineWithOptions(context.Background(), sshdeploy.DockerInstallOptions{Mirror: mirror, DataRoot: dataRoot}, emit)
}

func (f *fakeSSHDeployClient) InstallDockerOnlineWithOptions(_ context.Context, opts sshdeploy.DockerInstallOptions, emit func(string)) error {
	f.mu.Lock()
	f.dockerInstalls = append(f.dockerInstalls, struct {
		mirror   string
		dataRoot string
	}{mirror: opts.Mirror, dataRoot: opts.DataRoot})
	err := f.dockerErr
	f.mu.Unlock()
	if emit != nil {
		emit("安装 Docker CE (" + opts.Mirror + ")")
		emit("Docker 27.1.0 / Compose 2.29.1 安装并启动完成")
	}
	return err
}

func (f *fakeSSHDeployClient) InstallDockerOffline(_ context.Context, art sshdeploy.ArtifactUpload, opts sshdeploy.DockerInstallOptions, emit func(string)) error {
	f.mu.Lock()
	f.dockerInstalls = append(f.dockerInstalls, struct {
		mirror   string
		dataRoot string
	}{mirror: "offline:" + art.Name, dataRoot: opts.DataRoot})
	err := f.dockerErr
	f.mu.Unlock()
	if emit != nil {
		emit("离线安装 Docker (" + art.Name + ")")
	}
	return err
}

func TestDeployPreviewOnSSHNodeRunsSSHPreflight(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, MasterKey: mk})
	sess := newSession(t, st)

	sshPass := "SSH-Preview-Secret!2026"
	// Create a stored-credential SSH node.
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-node-1",
		"hostname":        "edge-ssh-01",
		"group":           "prod",
		"host":            "10.20.0.11",
		"port":            22,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
		"deploy_root":     "/srv/apps",
	})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	fake := &fakeSSHDeployClient{}
	var dialedConn sshdeploy.ConnParams
	origDial := sshDeployDialFn
	sshDeployDialFn = func(_ context.Context, p sshdeploy.ConnParams) (sshDeployClient, string, error) {
		dialedConn = p
		return fake, "SHA256:testfp", nil
	}
	t.Cleanup(func() { sshDeployDialFn = origDial })

	w = postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_id":    "ssh-node-1",
		"instance":   "web-edge",
		"runtime":    "compose",
		"params":     map[string]any{"http_port": 8088},
		"check_env":  true,
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), sshPass)

	var resp struct {
		Runtime          string `json:"runtime"`
		PreflightOK      bool   `json:"preflight_ok"`
		PreflightResults []struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			OK      bool   `json:"ok"`
			Message string `json:"message"`
		} `json:"preflight_results"`
		Files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"files"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, "compose", resp.Runtime)
	require.True(t, resp.PreflightOK)
	require.Equal(t, "10.20.0.11", dialedConn.Host)
	require.Equal(t, sshPass, dialedConn.Password)

	probedTypes := map[string]bool{}
	for _, r := range resp.PreflightResults {
		probedTypes[r.Type] = true
		require.True(t, r.OK)
	}
	require.True(t, probedTypes["docker_ready"], "compose preview on SSH node must probe docker_ready")
	require.True(t, probedTypes["port_free"], "nginx preview must probe port_free")
	require.False(t, probedTypes["policy_manage"], "SSH agentless mode must not probe policy_manage")

	// Rendered compose file must reference the SSH node's deploy_root.
	foundCompose := false
	for _, f := range resp.Files {
		if strings.HasSuffix(f.Path, "/docker-compose.yml") {
			foundCompose = true
			require.Equal(t, "/srv/apps/web-edge/docker-compose.yml", f.Path)
			require.Contains(t, f.Content, "/srv/apps/web-edge/shared/default.conf")
		}
	}
	require.True(t, foundCompose, "expected rebased docker-compose.yml in preview files")
}

func TestDeployOnSSHNodeCreatesTaskAndStreamsEvents(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	require.NoError(t, builtin.Register(context.Background(), st))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, Artifacts: arts, MasterKey: mk})
	sess := newSession(t, st)
	ctx := context.Background()

	oneShotPass := "OneShot-SSH-TopSecret!9988"
	regPass := "Registry-Secret-Pass!7766"

	// Configure a container registry matching nginx images to verify secret redaction.
	wReg := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/registries", map[string]any{
		"name":     "corp-swr",
		"server":   "swr.example.com",
		"prefix":   "swr.example.com",
		"username": "ci-pull",
		"password": regPass,
	})
	require.Equal(t, http.StatusCreated, wReg.Code, wReg.Body.String())

	// Create an ephemeral SSH node.
	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-ephem-1",
		"hostname":        "cloud-ssh-01",
		"group":           "prod",
		"host":            "10.30.0.21",
		"port":            22,
		"user":            "ubuntu",
		"auth_type":       "password",
		"credential_mode": "ephemeral",
		"deploy_root":     "/opt/apps",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	fake := &fakeSSHDeployClient{
		statusRes: []sshdeploy.ContainerStatus{
			{Name: "web-01-nginx-1", Service: "nginx", State: "running", Status: "Up 2 minutes", Ports: "0.0.0.0:8080->80/tcp"},
		},
		logsOut: "nginx ready password=" + oneShotPass + "\n",
	}
	origDial := sshDeployDialFn
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:ephemfp", nil
	}
	t.Cleanup(func() { sshDeployDialFn = origDial })

	reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
	// 1. Deploy nginx compose package with ignore_soft_preflight=true and one-shot ssh_credentials.
	w := approvedPackageDeploy(t, h, st, sess, reviewer, map[string]any{
		"package_id":            "nginx-1.27.3-1",
		"node_ids":              []string{"ssh-ephem-1"},
		"instance":              "web-01",
		"runtime":               "compose",
		"ignore_soft_preflight": true,
		"params": map[string]any{
			"image":     "swr.example.com/ops/nginx:1.27",
			"http_port": 8080,
		},
		"ssh_credentials": map[string]any{
			"ssh-ephem-1": map[string]any{
				"auth_type": "password",
				"password":  oneShotPass,
			},
		},
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), oneShotPass)
	require.NotContains(t, w.Body.String(), regPass)
	results := decodeDeployResults(t, w)
	require.Len(t, results, 1)
	require.NotEmpty(t, results[0].TaskID)
	require.Empty(t, results[0].Error)

	taskID := results[0].TaskID
	require.Eventually(t, func() bool {
		got, err := st.GetTask(ctx, taskID)
		return err == nil && got.Status == store.TaskStatusSucceeded
	}, 3*time.Second, 20*time.Millisecond)

	// Verify persisted task spec & events contain full lifecycle and ZERO secrets.
	storedTask, evs, err := svc.Get(ctx, taskID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, storedTask.Status)
	require.NotContains(t, string(storedTask.Spec), oneShotPass)
	require.NotContains(t, string(storedTask.Spec), regPass)

	evTypes := map[string]bool{}
	for _, ev := range evs {
		evTypes[ev.Type] = true
		require.NotContains(t, ev.Message, oneShotPass)
		require.NotContains(t, ev.Message, regPass)
	}
	require.True(t, evTypes[task.EventTaskStarted])
	require.True(t, evTypes["step_started"])
	require.True(t, evTypes["step_succeeded"])
	require.True(t, evTypes[task.EventTaskSucceeded])

	// Verify ignore_soft_preflight skipped disk_free while keeping hard checks.
	fake.mu.Lock()
	probed := append([]pkgformat.PreflightItem(nil), fake.probedItems...)
	deployInputs := append([]sshdeploy.DeployInput(nil), fake.deployInputs...)
	fake.mu.Unlock()
	seenProbes := map[string]bool{}
	for _, p := range probed {
		seenProbes[p.Type] = true
	}
	require.False(t, seenProbes["disk_free"], "soft preflight disk_free must be skipped")
	require.True(t, seenProbes["docker_ready"], "hard preflight docker_ready must run")
	require.True(t, seenProbes["port_free"], "hard preflight port_free must run")
	require.Len(t, deployInputs, 1)
	require.Equal(t, "web-01", deployInputs[0].Instance)
	require.Equal(t, "/opt/apps", deployInputs[0].DeployRoot)
	require.Len(t, deployInputs[0].Registries, 1)
	require.Equal(t, "swr.example.com", deployInputs[0].Registries[0].Server)

	// Verify handler-owned package.deploy audit entry has zero secrets.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var deployAudit *audit.StoredEntry
	for i := range entries {
		require.NotContains(t, entries[i].Params, oneShotPass, "audit must never contain SSH password")
		require.NotContains(t, entries[i].Params, regPass, "audit must never contain registry password")
		require.NotContains(t, entries[i].Params, "ssh_credentials")
		if entries[i].Action == "package.deploy" {
			e := entries[i]
			deployAudit = &e
		}
	}
	require.NotNil(t, deployAudit, "expected package.deploy audit entry")
	require.Equal(t, "success", deployAudit.Result)
	var auditParams map[string]any
	require.NoError(t, json.Unmarshal([]byte(deployAudit.Params), &auditParams))
	require.Equal(t, "nginx-1.27.3-1", auditParams["package_id"])
	require.Equal(t, "web-01", auditParams["instance"])
	require.Equal(t, "direct", auditParams["delivery_mode"])
	require.Equal(t, true, auditParams["ignore_soft_preflight"])

	// 2. Deploy docker-engine online over SSH -> calls InstallDockerOnline.
	wDocker := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": builtin.DockerPackageID,
		"node_ids":   []string{"ssh-ephem-1"},
		"params": map[string]any{
			"install_mode": "online",
			"mirror":       "aliyun",
			"data_root":    "/srv/docker",
		},
		"ssh_credentials": map[string]any{
			"ssh-ephem-1": map[string]any{
				"auth_type": "password",
				"password":  oneShotPass,
			},
		},
	})
	require.Equal(t, http.StatusOK, wDocker.Code, wDocker.Body.String())
	dockerResults := decodeDeployResults(t, wDocker)
	require.Len(t, dockerResults, 1)
	require.NotEmpty(t, dockerResults[0].TaskID)
	require.Eventually(t, func() bool {
		got, err := st.GetTask(ctx, dockerResults[0].TaskID)
		return err == nil && got.Status == store.TaskStatusSucceeded
	}, 3*time.Second, 20*time.Millisecond)
	fake.mu.Lock()
	require.Len(t, fake.dockerInstalls, 1)
	require.Equal(t, "aliyun", fake.dockerInstalls[0].mirror)
	require.Equal(t, "/srv/docker", fake.dockerInstalls[0].dataRoot)
	fake.mu.Unlock()

	// 2b. Deploy redis compose package with a secret parameter value and verify
	// that rendered file.write content in tasks.spec and GET /api/v1/tasks/{id}
	// never leaks the plaintext secret while DeployCompose still receives it.
	redisPass := "Redis-App-Secret!4455"
	wRedis := approvedPackageDeploy(t, h, st, sess, reviewer, map[string]any{
		"package_id": "redis-7.4.2-1",
		"node_ids":   []string{"ssh-ephem-1"},
		"runtime":    "compose",
		"params": map[string]any{
			"password": redisPass,
		},
		"ssh_credentials": map[string]any{
			"ssh-ephem-1": map[string]any{
				"auth_type": "password",
				"password":  oneShotPass,
			},
		},
	})
	require.Equal(t, http.StatusOK, wRedis.Code, wRedis.Body.String())
	redisResults := decodeDeployResults(t, wRedis)
	require.Len(t, redisResults, 1)
	require.Empty(t, redisResults[0].Error)
	redisTaskID := redisResults[0].TaskID
	require.NotEmpty(t, redisTaskID)

	require.Eventually(t, func() bool {
		got, err := st.GetTask(ctx, redisTaskID)
		return err == nil && got.Status == store.TaskStatusSucceeded
	}, 3*time.Second, 20*time.Millisecond)

	redisStored, redisEvs, err := svc.Get(ctx, redisTaskID)
	require.NoError(t, err)
	secretNames, err := st.ListSecretNames(ctx, "dep:")
	require.NoError(t, err)
	require.Empty(t, secretNames, "ephemeral SSH deployments must not bind managed passwords")
	require.NotContains(t, string(redisStored.Spec), redisPass, "stored tasks.spec must redact secret param rendered in file.write content")
	require.NotContains(t, string(redisStored.Spec), oneShotPass)
	// Terminal event must already be present as soon as status is terminal.
	require.NotEmpty(t, redisEvs)
	require.Equal(t, task.EventTaskSucceeded, redisEvs[len(redisEvs)-1].Type)

	wTaskGet := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/tasks/"+redisTaskID, nil)
	require.Equal(t, http.StatusOK, wTaskGet.Code, wTaskGet.Body.String())
	require.NotContains(t, wTaskGet.Body.String(), redisPass, "GET /api/v1/tasks/{id} must not expose rendered secret param")
	require.NotContains(t, wTaskGet.Body.String(), oneShotPass)

	// Verify DeployCompose itself still received the real rendered password.
	fake.mu.Lock()
	var lastCompose sshdeploy.DeployInput
	if len(fake.deployInputs) > 0 {
		lastCompose = fake.deployInputs[len(fake.deployInputs)-1]
	}
	fake.mu.Unlock()
	foundRedisCompose := false
	for _, f := range lastCompose.Files {
		if strings.HasSuffix(f.Path, "/docker-compose.yml") {
			foundRedisCompose = true
			require.Contains(t, f.Content, redisPass)
		}
	}
	require.True(t, foundRedisCompose, "expected redis docker-compose.yml in DeployCompose input")

	// 2c. Failed SSH deploy must persist task_failed event BEFORE transitioning
	// task status to failed.
	fake.mu.Lock()
	fake.deployErr = fmt.Errorf("compose up failed with password=%s", oneShotPass)
	fake.mu.Unlock()
	t.Cleanup(func() {
		fake.mu.Lock()
		fake.deployErr = nil
		fake.mu.Unlock()
	})
	wFail := approvedPackageDeploy(t, h, st, sess, reviewer, map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_ids":   []string{"ssh-ephem-1"},
		"instance":   "web-fail",
		"runtime":    "compose",
		"ssh_credentials": map[string]any{
			"ssh-ephem-1": map[string]any{
				"auth_type": "password",
				"password":  oneShotPass,
			},
		},
	})
	require.Equal(t, http.StatusOK, wFail.Code, wFail.Body.String())
	failResults := decodeDeployResults(t, wFail)
	require.Len(t, failResults, 1)
	failTaskID := failResults[0].TaskID
	require.NotEmpty(t, failTaskID)
	require.Eventually(t, func() bool {
		got, err := st.GetTask(ctx, failTaskID)
		return err == nil && got.Status == store.TaskStatusFailed
	}, 3*time.Second, 5*time.Millisecond)
	_, failEvs, err := svc.Get(ctx, failTaskID)
	require.NoError(t, err)
	require.NotEmpty(t, failEvs)
	require.Equal(t, task.EventTaskFailed, failEvs[len(failEvs)-1].Type)
	for _, ev := range failEvs {
		require.NotContains(t, ev.Message, oneShotPass)
	}
	fake.mu.Lock()
	fake.deployErr = nil
	fake.mu.Unlock()

	// 3. SSH Compose status & logs endpoints with one-shot credentials.
	wStatus := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh-ephem-1/ssh-compose/status", map[string]any{
		"instance":  "web-01",
		"auth_type": "password",
		"password":  oneShotPass,
	})
	require.Equal(t, http.StatusOK, wStatus.Code, wStatus.Body.String())
	require.Contains(t, wStatus.Body.String(), "web-01-nginx-1")

	wLogs := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh-ephem-1/ssh-compose/logs", map[string]any{
		"instance":  "web-01",
		"tail":      50,
		"auth_type": "password",
		"password":  oneShotPass,
	})
	require.Equal(t, http.StatusOK, wLogs.Code, wLogs.Body.String())
	require.NotContains(t, wLogs.Body.String(), oneShotPass, "logs must scrub SSH secret")
	require.Equal(t, 50, fake.logsTail)

	// 4. Disabling direct delivery mode blocks POST /api/v1/packages/deploy with 403.
	require.NoError(t, st.PutSetting(ctx, SettingAllowedDeliveryModes, "export_bundle"))
	wBlocked := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_ids":   []string{"ssh-ephem-1"},
		"instance":   "web-02",
		"ssh_credentials": map[string]any{
			"ssh-ephem-1": map[string]any{"auth_type": "password", "password": oneShotPass},
		},
	})
	require.Equal(t, http.StatusForbidden, wBlocked.Code, wBlocked.Body.String())
}

func TestDeployRejectsEphemeralSSHNodeWithoutCredentials(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, MasterKey: mk})
	sess := newSession(t, st)
	ctx := context.Background()

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-ephem-nocred",
		"hostname":        "ephem-host",
		"group":           "prod",
		"host":            "10.40.0.10",
		"port":            22,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "ephemeral",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	// Deploy without ssh_credentials -> 400 and no task created.
	w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_ids":   []string{"ssh-ephem-nocred"},
		"instance":   "web-nocred",
	})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, strings.ToLower(w.Body.String()), "credential")
	tasks, err := st.ListTasks(ctx, "ssh-ephem-nocred", "")
	require.NoError(t, err)
	require.Empty(t, tasks)

	// Preview with check_env: true without ssh_credentials -> 400.
	wPrev := postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_id":    "ssh-ephem-nocred",
		"instance":   "web-nocred",
		"check_env":  true,
	})
	require.Equal(t, http.StatusBadRequest, wPrev.Code, wPrev.Body.String())

	// Preview without check_env does not need credentials -> 200.
	wPrevNoCheck := postTask(t, h, sess, "/api/v1/packages/deploy/preview", map[string]any{
		"package_id": "nginx-1.27.3-1",
		"node_id":    "ssh-ephem-nocred",
		"instance":   "web-nocred",
		"check_env":  false,
	})
	require.Equal(t, http.StatusOK, wPrevNoCheck.Code, wPrevNoCheck.Body.String())

	// GET ssh-compose/status on ephemeral node without creds -> 400.
	wStatus := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/nodes/ssh-ephem-nocred/ssh-compose/status?instance=web-nocred", nil)
	require.Equal(t, http.StatusBadRequest, wStatus.Code, wStatus.Body.String())
}

func TestSSHDeploymentLifecycleActionsRollbackAndSync(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	ctx := context.Background()
	require.NoError(t, builtin.Register(ctx, st))
	taskSvc := task.NewService(st, offlineSessions{}, nil)
	depSvc := deployment.NewService(st, taskSvc, offlineSessions{}, nil, nil, nil, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: taskSvc, Deployments: depSvc, MasterKey: mk})
	sess := newSession(t, st)

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-life-1",
		"hostname":        "edge-life-01",
		"group":           "prod",
		"host":            "10.50.0.10",
		"port":            22,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        "SSH-Life-Pass!2026",
		"deploy_root":     "/opt/apps",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	fake := &fakeSSHDeployClient{
		statusRes: []sshdeploy.ContainerStatus{
			{Name: "web-1", Service: "web", State: "running", Status: "Up 2 minutes (healthy)"},
		},
		activeRelease: sshdeploy.ActiveRelease{
			Instance:  "web-life",
			PackageID: "nginx-1.27.3-1",
			Version:   "1.27.3",
			Images:    map[string]string{"web": "sha256:nginx"},
		},
		imageIDs: map[string]string{"web-1": "sha256:nginx"},
	}
	origDial := sshDeployDialFn
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:lifefp", nil
	}
	t.Cleanup(func() { sshDeployDialFn = origDial })

	dp, _, err := loadDeployPackage(ctx, st, "nginx-1.27.3-1")
	require.NoError(t, err)
	recordInstalledApp(ctx, st, "web-life", dp, "ssh-life-1", "compose", "/opt/apps/web-life", store.DeploymentNodeStatusPushed, map[string]any{"http_port": 8088})
	dep, err := st.GetDeploymentByName(ctx, "web-life")
	require.NoError(t, err)

	// 1. Sync status reconciles pushed -> running.
	wSync := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/sync-status", map[string]any{})
	require.Equal(t, http.StatusOK, wSync.Code, wSync.Body.String())
	dn, err := st.GetDeploymentNode(ctx, dep.ID, "ssh-life-1")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusRunning, dn.Status)

	// 2. Stop action updates status -> stopped.
	wStop := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/actions", map[string]any{"action": "stop"})
	require.Equal(t, http.StatusOK, wStop.Code, wStop.Body.String())
	dn, err = st.GetDeploymentNode(ctx, dep.ID, "ssh-life-1")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusStopped, dn.Status)

	// 3. Restart action updates status -> running.
	wRestart := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/actions", map[string]any{"action": "restart"})
	require.Equal(t, http.StatusOK, wRestart.Code, wRestart.Body.String())
	dn, err = st.GetDeploymentNode(ctx, dep.ID, "ssh-life-1")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusRunning, dn.Status)

	// 4. SSH rollback restores previous version and marks rolled_back.
	dn.PreviousVersion = "1.26.0"
	dn.PreviousReleaseDir = "/opt/apps/web-life"
	require.NoError(t, st.UpsertDeploymentNode(ctx, dn))
	wRb := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/rollback", map[string]any{})
	require.Equal(t, http.StatusOK, wRb.Code, wRb.Body.String())
	dn, err = st.GetDeploymentNode(ctx, dep.ID, "ssh-life-1")
	require.NoError(t, err)
	require.Equal(t, "1.26.0", dn.CurrentVersion)
	require.Empty(t, dn.PreviousVersion)
	require.Equal(t, store.DeploymentNodeStatusRolledBack, dn.Status)

	// 5. Uninstall action requires deployment.delete approval when enabled, and tears down stack once allowed.
	wAppr := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/actions", map[string]any{"action": "uninstall", "remove_volumes": true})
	require.Equal(t, http.StatusAccepted, wAppr.Code, wAppr.Body.String())
	require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, ""))
	wUninst := postTask(t, h, sess, "/api/v1/deployments/"+dep.ID+"/actions", map[string]any{"action": "uninstall", "remove_volumes": true})
	require.Equal(t, http.StatusOK, wUninst.Code, wUninst.Body.String())
	_, err = st.GetDeployment(ctx, dep.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestNginxSSHMounts(t *testing.T) {
	ctx, st := t.Context(), openTestStore(t)
	require.NoError(t, builtin.Register(ctx, st))
	dp, _, err := loadDeployPackage(ctx, st, builtin.NginxPackageID)
	require.NoError(t, err)
	node := store.Node{}
	node.SSH.DeployRoot = "/opt/apps"
	render := func(params map[string]any) map[string]any {
		t.Helper()
		_, files, _, err := buildSSHComposePlan(dp, node, "amd64", "web", params, nil)
		require.NoError(t, err)
		for _, f := range files {
			if f.Path == "/opt/apps/web/docker-compose.yml" {
				var doc map[string]any
				require.NoError(t, yaml.Unmarshal([]byte(f.Content), &doc))
				return doc
			}
		}
		t.Fatal("missing compose file")
		return nil
	}
	params := mergeDeployParams(dp.pkg, "amd64", nil)
	require.Equal(t, "bind", params["html_storage"])
	delete(params, "html_storage")
	delete(params, "bind")
	const conf = "/opt/apps/web/shared/default.conf:/etc/nginx/conf.d/default.conf:ro"
	doc := render(params)
	service := doc["services"].(map[string]any)["nginx"].(map[string]any)
	require.Equal(t, []any{"8080:80"}, service["ports"])
	require.Equal(t, []any{conf, "/data/opsx-nginx/html:/usr/share/nginx/html"}, service["volumes"])
	require.NotContains(t, doc, "volumes")
	params["image"] = `my"repo/$img:1`
	params["data_dir"] = `/data/quote"\$a#x`
	params["bind"] = "127.0.0.1"
	doc = render(params)
	service = doc["services"].(map[string]any)["nginx"].(map[string]any)
	require.Equal(t, `my"repo/$$img:1`, service["image"])
	require.Equal(t, []any{"127.0.0.1:8080:80"}, service["ports"])
	require.Equal(t, []any{conf, `/data/quote"\$$a#x/html:/usr/share/nginx/html`}, service["volumes"])
	params["html_storage"] = "volume"
	doc = render(params)
	service = doc["services"].(map[string]any)["nginx"].(map[string]any)
	require.Equal(t, []any{conf, map[string]any{"type": "volume", "source": "site_html", "target": "/usr/share/nginx/html", "volume": map[string]any{"nocopy": true}}}, service["volumes"])
	require.Equal(t, map[string]any{"site_html": map[string]any{"driver": "local"}}, doc["volumes"])
	params["bind"] = "::1"
	steps, _, _, err := buildSSHComposePlan(dp, node, "amd64", "web", params, nil)
	require.NoError(t, err)
	require.Equal(t, "[::1]:8080", extractSSHHealthCheck(steps).Addr)
	params["bind"] = "127.0.0.1"
	dp.rec.SignerKeyID = "other"
	_, _, _, err = buildSSHComposePlan(dp, node, "amd64", "web", params, nil)
	require.Error(t, err)
	dp.rec.SignerKeyID = builtin.TrustBuiltin
	for _, bad := range []any{"", "external", nil, 1} {
		params["html_storage"] = bad
		_, _, _, err := buildSSHComposePlan(dp, node, "amd64", "web", params, nil)
		require.Error(t, err)
	}
	params["html_storage"] = "bind"
	for _, bad := range []any{false, nil, "127.0.0.1:33"} {
		params["bind"] = bad
		_, _, _, err = buildSSHComposePlan(dp, node, "amd64", "web", params, nil)
		require.Error(t, err)
	}
}

type nginxDockerClient struct {
	fakeSSHDeployClient
	volumes, projectIDs, users, volume, container string
	probeErrDocker                                error
	beforeUp                                      func()
}

func (c *nginxDockerClient) DeployCompose(ctx context.Context, in sshdeploy.DeployInput) error {
	if c.beforeUp != nil {
		c.beforeUp()
	}
	if in.BeforeUp != nil {
		if err := in.BeforeUp(ctx); err != nil {
			return err
		}
	}
	return c.fakeSSHDeployClient.DeployCompose(ctx, in)
}

func (c *nginxDockerClient) RunPriv(_ context.Context, cmd string) (string, error) {
	if c.probeErrDocker != nil {
		return "", c.probeErrDocker
	}
	switch {
	case strings.HasPrefix(cmd, "docker volume ls ") && strings.Contains(cmd, "name=web_site_html"):
		return c.volumes, nil
	case strings.HasPrefix(cmd, "docker ps ") && (strings.Contains(cmd, "label=com.docker.compose.project=web") || strings.Contains(cmd, "label=com.docker.compose.project=old")):
		return c.projectIDs, nil
	case strings.HasPrefix(cmd, "docker ps ") && strings.Contains(cmd, "volume=web_site_html"):
		return c.users, nil
	case strings.HasPrefix(cmd, "docker volume inspect ") && strings.Contains(cmd, "web_site_html"):
		return c.volume, nil
	case strings.HasPrefix(cmd, "docker inspect --type container ") && strings.Contains(cmd, c.projectIDs):
		return c.container, nil
	}
	return "", fmt.Errorf("unexpected Docker probe")
}

func TestNginxSSHVolumeOwnership(t *testing.T) {
	ctx, st, key := t.Context(), openTestStore(t), testMasterKey(t)
	require.NoError(t, builtin.Register(ctx, st))
	tasks := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{Tasks: tasks, MasterKey: key})
	admin := newSession(t, st)
	reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
	node := doAuthedJSON(t, h, admin, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id": "ssh-web", "hostname": "web", "host": "localhost", "port": 22, "user": "ops", "auth_type": "password",
		"credential_mode": "stored", "password": "synthetic", "deploy_root": "/srv/apps",
	})
	require.Equal(t, http.StatusCreated, node.Code, node.Body.String())
	saveNodeFacts(t, st, "ssh-web", "linux", "amd64")
	fake := &nginxDockerClient{}
	orig := sshDeployDialFn
	sshDeployDialFn = func(context.Context, sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:test", nil
	}
	t.Cleanup(func() { sshDeployDialFn = orig })
	deploy := func(project, mode, want string) {
		t.Helper()
		params := map[string]any{"bind": "127.0.0.1"}
		if mode != "" {
			params["html_storage"] = mode
		}
		w := approvedPackageDeploy(t, h, st, admin, reviewer, map[string]any{
			"package_id": builtin.NginxPackageID, "node_ids": []string{"ssh-web"}, "runtime": "compose", "instance": project, "params": params,
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		res := decodeDeployResults(t, w)
		require.Len(t, res, 1)
		if want == "" {
			require.Empty(t, res[0].TaskID)
			require.NotEmpty(t, res[0].Error)
			return
		}
		id := res[0].TaskID
		require.NotEmpty(t, id, res[0].Error)
		require.Eventually(t, func() bool { return !SSHDeployRunning(id) }, 3*time.Second, 10*time.Millisecond)
		got, events, err := tasks.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, got.Status, events)
		for _, event := range events {
			require.NotContains(t, event.Message, "private-marker")
		}
	}
	dp, _, err := loadDeployPackage(ctx, st, builtin.NginxPackageID)
	require.NoError(t, err)
	recordInstalledApp(ctx, st, "old", dp, "ssh-web", "compose", "/srv/apps/old", store.DeploymentNodeStatusRunning, map[string]any{"http_port": 8080})
	deploy("old", "volume", "")
	deploy("web", "remote", "")
	deploy("bad;cmd", "volume", "")
	fake.volumes = "web_site_html\n"
	deploy("web", "volume", store.TaskStatusFailed)
	fake.volumes = ""
	fake.probeErrDocker = fmt.Errorf("private-marker")
	deploy("web", "volume", store.TaskStatusFailed)
	require.Empty(t, fake.deployInputs)
	fake.probeErrDocker = nil
	fake.beforeUp = func() { fake.volumes = "web_site_html\n" }
	deploy("web", "volume", store.TaskStatusFailed)
	require.Empty(t, fake.deployInputs)
	fake.beforeUp = nil
	fake.volumes = "web_site_html_backup\n"
	deploy("web", "volume", store.TaskStatusSucceeded)
	deploy("web", "", "")
	deploy("web", "volume", store.TaskStatusFailed) // recorded volume disappeared
	const vol = `{"Name":"web_site_html","Scope":"local","Driver":"local","Options":null,"Labels":{"com.docker.compose.project":"web","com.docker.compose.volume":"site_html"},"Mountpoint":"/srv/vol/data","CreatedAt":"2026-01-01T00:00:00Z"}`
	const container = `{"Project":"web","Service":"nginx","Mounts":[{"Type":"bind","Source":"/srv/apps/web/shared/default.conf","Destination":"/etc/nginx/conf.d/default.conf","RW":false},{"Type":"volume","Name":"web_site_html","Source":"/srv/vol/data","Destination":"/usr/share/nginx/html","RW":true}]}`
	fake.volumes = "web_site_html\n"
	fake.projectIDs = strings.Repeat("a", 64)
	fake.users = fake.projectIDs
	fake.container = container
	for _, bad := range []string{
		strings.Replace(vol, `"web"`, `"other"`, 1),
		strings.Replace(vol, `"site_html"`, `"other"`, 1),
		strings.Replace(vol, `"Driver":"local"`, `"Driver":"nfs"`, 1),
		strings.Replace(vol, `null`, `{"device":"private-marker"}`, 1),
		strings.Replace(vol, `/srv/vol/data`, `/other`, 1),
	} {
		fake.volume = bad
		deploy("web", "volume", store.TaskStatusFailed)
	}
	fake.volume = vol
	for _, bad := range []string{"", strings.Replace(container, "/srv/apps", "/other", 1), strings.Replace(container, "web_site_html", "foreign", 1), strings.Replace(container, "nginx", "other", 1), strings.Replace(container, `"web"`, `"other"`, 1)} {
		fake.container = bad
		deploy("web", "volume", store.TaskStatusFailed)
	}
	fake.container = container
	fake.users += "\n" + strings.Repeat("b", 64)
	deploy("web", "volume", store.TaskStatusFailed)
	require.Len(t, fake.deployInputs, 1)
	fake.users = fake.projectIDs
	fake.beforeUp = func() { fake.volume = strings.Replace(vol, "2026-01", "2026-02", 1) }
	deploy("web", "volume", store.TaskStatusFailed)
	require.Len(t, fake.deployInputs, 1)
	fake.beforeUp = nil
	fake.volume = vol
	deploy("web", "volume", store.TaskStatusSucceeded)
	require.Len(t, fake.deployInputs, 2)
	fake.container = `{"Project":"old","Service":"nginx","Mounts":[{"Type":"bind","Source":"/srv/apps/old/shared/default.conf","Destination":"/etc/nginx/conf.d/default.conf","RW":false},{"Type":"bind","Source":"/data/opsx-nginx/html","Destination":"/usr/share/nginx/html","RW":true}]}`
	deploy("old", "", store.TaskStatusSucceeded)
	fake.container = strings.ReplaceAll(container, "web", "old")
	deploy("old", "", store.TaskStatusFailed)
	fake.container = strings.Replace(fake.container, `"Type":"volume","Name":"old_site_html","Source":"/srv/vol/data"`, `"Type":"bind","Source":"/data/opsx-nginx/html"`, 1)
	deploy("old", "", store.TaskStatusSucceeded)
}

func TestNginxSSHInPlaceStorageDisconnect(t *testing.T) {
	ctx, st, key := t.Context(), openTestStore(t), testMasterKey(t)
	require.NoError(t, builtin.Register(ctx, st))
	tasks := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{Tasks: tasks, MasterKey: key})
	admin := newSession(t, st)
	reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
	node := doAuthedJSON(t, h, admin, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id": "ssh-web", "hostname": "web", "host": "localhost", "port": 22, "user": "ops", "auth_type": "password",
		"credential_mode": "stored", "password": "synthetic", "deploy_root": "/srv/apps",
	})
	require.Equal(t, http.StatusCreated, node.Code, node.Body.String())
	saveNodeFacts(t, st, "ssh-web", "linux", "amd64")
	fake := &nginxDockerClient{}
	orig := sshDeployDialFn
	sshDeployDialFn = func(context.Context, sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:test", nil
	}
	t.Cleanup(func() { sshDeployDialFn = orig })

	deploy := func(project string) deployNodeResult {
		t.Helper()
		w := approvedPackageDeploy(t, h, st, admin, reviewer, map[string]any{
			"package_id": builtin.NginxPackageID, "node_ids": []string{"ssh-web"}, "runtime": "compose", "instance": project,
			"params": map[string]any{"bind": "127.0.0.1"},
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		res := decodeDeployResults(t, w)
		require.Len(t, res, 1)
		require.Empty(t, res[0].Error)
		require.NotEmpty(t, res[0].TaskID)
		return res[0]
	}
	wait := func(taskID, want string) {
		t.Helper()
		require.Eventually(t, func() bool { return !SSHDeployRunning(taskID) }, 3*time.Second, 10*time.Millisecond)
		got, events, err := tasks.Get(ctx, taskID)
		require.NoError(t, err)
		require.Equal(t, want, got.Status, events)
	}

	first := deploy("web")
	wait(first.TaskID, store.TaskStatusSucceeded)
	dep, err := st.GetDeploymentByName(ctx, "web")
	require.NoError(t, err)
	dn, err := st.GetDeploymentNode(ctx, dep.ID, "ssh-web")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusRunning, dn.Status)
	require.Equal(t, "1.27.3", dn.CurrentVersion)

	fake.projectIDs = ""
	confirmed := deploy("web")
	wait(confirmed.TaskID, store.TaskStatusFailed)
	got, err := st.GetDeploymentNode(ctx, dep.ID, "ssh-web")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusFailed, got.Status)

	fake.probeErrDocker = fmt.Errorf("ssh: disconnect, reason 11: connection lost")
	disconnected := deploy("web")
	wait(disconnected.TaskID, store.TaskStatusUnknown)
	got, err = st.GetDeploymentNode(ctx, dep.ID, "ssh-web")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
	require.Equal(t, "1.27.3", got.CurrentVersion, "disconnect must keep last confirmed version")
	require.Equal(t, 0, fake.rollbackCalls)

	fake.probeErrDocker = nil
	fake.projectIDs = strings.Repeat("a", 64)
	fake.container = `{"Project":"web","Service":"nginx","Mounts":[{"Type":"bind","Source":"/srv/apps/web/shared/default.conf","Destination":"/etc/nginx/conf.d/default.conf","RW":false},{"Type":"bind","Source":"/data/opsx-nginx/html","Destination":"/usr/share/nginx/html","RW":true}]}`
	retried := deploy("web")
	wait(retried.TaskID, store.TaskStatusSucceeded)
	got, err = st.GetDeploymentNode(ctx, dep.ID, "ssh-web")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusRunning, got.Status)
	require.Equal(t, "1.27.3", got.CurrentVersion)
}

func TestAgentLifecycleResult(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	svc := task.NewService(st, offlineSessions{}, nil)
	deps := deployment.NewService(st, svc, offlineSessions{}, nil, nil, nil, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, Deployments: deps})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("agent", store.StatusOffline, "prod"))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "unit", Name: "unit", Runtime: "systemd"}))
	t.Run("systemd", func(t *testing.T) {
		w := postTask(t, h, sess, "/api/v1/deployments/unit/actions", map[string]any{"action": "uninstall"})
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), "systemd")
	})
	require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, ""))

	for _, tc := range []struct{ action, before, after string }{
		{"start", "stopped", "running"}, {"stop", "running", "stopped"},
		{"restart", "stopped", "running"}, {"uninstall", "running", ""},
	} {
		t.Run(tc.action, func(t *testing.T) {
			id := tc.action
			require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: id, Name: id, Runtime: "compose", Targets: `{"nodes":["agent"]}`}))
			require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: id, NodeID: "agent", Status: tc.before, ReleaseDir: "/opt/app"}))
			path := "/api/v1/deployments/" + id
			w := postTask(t, h, sess, path+"/actions", map[string]any{"action": tc.action})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var body struct{ Results []deploymentActionNodeResult }
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			require.Len(t, body.Results, 1)
			result := body.Results[0]
			require.NotEmpty(t, result.TaskID)
			require.Equal(t, "pending", result.Status)
			var traced bool
			for _, entry := range listRecentAudit(t, st) {
				if entry.Action == "deployment.action" && entry.Result == "submitted" && strings.Contains(entry.Params, result.TaskID) {
					traced = true
				}
			}
			require.True(t, traced, "submitted task missing from audit")
			getNode := func() map[string]any {
				w := getTask(t, h, sess, path)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				var view struct{ Nodes []map[string]any }
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view))
				require.Len(t, view.Nodes, 1)
				return view.Nodes[0]
			}
			node := getNode()
			require.Equal(t, tc.before, node["status"])
			require.Equal(t, result.TaskID, node["lifecycle_task_id"])
			require.Equal(t, tc.action, node["lifecycle_action"])
			require.Equal(t, "pending", node["lifecycle_status"])
			require.NoError(t, svc.IngestEvents("agent", []*agentv1.TaskEvent{{TaskId: result.TaskID, Type: task.EventTaskSucceeded, Seq: 1}}))
			if tc.after == "" {
				_, err := st.GetDeployment(ctx, id)
				require.ErrorIs(t, err, store.ErrNotFound)
			} else {
				node = getNode()
				require.Equal(t, tc.after, node["status"])
				require.Equal(t, "succeeded", node["lifecycle_status"])
			}
		})
	}
}

func TestMixedLifecycleUninstall(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, ""))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, Deployments: deployment.NewService(st, svc, offlineSessions{}, nil, nil, nil, nil), MasterKey: testMasterKey(t)})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("agent", store.StatusOffline, "prod"))
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{"id": "ssh", "hostname": "host", "host": "10.50.0.10", "port": 22, "user": "ops", "auth_type": "password", "credential_mode": "stored", "password": "test-password"})
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	origDial := sshDeployDialFn
	t.Cleanup(func() { sshDeployDialFn = origDial })
	fake := &fakeSSHDeployClient{actionErr: fmt.Errorf("down failed")}
	sshDeployDialFn = func(context.Context, sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:fp", nil
	}
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "app", Runtime: "compose", Targets: `{"group":"prod","nodes":["agent","missing","ssh"]}`}))
	for _, id := range []string{"agent", "missing", "ssh"} {
		require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "d", NodeID: id, ReleaseDir: "/opt/app", Status: "running"}))
	}
	uninstall := func(ids ...string) []deploymentActionNodeResult {
		w := postTask(t, h, sess, "/api/v1/deployments/d/actions", map[string]any{"action": "uninstall", "node_ids": ids})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct{ Results []deploymentActionNodeResult }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		return body.Results
	}
	require.NotEmpty(t, uninstall("ssh")[0].Error)
	fake.actionErr = fmt.Errorf("down failed private-password private-key")
	w = postTask(t, h, sess, "/api/v1/deployments/d/actions", map[string]any{
		"action": "uninstall", "node_ids": []string{"ssh"},
		"ssh_credentials": map[string]any{"ssh": map[string]string{"password": "private-password", "private_key_pem": "private-key"}},
	})
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "down failed")
	require.NotContains(t, w.Body.String(), "private-")
	for _, entry := range listRecentAudit(t, st) {
		require.NotContains(t, entry.Params, "private-")
	}
	fake.actionErr = nil
	t.Run("redeploy later Agent target during SSH uninstall", func(t *testing.T) {
		createTestNode(t, st, testAPINode("z-agent", store.StatusOffline, "prod"))
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "other", Name: "other", Runtime: "compose", Targets: `{"nodes":["ssh","z-agent"]}`}))
		for _, node := range []string{"ssh", "z-agent"} {
			require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "other", NodeID: node, ReleaseDir: "/opt/other", Status: "running"}))
		}
		fake.beforeActionReturn = func() {
			dn, err := st.GetDeploymentNode(ctx, "other", "z-agent")
			require.NoError(t, err)
			dn.CurrentVersion = "2"
			require.NoError(t, st.UpsertDeploymentNode(ctx, dn))
		}
		defer func() { fake.beforeActionReturn = nil }()
		w := postTask(t, h, sess, "/api/v1/deployments/other/actions", map[string]any{"action": "uninstall"})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct{ Results []deploymentActionNodeResult }
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.Len(t, body.Results, 2)
		require.Equal(t, "uninstalled", body.Results[0].Status)
		require.Equal(t, "z-agent", body.Results[1].NodeID)
		require.Empty(t, body.Results[1].TaskID)
		require.NotEmpty(t, body.Results[1].Error)
		jobs, err := st.ListTasks(ctx, "z-agent", "")
		require.NoError(t, err)
		require.Empty(t, jobs)
		dn, err := st.GetDeploymentNode(ctx, "other", "z-agent")
		require.NoError(t, err)
		require.Equal(t, "2", dn.CurrentVersion)
		require.Empty(t, dn.LifecycleTaskID)
	})
	t.Run("redeploy while SSH uninstall is in flight", func(t *testing.T) {
		// Hold the remote success until the same deployment node is replaced.
		fake.beforeActionReturn = func() {
			dn, err := st.GetDeploymentNode(ctx, "d", "ssh")
			require.NoError(t, err)
			require.Empty(t, dn.LifecycleTaskID)
			dn.CurrentVersion = "2"
			// Preserve the timestamp to exercise same-millisecond updates.
			require.NoError(t, st.UpsertDeploymentNode(ctx, dn))
		}
		defer func() { fake.beforeActionReturn = nil }()
		result := uninstall("ssh")[0]
		require.Equal(t, "unknown", result.Status)
		require.NotEmpty(t, result.Error)
		require.Empty(t, result.TaskID)
		dn, err := st.GetDeploymentNode(ctx, "d", "ssh")
		require.NoError(t, err)
		require.Equal(t, "2", dn.CurrentVersion)
		require.Equal(t, "running", dn.Status)
	})
	w = postTask(t, h, sess, "/api/v1/deployments/d/actions", map[string]any{"action": "uninstall"})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	active, err := st.ActiveTasksByNode(ctx, "agent")
	require.NoError(t, err)
	require.Empty(t, active)
	results := uninstall("agent", "ssh")
	require.Len(t, results, 2)
	require.Equal(t, "pending", results[0].Status)
	require.Equal(t, "uninstalled", results[1].Status)
	require.Empty(t, results[1].TaskID)
	dep, err := st.GetDeployment(ctx, "d")
	require.NoError(t, err)
	require.JSONEq(t, `{"group":"prod","nodes":["agent","missing"]}`, dep.Targets)
	require.NoError(t, svc.IngestEvents("agent", []*agentv1.TaskEvent{{TaskId: results[0].TaskID, Type: task.EventTaskSucceeded, Seq: 1}}))
	dep, err = st.GetDeployment(ctx, "d")
	require.NoError(t, err)
	require.JSONEq(t, `{"group":"prod","nodes":["missing"]}`, dep.Targets)
	nodes, err := st.ListDeploymentNodes(ctx, "d")
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "missing", nodes[0].NodeID)
}

func postLifecycleApproval(t *testing.T, h http.Handler, sess *auth.Session, dep, body, approvalID string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/deployments/"+dep+"/actions", strings.NewReader(body)), sess)
	req.Header.Set("X-Approval-Id", approvalID)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestLifecycleApproval(t *testing.T) {
	ctx := t.Context()
	st := openTestStore(t)
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{Tasks: svc, Deployments: deployment.NewService(st, svc, offlineSessions{}, nil, nil, nil, nil)})
	owner := newSession(t, st)
	reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
	for _, node := range []string{"a", "b"} {
		createTestNode(t, st, testAPINode(node, store.StatusOffline, "prod"))
	}
	for _, dep := range []string{"one", "two"} {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: dep, Name: dep, Runtime: "compose", Targets: `{"nodes":["a","b"]}`}))
		for _, node := range []string{"a", "b"} {
			require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: dep, NodeID: node, ReleaseDir: "/opt/app", Status: "running"}))
		}
	}
	const all = `{"action":"uninstall"}`
	const selected = `{"action":"uninstall","node_ids":["b","a","b"],"ssh_credentials":{"b":{"password":"private-password","private_key_pem":"private-key"}}}`
	const subset = `{"action":"uninstall","node_ids":["a"]}`
	apply := func(body, id string, code int) *httptest.ResponseRecorder {
		t.Helper()
		w := postLifecycleApproval(t, h, owner, "one", body, id)
		require.Equal(t, code, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), "private-")
		return w
	}
	decide := func(sess *auth.Session, id, decision string, code int) {
		t.Helper()
		w := postWithApproval(t, h, sess, "/api/v1/approvals/"+id+"/"+decision, "")
		require.Equal(t, code, w.Code, w.Body.String())
	}
	apply(`{"action":"uninstall","node_ids":[]}`, "", 400)
	apply(`{"action":"uninstall","node_ids":["a","unknown"]}`, "", 400)
	apply(`{"action":"uninstall","node_ids":["a"," "]}`, "", 400)
	require.Empty(t, listApprovals(t, h, owner))
	pending := decodeApproval(t, apply(selected, "", 202))
	require.Equal(t, "pending", pending.Status)
	rec, err := st.GetApproval(ctx, pending.ID)
	require.NoError(t, err)
	require.Equal(t, `{"action":"uninstall","deployment_id":"one","node_ids":["a","b"],"remove_volumes":false}`, rec.Payload)
	decide(owner, pending.ID, "approve", 403)
	decide(reviewer, pending.ID, "reject", 200)
	apply(all, pending.ID, 409)

	id := decodeApproval(t, apply(all, "", 202)).ID
	decide(reviewer, id, "approve", 200)
	_, err = st.DB().Exec("UPDATE approvals SET expires_at=1 WHERE id=?", id)
	require.NoError(t, err)
	apply(all, id, 409)
	id = decodeApproval(t, apply(all, "", 202)).ID
	decide(reviewer, id, "approve", 200)
	require.Equal(t, "approved", decodeApproval(t, apply(selected, "", 202)).Status)
	require.Equal(t, 409, postLifecycleApproval(t, h, reviewer, "one", all, id).Code)
	require.Equal(t, 409, postLifecycleApproval(t, h, owner, "two", all, id).Code)
	apply(subset, id, 409)
	apply(`{"action":"uninstall","remove_volumes":true}`, id, 409)
	require.Equal(t, 409, deleteDeploymentReq(t, h, owner, "one", id).Code)
	clear := decodeApproval(t, deleteDeploymentReq(t, h, owner, "one", ""))
	decide(reviewer, clear.ID, "approve", 200)
	apply(all, clear.ID, 409)
	require.NoError(t, st.CreateApproval(ctx, "legacy", "deployment.delete", "/api/v1/deployments/one/actions", owner.Username, time.Now()))
	require.NoError(t, st.ApproveApproval(ctx, "legacy", reviewer.Username, time.Now()))
	apply(all, "legacy", 409)
	active, err := st.ActiveTasksByNode(ctx, "a")
	require.NoError(t, err)
	require.Empty(t, active)
	require.Contains(t, apply(selected, id, 200).Body.String(), "task_id")
	apply(all, id, 409)
	require.Equal(t, 204, deleteDeploymentReq(t, h, owner, "one", clear.ID).Code)
	for _, entry := range listRecentAudit(t, st) {
		require.NotContains(t, entry.Params, "private-")
	}
}

func TestLifecycleUninstallNullTargets(t *testing.T) {
	for _, policy := range []string{"deployment.delete", ""} {
		t.Run(fmt.Sprintf("approval=%t", policy != ""), func(t *testing.T) {
			ctx := t.Context()
			st := openTestStore(t)
			h := NewRouter(st, RouterOptions{Tasks: task.NewService(st, offlineSessions{}, nil)})
			owner := newSession(t, st)
			reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
			require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "one", Name: "one", Runtime: "compose"}))
			for _, node := range []string{"a", "b"} {
				createTestNode(t, st, testAPINode(node, store.StatusOffline, "prod"))
				require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "one", NodeID: node, ReleaseDir: "/opt/app", Status: "running"}))
			}
			const all = `{"action":"uninstall"}`
			const invalid = `{"action":"uninstall","node_ids":null}`
			require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, policy))
			w := postLifecycleApproval(t, h, owner, "one", invalid, "")
			require.Equal(t, 400, w.Code, w.Body.String())
			rows, err := st.ListApprovals(ctx)
			require.NoError(t, err)
			require.Empty(t, rows)

			// A valid all-node approval cannot be consumed by an explicit null.
			require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, "deployment.delete"))
			w = postLifecycleApproval(t, h, owner, "one", all, "")
			require.Equal(t, 202, w.Code)
			id := decodeApproval(t, w).ID
			require.Equal(t, 200, postWithApproval(t, h, reviewer, "/api/v1/approvals/"+id+"/approve", "").Code)
			require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, policy))
			w = postLifecycleApproval(t, h, owner, "one", invalid, id)
			require.Equal(t, 400, w.Code, w.Body.String())
			rows, err = st.ListApprovals(ctx)
			require.NoError(t, err)
			require.Len(t, rows, 1)
			require.Equal(t, "approved", rows[0].Status)
			for _, node := range []string{"a", "b"} {
				active, err := st.ActiveTasksByNode(ctx, node)
				require.NoError(t, err)
				require.Empty(t, active)
			}
			w = postLifecycleApproval(t, h, owner, "one", all, id)
			require.Equal(t, 200, w.Code, w.Body.String())
			for _, node := range []string{"a", "b"} {
				active, err := st.ActiveTasksByNode(ctx, node)
				require.NoError(t, err)
				require.Len(t, active, 1)
			}
		})
	}
}

func TestSSHUpgradePortOwnership(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	ctx := context.Background()
	now := time.Now()
	manifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo-web, version: "1.0.0", revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
provides: [demo-web]
params:
  type: object
  properties:
    http_port: { type: integer, default: 8080 }
    image: { type: string, default: "nginx:1.27" }
runtimes:
  compose:
    images:
      - ref: "{{ .Params.image }}"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
preflight:
  - port_free: "{{ .Params.http_port }}"
`
	tmpls, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  web:\n    image: {{ .Params.image }}\n    ports:\n      - \"{{ .Params.http_port }}:80\"\n",
	})
	require.NoError(t, err)
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID:        "demo-web@1.0.0-1",
		Name:      "demo-web",
		Version:   "1.0.0",
		Revision:  1,
		Manifest:  []byte(manifest),
		Lock:      []byte("artifacts: {}\n"),
		Templates: tmpls,
		Trust:     "signed",
		CreatedAt: now,
	}))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc, MasterKey: mk})
	sess := newSession(t, st)
	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-port-1",
		"hostname":        "edge-port-01",
		"group":           "prod",
		"host":            "10.40.0.8",
		"port":            22,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        "SSH-Port-Pass!2026",
		"deploy_root":     "/opt/apps",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	fake := &fakeSSHDeployClient{
		occupiedPort: map[int]string{},
		statusByDir:  map[string][]sshdeploy.ContainerStatus{},
	}
	origDial := sshDeployDialFn
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:portfp", nil
	}
	t.Cleanup(func() { sshDeployDialFn = origDial })

	deployInstance := func(instance string, port int) deployNodeResult {
		t.Helper()
		w := postTask(t, h, sess, "/api/v1/packages/deploy", map[string]any{
			"package_id": "demo-web@1.0.0-1",
			"node_ids":   []string{"ssh-port-1"},
			"instance":   instance,
			"runtime":    "compose",
			"params":     map[string]any{"http_port": port},
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		results := decodeDeployResults(t, w)
		require.Len(t, results, 1)
		return results[0]
	}
	waitTask := func(taskID, want string) {
		t.Helper()
		require.NotEmpty(t, taskID)
		require.Eventually(t, func() bool {
			got, err := st.GetTask(ctx, taskID)
			return err == nil && got.Status == want
		}, 3*time.Second, 20*time.Millisecond)
	}

	fake.mu.Lock()
	fake.occupiedPort[8099] = "foreign-proc"
	beforeFirstConflict := len(fake.deployInputs)
	fake.mu.Unlock()
	releaseDial := make(chan struct{})
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		<-releaseDial
		return fake, "SHA256:portfp", nil
	}
	firstConflict := deployInstance("web-foreign", 8099)
	require.Empty(t, firstConflict.Error)
	require.Eventually(t, func() bool {
		dep, err := st.GetDeploymentByName(ctx, "web-foreign")
		if err != nil {
			return false
		}
		dn, nerr := st.GetDeploymentNode(ctx, dep.ID, "ssh-port-1")
		return nerr == nil && dn.Status == store.DeploymentNodeStatusDeploying && dn.CurrentVersion != ""
	}, 3*time.Second, 10*time.Millisecond, "first install must write a deploying row with a version")
	close(releaseDial)
	waitTask(firstConflict.TaskID, store.TaskStatusFailed)
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:portfp", nil
	}
	fake.mu.Lock()
	require.Equal(t, beforeFirstConflict, len(fake.deployInputs), "first SSH install must reject a foreign occupied port after the deploying row is written")
	fake.mu.Unlock()

	first := deployInstance("web-own", 8088)
	require.Empty(t, first.Error)
	waitTask(first.TaskID, store.TaskStatusSucceeded)

	fake.mu.Lock()
	fake.occupiedPort[8088] = "web-own"
	fake.statusByDir["/opt/apps/web-own"] = []sshdeploy.ContainerStatus{
		{Name: "web-own-web-1", Service: "web", State: "running", Status: "Up 1 minute", Ports: "0.0.0.0:8088->80/tcp"},
	}
	fake.mu.Unlock()

	reuse := deployInstance("web-own", 8088)
	require.Empty(t, reuse.Error)
	waitTask(reuse.TaskID, store.TaskStatusSucceeded)

	other := deployInstance("web-other", 8089)
	require.Empty(t, other.Error)
	waitTask(other.TaskID, store.TaskStatusSucceeded)

	fake.mu.Lock()
	fake.occupiedPort[8089] = "web-other"
	fake.statusByDir["/opt/apps/web-other"] = []sshdeploy.ContainerStatus{
		{Name: "web-other-web-1", Service: "web", State: "running", Status: "Up 1 minute", Ports: "0.0.0.0:8089->80/tcp"},
	}
	beforeConflict := len(fake.deployInputs)
	fake.mu.Unlock()

	conflict := deployInstance("web-own", 8089)
	require.Empty(t, conflict.Error)
	waitTask(conflict.TaskID, store.TaskStatusFailed)
	got, _, err := svc.Get(ctx, conflict.TaskID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusFailed, got.Status)

	fake.mu.Lock()
	require.Equal(t, beforeConflict, len(fake.deployInputs), "port owned by another instance must be rejected before compose overwrite")
	fake.mu.Unlock()

	dup := deployInstance("web-own", 8088)
	require.Empty(t, dup.Error)
	waitTask(dup.TaskID, store.TaskStatusSucceeded)

	deps, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	var ownCount, otherCount int
	for _, dep := range deps {
		switch dep.Name {
		case "web-own":
			ownCount++
		case "web-other":
			otherCount++
		}
	}
	require.Equal(t, 1, ownCount, "duplicate submit must not create a second web-own instance")
	require.Equal(t, 1, otherCount)
}

func TestIsPortParamKey(t *testing.T) {
	require.True(t, isPortParamKey("port"))
	require.True(t, isPortParamKey("http_port"))
	require.True(t, isPortParamKey("HTTP_PORT"))
	require.False(t, isPortParamKey("passport"))
	require.False(t, isPortParamKey("support"))
	require.False(t, isPortParamKey("report"))
}

func sshUpgradeManifest(name, version, rollback, image, extra string) string {
	upgrade := ""
	if rollback != "" {
		upgrade = "upgrade:\n  rollback: " + rollback + "\n"
	}
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: ` + name + `, version: "` + version + `", revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
provides: [` + name + `]
params:
  type: object
  properties:
    http_port: { type: integer, default: 8080 }
    image: { type: string, default: "` + image + `" }
runtimes:
  compose:
    images:
      - ref: "{{ .Params.image }}"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
health:
  readiness:
    exec:
      command: ["true"]
` + upgrade + extra
}

func putSSHUpgradePackage(t *testing.T, st *store.Store, name, version, rollback, image, extra string) string {
	t.Helper()
	id := name + "@" + version + "-1"
	tmpls, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  web:\n    image: {{ .Params.image }}\n    ports:\n      - \"{{ .Params.http_port }}:80\"\n",
	})
	require.NoError(t, err)
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID:        id,
		Name:      name,
		Version:   version,
		Revision:  1,
		Manifest:  []byte(sshUpgradeManifest(name, version, rollback, image, extra)),
		Lock:      []byte("artifacts: {}\n"),
		Templates: tmpls,
		Trust:     "signed",
		CreatedAt: time.Now(),
	}))
	return id
}

func deployInputHasImage(in sshdeploy.DeployInput, image string) bool {
	for _, f := range in.Files {
		if strings.Contains(f.Content, image) {
			return true
		}
	}
	return false
}

type sshUpgradeEnv struct {
	st     *store.Store
	h      http.Handler
	sess   *auth.Session
	fake   *fakeSSHDeployClient
	nodeID string
	svc    *task.Service
}

func setupSSHUpgradeEnv(t *testing.T, nodeIDs ...string) *sshUpgradeEnv {
	t.Helper()
	st := openTestStore(t)
	mk := testMasterKey(t)
	ctx := context.Background()
	taskSvc := task.NewService(st, offlineSessions{}, nil)
	depSvc := deployment.NewService(st, taskSvc, offlineSessions{}, nil, nil, nil, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: taskSvc, Deployments: depSvc, MasterKey: mk})
	sess := newSession(t, st)
	if len(nodeIDs) == 0 {
		nodeIDs = []string{"ssh-upg-1"}
	}
	for i, id := range nodeIDs {
		wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
			"id":              id,
			"hostname":        fmt.Sprintf("edge-upg-%02d", i+1),
			"group":           "prod",
			"host":            fmt.Sprintf("10.60.0.%d", i+10),
			"port":            22,
			"user":            "ops",
			"auth_type":       "password",
			"credential_mode": "stored",
			"password":        "SSH-Upg-Pass!2026",
			"deploy_root":     "/opt/apps",
		})
		require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())
		saveNodeFacts(t, st, id, "linux", "amd64")
	}
	fake := &fakeSSHDeployClient{
		statusRes: []sshdeploy.ContainerStatus{
			{Name: "web-1", Service: "web", State: "running", Status: "Up 1 minute (healthy)"},
		},
	}
	origDial := sshDeployDialFn
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:upgfp", nil
	}
	t.Cleanup(func() { sshDeployDialFn = origDial })
	_ = ctx
	return &sshUpgradeEnv{st: st, h: h, sess: sess, fake: fake, nodeID: nodeIDs[0], svc: taskSvc}
}

func (e *sshUpgradeEnv) waitTask(t *testing.T, taskID, want string) store.Task {
	t.Helper()
	require.NotEmpty(t, taskID)
	var got store.Task
	require.Eventually(t, func() bool {
		var err error
		got, err = e.st.GetTask(context.Background(), taskID)
		return err == nil && got.Status == want
	}, 3*time.Second, 20*time.Millisecond)
	return got
}

func (e *sshUpgradeEnv) deploy(t *testing.T, pkgID, instance string, nodes ...string) deployNodeResult {
	t.Helper()
	if len(nodes) == 0 {
		nodes = []string{e.nodeID}
	}
	w := postTask(t, e.h, e.sess, "/api/v1/packages/deploy", map[string]any{
		"package_id": pkgID,
		"node_ids":   nodes,
		"instance":   instance,
		"runtime":    "compose",
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	results := decodeDeployResults(t, w)
	require.Len(t, results, len(nodes))
	return results[0]
}

func (e *sshUpgradeEnv) installV1(t *testing.T, instance string) store.DeploymentNode {
	t.Helper()
	v1 := putSSHUpgradePackage(t, e.st, "demo-web", "1.0.0", "switch", "nginx:v1", "")
	res := e.deploy(t, v1, instance)
	require.Empty(t, res.Error)
	e.waitTask(t, res.TaskID, store.TaskStatusSucceeded)
	dep, err := e.st.GetDeploymentByName(context.Background(), instance)
	require.NoError(t, err)
	dn, err := e.st.GetDeploymentNode(context.Background(), dep.ID, e.nodeID)
	require.NoError(t, err)
	require.Equal(t, "1.0.0", dn.CurrentVersion)
	require.Empty(t, dn.PreviousVersion, "first install must not invent a previous version")
	require.Equal(t, store.DeploymentNodeStatusRunning, dn.Status)
	return dn
}

func TestSSHUpgradeRecoveryPolicy(t *testing.T) {
	t.Run("switch auto rollback", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		env.installV1(t, "web-switch")
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("upgrade health failed")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-switch")
		require.Empty(t, res.Error)
		taskRec := env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Equal(t, store.TaskStatusFailed, taskRec.Status)

		dep, err := env.st.GetDeploymentByName(context.Background(), "web-switch")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "1.0.0", dn.CurrentVersion, "switch must restore v1")
		require.Equal(t, store.DeploymentNodeStatusRolledBack, dn.Status)
		require.Greater(t, env.fake.rollbackCount(), 0)
		require.NotEqual(t, store.TaskStatusSucceeded, taskRec.Status, "upgradeErr != nil")
	})

	t.Run("instance upgrade switch", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-inst")
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("upgrade health failed")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		w := postTask(t, env.h, env.sess, "/api/v1/deployments/"+dn.DeploymentID+"/upgrade", map[string]any{
			"package_id": v2,
		})
		require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
		var resp struct {
			Tasks []deployNodeResult `json:"tasks"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Len(t, resp.Tasks, 1)
		env.waitTask(t, resp.Tasks[0].TaskID, store.TaskStatusFailed)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "1.0.0", got.CurrentVersion)
		require.Equal(t, store.DeploymentNodeStatusRolledBack, got.Status)
		require.Greater(t, env.fake.rollbackCount(), 0)
	})

	for _, strategy := range []string{"restore_required", "none", "boundary"} {
		t.Run(strategy+" stops without rollback", func(t *testing.T) {
			env := setupSSHUpgradeEnv(t)
			env.installV1(t, "web-"+strategy)
			env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
				if deployInputHasImage(in, "nginx:v2") {
					return fmt.Errorf("upgrade health failed")
				}
				return nil
			}
			rollback := strategy
			extra := ""
			if strategy == "boundary" {
				rollback = "switch"
				extra = "jobs:\n  - name: db-migrate\n    when: [upgrade]\n    rollback_boundary: true\n    run:\n      command: [\"true\"]\n"
			}
			v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", rollback, "nginx:v2", extra)
			res := env.deploy(t, v2, "web-"+strategy)
			require.Empty(t, res.Error)
			env.waitTask(t, res.TaskID, store.TaskStatusFailed)
			require.Equal(t, 0, env.fake.rollbackCount(), "rollbackCalls == 0")
			dep, err := env.st.GetDeploymentByName(context.Background(), "web-"+strategy)
			require.NoError(t, err)
			dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
			require.NoError(t, err)
			require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
			require.Equal(t, "1.0.0", dn.CurrentVersion, "compose never switched, keep last confirmed version")
			require.Equal(t, "1.0.0", dn.PreviousVersion)
		})
	}

	t.Run("restore_required after live switch records attempted version", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		prev := env.installV1(t, "web-switched")
		env.fake.failAfterSwitch = true
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("compose up failed after activation")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "restore_required", "nginx:v2", "")
		res := env.deploy(t, v2, "web-switched")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Equal(t, 0, env.fake.rollbackCount(), "rollbackCalls == 0")
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-switched")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
		require.Equal(t, "2.0.0", dn.CurrentVersion, "live switch already replaced host files")
		require.Equal(t, "1.0.0", dn.PreviousVersion)
		require.Equal(t, prev.ReleaseDir, dn.PreviousReleaseDir)
	})

	t.Run("switch auto rollback failure keeps previous for manual retry", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		prev := env.installV1(t, "web-rb-fail")
		env.fake.failAfterSwitch = true
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("upgrade health failed")
			}
			return nil
		}
		env.fake.rollbackErr = fmt.Errorf("auto rollback restore failed")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-rb-fail")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Greater(t, env.fake.rollbackCount(), 0)
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-rb-fail")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
		require.Equal(t, "2.0.0", dn.CurrentVersion, "failed rollback leaves the attempted release")
		require.Equal(t, "1.0.0", dn.PreviousVersion, "manual rollback needs the last healthy version")
		require.Equal(t, prev.ReleaseDir, dn.PreviousReleaseDir)
	})

	t.Run("switch auto rollback failure before live switch keeps last confirmed version", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		env.installV1(t, "web-rb-pre-switch")
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("snapshot prepare failed")
			}
			return nil
		}
		env.fake.rollbackErr = fmt.Errorf("missing .opsx-prev")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-rb-pre-switch")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Greater(t, env.fake.rollbackCount(), 0)
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-rb-pre-switch")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
		require.Equal(t, "1.0.0", dn.CurrentVersion, "pre-switch rollback failure must keep last confirmed version")
		require.Equal(t, "1.0.0", dn.PreviousVersion, "manual rollback still needs the last healthy version")
	})

	t.Run("failed upgrade remains in-place for next recovery", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		env.installV1(t, "web-failed-inplace")
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("upgrade health failed")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "restore_required", "nginx:v2", "")
		res := env.deploy(t, v2, "web-failed-inplace")
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-failed-inplace")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
		require.Equal(t, "1.0.0", dn.CurrentVersion)

		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v3") {
				return fmt.Errorf("second upgrade health failed")
			}
			return nil
		}
		before := env.fake.rollbackCount()
		v3 := putSSHUpgradePackage(t, env.st, "demo-web", "3.0.0", "switch", "nginx:v3", "")
		res = env.deploy(t, v3, "web-failed-inplace")
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Greater(t, env.fake.rollbackCount(), before, "failed confirmed node must stay in-place and recover")
		dn, err = env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "1.0.0", dn.CurrentVersion)
		require.Equal(t, store.DeploymentNodeStatusRolledBack, dn.Status)
	})

	t.Run("first install failure does not invent previous", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		env.fake.deployErr = fmt.Errorf("compose up failed")
		v1 := putSSHUpgradePackage(t, env.st, "demo-web", "1.0.0", "switch", "nginx:v1", "")
		res := env.deploy(t, v1, "web-first-fail")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		require.Equal(t, 0, env.fake.rollbackCount())
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-first-fail")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Empty(t, dn.PreviousVersion)
		require.Equal(t, store.DeploymentNodeStatusFailed, dn.Status)
	})

	t.Run("two consecutive bad upgrades keep last healthy", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		env.installV1(t, "web-twice")
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") || deployInputHasImage(in, "nginx:v3") {
				return fmt.Errorf("upgrade health failed")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-twice")
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-twice")
		require.NoError(t, err)
		dn, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "1.0.0", dn.CurrentVersion)
		require.Equal(t, store.DeploymentNodeStatusRolledBack, dn.Status)

		v3 := putSSHUpgradePackage(t, env.st, "demo-web", "3.0.0", "switch", "nginx:v3", "")
		res = env.deploy(t, v3, "web-twice")
		env.waitTask(t, res.TaskID, store.TaskStatusFailed)
		dn, err = env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "1.0.0", dn.CurrentVersion, "second bad upgrade must still restore last healthy v1")
		require.Equal(t, store.DeploymentNodeStatusRolledBack, dn.Status)
		require.GreaterOrEqual(t, env.fake.rollbackCount(), 2)
	})
}

func TestUpgradeResultConsistency(t *testing.T) {
	t.Run("rollback probe failure is not overall rolled_back", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-probe")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-probe")
		env.waitTask(t, res.TaskID, store.TaskStatusSucceeded)
		env.fake.rollbackVerifyErr = fmt.Errorf("old release probe failed")
		w := postTask(t, env.h, env.sess, "/api/v1/deployments/"+dn.DeploymentID+"/rollback", map[string]any{})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Status  string `json:"status"`
			Results []struct {
				NodeID string `json:"node_id"`
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.NotEqual(t, "rolled_back", body.Status, "probe failure must not report overall rolled_back")
		require.NotEmpty(t, body.Results)
		require.NotEmpty(t, body.Results[0].Error)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.NotEqual(t, store.DeploymentNodeStatusRolledBack, got.Status)
		require.Equal(t, "2.0.0", got.CurrentVersion, "unverified rollback must keep last confirmed version")
	})

	t.Run("write failure keeps last confirmed version as unknown", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-write")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-write")
		env.waitTask(t, res.TaskID, store.TaskStatusSucceeded)
		_, err := env.st.DB().Exec(`CREATE TRIGGER fail_rollback_persist BEFORE UPDATE ON deployment_nodes
			WHEN NEW.status = 'rolled_back'
			BEGIN
			  SELECT RAISE(FAIL, 'injected write failure');
			END;`)
		require.NoError(t, err)
		w := postTask(t, env.h, env.sess, "/api/v1/deployments/"+dn.DeploymentID+"/rollback", map[string]any{})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Status  string `json:"status"`
			Results []struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.NotEqual(t, "rolled_back", body.Status)
		require.Equal(t, "unknown", body.Results[0].Status)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "2.0.0", got.CurrentVersion, "write failure must not overwrite last confirmed version")
	})

	t.Run("rollback disconnect records unknown without overwriting confirmed version", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-rb-disconnect")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-rb-disconnect")
		env.waitTask(t, res.TaskID, store.TaskStatusSucceeded)
		env.fake.rollbackErr = fmt.Errorf("ssh: disconnect, reason 11: connection lost")
		w := postTask(t, env.h, env.sess, "/api/v1/deployments/"+dn.DeploymentID+"/rollback", map[string]any{})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var body struct {
			Status  string `json:"status"`
			Results []struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.NotEqual(t, "rolled_back", body.Status)
		require.Equal(t, "unknown", body.Results[0].Status)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Equal(t, "2.0.0", got.CurrentVersion, "disconnect must keep last confirmed version")
	})

	t.Run("late result cannot overwrite a newer operation", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-late")
		hold := make(chan struct{})
		entered := make(chan struct{})
		env.fake.deployHold = hold
		env.fake.deployEntered = entered
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-late")
		require.Empty(t, res.Error)
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("upgrade deploy did not start")
		}
		newer := dn
		newer.CurrentVersion = "9.9.9"
		newer.Status = store.DeploymentNodeStatusRunning
		newer.UpdatedAt = time.Now()
		require.NoError(t, env.st.UpsertDeploymentNode(context.Background(), newer))
		close(hold)
		env.waitTask(t, res.TaskID, store.TaskStatusSucceeded)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "9.9.9", got.CurrentVersion, "late upgrade result must not overwrite a newer operation")
	})

	t.Run("late upgrade failure settles the stale task without writing the node", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-late-fail")
		hold := make(chan struct{})
		entered := make(chan struct{})
		env.fake.deployHold = hold
		env.fake.deployEntered = entered
		env.fake.failAfterSwitch = true
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("late upgrade health failed")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-late-fail")
		require.Empty(t, res.Error)
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("upgrade deploy did not start")
		}
		newer := dn
		newer.CurrentVersion = "9.9.9"
		newer.Status = store.DeploymentNodeStatusRunning
		newer.UpdatedAt = time.Now()
		require.NoError(t, env.st.UpsertDeploymentNode(context.Background(), newer))
		close(hold)
		require.Eventually(t, func() bool {
			taskRec, err := env.st.GetTask(context.Background(), res.TaskID)
			return err == nil && (taskRec.Status == store.TaskStatusFailed || taskRec.Status == store.TaskStatusUnknown)
		}, 3*time.Second, 20*time.Millisecond, "stale upgrade task must not stay running")
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, "9.9.9", got.CurrentVersion, "late upgrade failure must not overwrite a newer operation")
		require.Equal(t, store.DeploymentNodeStatusRunning, got.Status)
		require.Equal(t, 0, env.fake.rollbackCount(), "stale failure must not roll back a newer operation")
	})

	t.Run("ssh disconnect during in-place upgrade records unknown without rollback", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-disconnect")
		env.fake.failAfterSwitch = true
		env.fake.failDeployIf = func(in sshdeploy.DeployInput) error {
			if deployInputHasImage(in, "nginx:v2") {
				return fmt.Errorf("ssh: disconnect, reason 11: connection lost")
			}
			return nil
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-disconnect")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusUnknown)
		require.Equal(t, 0, env.fake.rollbackCount(), "unconfirmed live state must not auto-rollback")
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Equal(t, "1.0.0", got.CurrentVersion, "disconnect must keep last confirmed version")
	})

	t.Run("ssh disconnect during in-place connect records unknown without rollback", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-connect-disconnect")
		sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
			return nil, "", fmt.Errorf("ssh: disconnect, reason 11: connection lost")
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-connect-disconnect")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusUnknown)
		require.Equal(t, 0, env.fake.rollbackCount(), "unconfirmed connect must not auto-rollback")
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Equal(t, "1.0.0", got.CurrentVersion, "connect disconnect must keep last confirmed version")
	})

	t.Run("ssh disconnect during in-place preflight records unknown without rollback", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-preflight-disconnect")
		env.fake.probeErr = fmt.Errorf("ssh: disconnect, reason 11: connection lost")
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-preflight-disconnect")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusUnknown)
		require.Equal(t, 0, env.fake.rollbackCount(), "unconfirmed preflight must not auto-rollback")
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Equal(t, "1.0.0", got.CurrentVersion, "preflight disconnect must keep last confirmed version")
	})

	t.Run("ssh disconnect during first install records unknown without previous", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
			return nil, "", fmt.Errorf("ssh: disconnect, reason 11: connection lost")
		}
		v1 := putSSHUpgradePackage(t, env.st, "demo-web", "1.0.0", "switch", "nginx:v1", "")
		res := env.deploy(t, v1, "web-first-disconnect")
		require.Empty(t, res.Error)
		env.waitTask(t, res.TaskID, store.TaskStatusUnknown)
		require.Equal(t, 0, env.fake.rollbackCount(), "unconfirmed first install must not invent a rollback")
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-first-disconnect")
		require.NoError(t, err)
		got, err := env.st.GetDeploymentNode(context.Background(), dep.ID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Empty(t, got.PreviousVersion, "first install disconnect must not invent a previous version")
	})

	t.Run("two node partial success is not overall rolled_back", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t, "ssh-upg-1", "ssh-upg-2")
		v1 := putSSHUpgradePackage(t, env.st, "demo-web", "1.0.0", "switch", "nginx:v1", "")
		w := postTask(t, env.h, env.sess, "/api/v1/packages/deploy", map[string]any{
			"package_id": v1,
			"node_ids":   []string{"ssh-upg-1", "ssh-upg-2"},
			"instance":   "web-partial",
			"runtime":    "compose",
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		for _, r := range decodeDeployResults(t, w) {
			require.Empty(t, r.Error)
			env.waitTask(t, r.TaskID, store.TaskStatusSucceeded)
		}
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		w = postTask(t, env.h, env.sess, "/api/v1/packages/deploy", map[string]any{
			"package_id": v2,
			"node_ids":   []string{"ssh-upg-1", "ssh-upg-2"},
			"instance":   "web-partial",
			"runtime":    "compose",
		})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		for _, r := range decodeDeployResults(t, w) {
			env.waitTask(t, r.TaskID, store.TaskStatusSucceeded)
		}
		dep, err := env.st.GetDeploymentByName(context.Background(), "web-partial")
		require.NoError(t, err)
		env.fake.rollbackVerifyFailAfter = 1
		env.fake.rollbackVerifyErr = fmt.Errorf("node rollback probe failed")
		rb := postTask(t, env.h, env.sess, "/api/v1/deployments/"+dep.ID+"/rollback", map[string]any{})
		require.Equal(t, http.StatusOK, rb.Code, rb.Body.String())
		var body struct {
			Status  string `json:"status"`
			Results []struct {
				NodeID string `json:"node_id"`
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal(rb.Body.Bytes(), &body))
		require.NotEqual(t, "rolled_back", body.Status)
		require.Len(t, body.Results, 2)
		var succeeded, failed int
		for _, r := range body.Results {
			if r.Status == "rolled_back" {
				succeeded++
				require.Empty(t, r.Error)
				continue
			}
			failed++
			require.NotEmpty(t, r.Error)
			require.NotEqual(t, "rolled_back", r.Status)
		}
		require.Equal(t, 1, succeeded, "one node must succeed")
		require.Equal(t, 1, failed, "one node must fail")
	})

	t.Run("cancel during upgrade records unknown without overwriting confirmed version", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		dn := env.installV1(t, "web-cancel")
		hold := make(chan struct{})
		entered := make(chan struct{})
		env.fake.deployHold = hold
		env.fake.deployEntered = entered
		v2 := putSSHUpgradePackage(t, env.st, "demo-web", "2.0.0", "switch", "nginx:v2", "")
		res := env.deploy(t, v2, "web-cancel")
		require.Empty(t, res.Error)
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("upgrade deploy did not start")
		}
		cancel := postTask(t, env.h, env.sess, "/api/v1/tasks/"+res.TaskID+"/cancel", nil)
		require.Equal(t, http.StatusNoContent, cancel.Code, cancel.Body.String())
		close(hold)
		require.Eventually(t, func() bool { return !SSHDeployRunning(res.TaskID) }, 3*time.Second, 10*time.Millisecond)
		got, err := env.st.GetDeploymentNode(context.Background(), dn.DeploymentID, env.nodeID)
		require.NoError(t, err)
		require.Equal(t, store.DeploymentNodeStatusUnknown, got.Status)
		require.Equal(t, "1.0.0", got.CurrentVersion, "cancel must not overwrite last confirmed version")
	})

	t.Run("openapi node status includes unknown", func(t *testing.T) {
		env := setupSSHUpgradeEnv(t)
		req := getTask(t, env.h, env.sess, "/api/v1/openapi.json")
		require.Equal(t, http.StatusOK, req.Code)
		require.Contains(t, req.Body.String(), `"unknown"`)
		require.Contains(t, req.Body.String(), `"rolled_back"`)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(req.Body.Bytes(), &doc))
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		node := schemas["DeploymentNode"].(map[string]any)["properties"].(map[string]any)["status"].(map[string]any)
		enum := node["enum"].([]any)
		found := false
		for _, v := range enum {
			if v == "unknown" {
				found = true
			}
		}
		require.True(t, found, "OpenAPI DeploymentNode.status must include unknown")
	})
}
