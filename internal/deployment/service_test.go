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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- fakes ---

// fakeStream replays a fixed event sequence then returns io.EOF, mirroring
// the agent RunTask stream so task.Service.dispatch ingests terminal events.
type fakeStream struct {
	ctx    context.Context
	events []*agentv1.TaskEvent
	idx    int
}

func (f *fakeStream) Recv() (*agentv1.TaskEvent, error) {
	if f.idx < len(f.events) {
		ev := f.events[f.idx]
		f.idx++
		return ev, nil
	}
	return nil, io.EOF
}

func (f *fakeStream) Header() (metadata.MD, error) { return nil, nil }
func (f *fakeStream) Trailer() metadata.MD         { return nil }
func (f *fakeStream) CloseSend() error             { return nil }
func (f *fakeStream) Context() context.Context     { return f.ctx }
func (f *fakeStream) SendMsg(any) error            { return nil }
func (f *fakeStream) RecvMsg(any) error            { return nil }

// fakeAgent is a fake agentv1.AgentServiceClient. RunTask records the spec
// and streams task_started plus a terminal event (succeeded, or failed when
// failTask is set). Probe reports every item ok with a current agent clock so
// the package preflight passes. The remaining methods are unused stubs.
type fakeAgent struct {
	mu       sync.Mutex
	spec     *agentv1.TaskSpec
	failTask bool
}

func (f *fakeAgent) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	f.mu.Lock()
	f.spec = in
	f.mu.Unlock()
	terminal := task.EventTaskSucceeded
	if f.failTask {
		terminal = task.EventTaskFailed
	}
	now := time.Now().UnixMilli()
	return &fakeStream{ctx: ctx, events: []*agentv1.TaskEvent{
		{TaskId: in.GetTaskId(), Seq: 1, Type: task.EventTaskStarted, Timestamp: now},
		{TaskId: in.GetTaskId(), Seq: 2, Type: terminal, Timestamp: now},
	}}, nil
}

func (f *fakeAgent) Probe(_ context.Context, in *agentv1.ProbeRequest, _ ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	outs := make([]*agentv1.ProbeOutcome, 0, len(in.GetItems()))
	for _, it := range in.GetItems() {
		outs = append(outs, &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true})
	}
	return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
}

func (f *fakeAgent) CancelTask(context.Context, *agentv1.CancelRequest, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgent) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	return &agentv1.Facts{}, nil
}

func (f *fakeAgent) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgent) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("fakeAgent: unexpected TailLogs call")
}

func (f *fakeAgent) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("fakeAgent: unexpected OpenTerminal call")
}

func (f *fakeAgent) lastSpec() *agentv1.TaskSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.spec
}

// fakeSession adapts a fake client to task.AgentSession.
type fakeSession struct{ client agentv1.AgentServiceClient }

func (s fakeSession) AgentClient() agentv1.AgentServiceClient { return s.client }

// fakeSessions is a static node → session map; missing nodes are offline.
type fakeSessions map[string]agentv1.AgentServiceClient

func (f fakeSessions) Session(nodeID string) (task.AgentSession, bool) {
	c, ok := f[nodeID]
	if !ok {
		return nil, false
	}
	return fakeSession{client: c}, true
}

// --- helpers ---

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestService wires a task service and a deployment service over the same
// store and sessions, with a millisecond poll interval so tests settle fast.
func newTestService(t *testing.T, st *store.Store, sessions task.SessionLookup) (*Service, *task.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, discardLogger())
	svc := NewService(st, tasks, sessions, discardLogger())
	svc.PollInterval = 5 * time.Millisecond
	return svc, tasks
}

func createNode(t *testing.T, st *store.Store, id, group string) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: id, Hostname: id + ".example.com", Group: group,
		Status: store.StatusOnline, CreatedAt: time.Now(),
	}))
}

func saveFacts(t *testing.T, st *store.Store, nodeID, osName, arch string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{Os: osName, Arch: arch})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}

// putSystemdPackage stores a minimal scope:instance systemd package (one
// fake artifact, one template, a clock preflight and an exec readiness) and
// returns its package ID.
func putSystemdPackage(t *testing.T, st *store.Store, arts *artifact.Service, name string) string {
	t.Helper()
	meta, err := arts.Put(context.Background(), "app-1.0.0.tgz", bytes.NewReader([]byte("fake app binaries")))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"app-1.0.0.tgz": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: ` + name + `
  version: 1.0.0
  revision: 1
platforms: [linux/amd64, linux/arm64]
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
      name: opsx-` + name + `
      exec: "{{ .Instance.Current }}/bin/app"
preflight:
  - clock: {}
health:
  readiness:
    exec:
      command: ["true"]
`)
	templates, err := json.Marshal(map[string]string{
		"templates/app.conf.tmpl": "greeting={{ .Params.greeting }}\nversion={{ .Version }}\n",
	})
	require.NoError(t, err)
	id := name + "-1.0.0-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: "1.0.0", Revision: 1,
		Manifest: manifest, Lock: lockBytes, Templates: templates,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// putComposePackage stores a minimal scope:instance compose package (one
// image tar loaded via docker load, one compose file) and returns its ID.
func putComposePackage(t *testing.T, st *store.Store, arts *artifact.Service, name string) string {
	t.Helper()
	meta, err := arts.Put(context.Background(), "redis-7.tar", bytes.NewReader([]byte("fake image tar")))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"redis-7.tar": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: ` + name + `
  version: 1.0.0
  revision: 1
platforms: [linux/amd64]
scope: instance
runtimes:
  compose:
    images:
      - ref: "redis:7"
        artifact: "redis-7.tar"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
preflight:
  - clock: {}
health:
  readiness:
    exec:
      command: ["true"]
`)
	templates, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  redis:\n    image: redis:7\n",
	})
	require.NoError(t, err)
	id := name + "-1.0.0-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: "1.0.0", Revision: 1,
		Manifest: manifest, Lock: lockBytes, Templates: templates,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// nodeState reads one node's rollout state, failing the test when absent.
func nodeState(t *testing.T, st *store.Store, depID, nodeID string) store.DeploymentNode {
	t.Helper()
	n, err := st.GetDeploymentNode(context.Background(), depID, nodeID)
	require.NoError(t, err)
	return n
}

// taskSteps decodes the stored step list of a task.
func taskSteps(t *testing.T, st *store.Store, taskID string) []*agentv1.Step {
	t.Helper()
	tk, err := st.GetTask(context.Background(), taskID)
	require.NoError(t, err)
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(tk.Spec, &steps))
	return steps
}

func stepModules(steps []*agentv1.Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.GetModule())
	}
	return out
}

// --- tests ---

func TestDeployCreatesPerNodeState(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	c1, c2 := &fakeAgent{}, &fakeAgent{}
	svc, tasks := newTestService(t, st, fakeSessions{"node-1": c1, "node-2": c2})
	ctx := context.Background()

	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	saveFacts(t, st, "node-2", "linux", "arm64")

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1","node-2"]}`,
		Values:  `{"greeting":"howdy"}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	wantRelease := "/opt/opsx/apps/myapp/releases/1.0.0-1"
	for _, nodeID := range []string{"node-1", "node-2"} {
		n := nodeState(t, st, "dep-1", nodeID)
		require.Equal(t, store.DeploymentNodeStatusRunning, n.Status, "node %s", nodeID)
		require.Equal(t, "1.0.0", n.CurrentVersion, "node %s", nodeID)
		require.Equal(t, wantRelease, n.ReleaseDir, "node %s", nodeID)
	}

	// One task per node under the deployment instance name.
	for _, nodeID := range []string{"node-1", "node-2"} {
		list, err := tasks.List(ctx, nodeID, "")
		require.NoError(t, err)
		require.Len(t, list, 1)
		require.Equal(t, "myapp", list[0].Instance)
		require.Equal(t, store.TaskStatusSucceeded, list[0].Status)
	}

	// The values override reached the rendered config file.
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	var conf string
	for _, s := range taskSteps(t, st, list[0].ID) {
		if s.GetModule() != "file.write" {
			continue
		}
		var args map[string]any
		require.NoError(t, json.Unmarshal(s.GetArgs(), &args))
		if path, _ := args["path"].(string); path == "/opt/opsx/apps/myapp/shared/app.conf" {
			conf, _ = args["content"].(string)
		}
	}
	require.Equal(t, "greeting=howdy\nversion=1.0.0\n", conf)

	// Nodes lists both rollout states.
	nodes, err := svc.Nodes(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)
}

func TestBatchRolloutStopsOnFailure(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	bad, ok := &fakeAgent{failTask: true}, &fakeAgent{}
	svc, tasks := newTestService(t, st, fakeSessions{"node-1": bad, "node-2": ok})
	ctx := context.Background()

	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	saveFacts(t, st, "node-2", "linux", "amd64")

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1","node-2"]}`,
		Rollout: `{"batch":1,"max_failures":0}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	err := svc.Deploy(ctx, "dep-1")
	require.Error(t, err, "a failed node must surface a summary error")

	// The first node failed; the second was never dispatched and stays pending.
	n1 := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusFailed, n1.Status)
	require.Empty(t, n1.CurrentVersion)

	n2 := nodeState(t, st, "dep-1", "node-2")
	require.Equal(t, store.DeploymentNodeStatusPending, n2.Status)
	require.Empty(t, n2.ReleaseDir)

	list, err := tasks.List(ctx, "node-2", "")
	require.NoError(t, err)
	require.Empty(t, list, "second node must not get a task")
	require.Nil(t, ok.lastSpec(), "second node agent must not be dispatched")
	require.NotNil(t, bad.lastSpec(), "first node agent was dispatched")
}

func TestDeployByGroup(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, tasks := newTestService(t, st, fakeSessions{
		"node-1": &fakeAgent{}, "node-2": &fakeAgent{}, "node-3": &fakeAgent{},
	})
	ctx := context.Background()

	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	createNode(t, st, "node-3", "dev")
	for _, id := range []string{"node-1", "node-2", "node-3"} {
		saveFacts(t, st, id, "linux", "amd64")
	}

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"group":"prod"}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	nodes, err := svc.Nodes(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	for _, n := range nodes {
		require.Equal(t, store.DeploymentNodeStatusRunning, n.Status)
		require.Contains(t, []string{"node-1", "node-2"}, n.NodeID)
	}

	// The dev node was not targeted: no rollout state and no task.
	_, err = st.GetDeploymentNode(ctx, "dep-1", "node-3")
	require.ErrorIs(t, err, store.ErrNotFound)
	devTasks, err := tasks.List(ctx, "node-3", "")
	require.NoError(t, err)
	require.Empty(t, devTasks)
}

func TestCreateDuplicateName(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{})
	ctx := context.Background()

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "dup", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}
	require.NoError(t, svc.Create(ctx, dep))

	other := dep
	other.ID = "dep-2"
	err := svc.Create(ctx, other)
	require.ErrorIs(t, err, store.ErrDeploymentExists)

	// Get / List / Delete pass through to the store.
	got, err := svc.Get(ctx, "dep-1")
	require.NoError(t, err)
	require.Equal(t, "dup", got.Name)
	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NoError(t, svc.Delete(ctx, "dep-1"))
	_, err = svc.Get(ctx, "dep-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestCreateValidation(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{})
	ctx := context.Background()

	base := store.DeploymentRecord{ID: "dep-x", Name: "valid", PackageID: pkgID, Runtime: "systemd", Targets: `{"nodes":["node-1"]}`}

	badRuntime := base
	badRuntime.Runtime = "docker"
	require.Error(t, svc.Create(ctx, badRuntime))

	emptyTargets := base
	emptyTargets.Targets = `{}`
	require.Error(t, svc.Create(ctx, emptyTargets))

	noName := base
	noName.Name = ""
	require.Error(t, svc.Create(ctx, noName))
}

func TestDeployComposeRuntime(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putComposePackage(t, st, arts, "testcache")
	svc, tasks := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()

	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "cache", PackageID: pkgID, Runtime: "compose",
		Targets: `{"nodes":["node-1"]}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRunning, n.Status)
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Equal(t, "/opt/opsx/apps/cache/releases/1.0.0-1", n.ReleaseDir)

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 1)
	modules := stepModules(taskSteps(t, st, list[0].ID))
	require.Contains(t, modules, "docker.load")
	require.Contains(t, modules, "compose.up")
	require.Contains(t, modules, "release.switch")
	for _, m := range modules {
		require.NotContains(t, m, "pull", "compose deploy must not pull images")
	}
}

func TestDeployUnsupportedPlatformFailsNode(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, tasks := newTestService(t, st, fakeSessions{"node-riscv": &fakeAgent{}})
	ctx := context.Background()

	createNode(t, st, "node-riscv", "prod")
	saveFacts(t, st, "node-riscv", "linux", "riscv64")

	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-riscv"]}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	require.Error(t, svc.Deploy(ctx, "dep-1"))

	n := nodeState(t, st, "dep-1", "node-riscv")
	require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
	list, err := tasks.List(ctx, "node-riscv", "")
	require.NoError(t, err)
	require.Empty(t, list, "unsupported platform must not create a task")
}
