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
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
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
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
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
// failTask is set or the optional failIf predicate matches the spec). Probe
// reports every item ok with a current agent clock so the package preflight
// passes. The remaining methods are unused stubs.
type fakeAgent struct {
	agentv1.AgentServiceClient
	mu        sync.Mutex
	spec      *agentv1.TaskSpec
	specs     []*agentv1.TaskSpec
	failTask  bool
	failIf    func(*agentv1.TaskSpec) bool
	reloads   []*agentv1.ScrapeTargets
	reloadErr error
	// blockOn, when positive, makes the Nth RunTask signal entered and
	// wait for hold before returning. Both channels are optional.
	blockOn int
	entered chan struct{}
	hold    chan struct{}
}

func (f *fakeAgent) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	f.mu.Lock()
	f.spec = in
	f.specs = append(f.specs, in)
	n := len(f.specs)
	fail := f.failTask || (f.failIf != nil && f.failIf(in))
	block := f.blockOn > 0 && n == f.blockOn
	entered, hold := f.entered, f.hold
	f.mu.Unlock()
	if block {
		if entered != nil {
			close(entered)
		}
		if hold != nil {
			<-hold
		}
	}
	terminal := task.EventTaskSucceeded
	if fail {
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

func (f *fakeAgent) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgent) ReloadScrapeTargets(_ context.Context, in *agentv1.ScrapeTargets, _ ...grpc.CallOption) (*agentv1.Ack, error) {
	f.mu.Lock()
	f.reloads = append(f.reloads, in)
	err := f.reloadErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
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

// allSpecs returns every dispatched spec in dispatch order.
func (f *fakeAgent) allSpecs() []*agentv1.TaskSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*agentv1.TaskSpec{}, f.specs...)
}

// healthFalseSpec reports whether the spec's health.wait step runs the
// "false" command — the must-fail readiness of bad upgrade packages. It
// lets one fake agent fail the upgrade task while the rollback task
// (old package, "true" readiness) succeeds.
func healthFalseSpec(spec *agentv1.TaskSpec) bool {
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
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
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
	return newTestServiceWithLogger(t, st, sessions, discardLogger())
}

// newTestServiceWithLogger is newTestService with a caller-supplied logger
// so tests can assert on warning output (e.g. nested route overlaps).
func newTestServiceWithLogger(t *testing.T, st *store.Store, sessions task.SessionLookup, logger *slog.Logger) (*Service, *task.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, discardLogger())
	svc := NewService(st, tasks, sessions, nil, nil, nil, logger)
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
	return putSystemdPackageOpts(t, st, arts, name, "1.0.0", "", "true")
}

// putSystemdPackageOpts stores a systemd package variant with the given
// version, upgrade.rollback strategy ("" omits the upgrade section, which
// behaves as switch) and readiness exec command ("false" must fail).
func putSystemdPackageOpts(t *testing.T, st *store.Store, arts *artifact.Service, name, version, rollback, readyCmd string) string {
	t.Helper()
	artName := "app-" + version + ".tgz"
	meta, err := arts.Put(context.Background(), artName, bytes.NewReader([]byte("fake app binaries "+version)))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		artName: {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	upgrade := ""
	if rollback != "" {
		upgrade = "upgrade:\n  rollback: " + rollback + "\n"
	}
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: ` + name + `
  version: ` + version + `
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
      command: ["` + readyCmd + `"]
` + upgrade)
	templates, err := json.Marshal(map[string]string{
		"templates/app.conf.tmpl": "greeting={{ .Params.greeting }}\nversion={{ .Version }}\n",
	})
	require.NoError(t, err)
	id := name + "-" + version + "-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: version, Revision: 1,
		Manifest: manifest, Lock: lockBytes, Templates: templates,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// putComposePackage stores a minimal scope:instance compose package (one
// image tar loaded via docker load, one compose file) and returns its ID.
func putComposePackage(t *testing.T, st *store.Store, arts *artifact.Service, name string) string {
	t.Helper()
	return putComposePackageOpts(t, st, arts, name, "1.0.0", "", "true")
}

// putComposePackageOpts stores a compose package variant with the given
// version, upgrade.rollback strategy and readiness exec command.
func putComposePackageOpts(t *testing.T, st *store.Store, arts *artifact.Service, name, version, rollback, readyCmd string) string {
	t.Helper()
	meta, err := arts.Put(context.Background(), "redis-7.tar", bytes.NewReader([]byte("fake image tar")))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"redis-7.tar": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	upgrade := ""
	if rollback != "" {
		upgrade = "upgrade:\n  rollback: " + rollback + "\n"
	}
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: ` + name + `
  version: ` + version + `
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
      command: ["` + readyCmd + `"]
` + upgrade)
	templates, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  redis:\n    image: redis:7\n",
	})
	require.NoError(t, err)
	id := name + "-" + version + "-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: version, Revision: 1,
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

// --- upgrade / rollback ---

const (
	oldRelease = "/opt/opsx/apps/myapp/releases/1.0.0-1"
	newRelease = "/opt/opsx/apps/myapp/releases/2.0.0-1"
	appCurrent = "/opt/opsx/apps/myapp/current"
)

// specStepArgs decodes the args of the first step of module in a spec.
func specStepArgs(t *testing.T, spec *agentv1.TaskSpec, module string) map[string]any {
	t.Helper()
	for _, s := range spec.GetSteps() {
		if s.GetModule() == module {
			var m map[string]any
			require.NoError(t, json.Unmarshal(s.GetArgs(), &m))
			return m
		}
	}
	t.Fatalf("no %s step in spec", module)
	return nil
}

// deployTestApp creates a one-node systemd deployment of testapp 1.0.0 and
// rolls it out to running, returning the service and the node's agent.
func deployTestApp(t *testing.T, st *store.Store, arts *artifact.Service, agent *fakeAgent) (*Service, *task.Service, string) {
	t.Helper()
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, tasks := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	dep := store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
		Values:  `{"greeting":"howdy"}`,
	}
	require.NoError(t, svc.Create(ctx, dep))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	return svc, tasks, pkgID
}

func TestUpgradeSuccess(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	agent := &fakeAgent{}
	svc, tasks, v1 := deployTestApp(t, st, arts, agent)
	ctx := context.Background()
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")

	require.NoError(t, svc.Upgrade(ctx, "dep-1", v2))

	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRunning, n.Status)
	require.Equal(t, "2.0.0", n.CurrentVersion)
	require.Equal(t, "1.0.0", n.PreviousVersion)
	require.Equal(t, newRelease, n.ReleaseDir)
	require.Equal(t, oldRelease, n.PreviousReleaseDir)

	// The deployment record is rebound to the new package.
	rec, err := svc.Get(ctx, "dep-1")
	require.NoError(t, err)
	require.Equal(t, v2, rec.PackageID)
	require.NotEqual(t, v1, rec.PackageID)

	// Two tasks: the initial deploy and the upgrade; the upgrade switches
	// current to the new release and renders the new version's config.
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 2)
	specs := agent.allSpecs()
	require.Len(t, specs, 2)
	require.Equal(t, newRelease, specStepArgs(t, specs[1], "release.switch")["release"])
	var conf string
	for _, s := range specs[1].GetSteps() {
		if s.GetModule() != "file.write" {
			continue
		}
		var args map[string]any
		require.NoError(t, json.Unmarshal(s.GetArgs(), &args))
		if path, _ := args["path"].(string); path == "/opt/opsx/apps/myapp/shared/app.conf" {
			conf, _ = args["content"].(string)
		}
	}
	require.Equal(t, "greeting=howdy\nversion=2.0.0\n", conf)
}

func TestUpgradeFailureAutoRollback(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	// The agent fails any task whose readiness runs "false": the v2
	// upgrade fails its health check, the rollback (v1 readiness "true")
	// succeeds.
	agent := &fakeAgent{failIf: healthFalseSpec}
	svc, tasks, v1 := deployTestApp(t, st, arts, agent)
	ctx := context.Background()
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "false")

	err := svc.Upgrade(ctx, "dep-1", v2)
	require.Error(t, err, "a failed upgrade must surface an error even when rolled back")

	// current stays on the old version; previous is cleared after the
	// settled rollback.
	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRolledBack, n.Status)
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Equal(t, oldRelease, n.ReleaseDir)
	require.Empty(t, n.PreviousVersion)
	require.Empty(t, n.PreviousReleaseDir)

	// No node reached the new version: the record keeps the old package.
	rec, err := svc.Get(ctx, "dep-1")
	require.NoError(t, err)
	require.Equal(t, v1, rec.PackageID)

	// Three tasks: deploy, failed upgrade, successful rollback. The
	// rollback switches current back to the old release and restarts the
	// unit, probing the old package's readiness.
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 3)
	specs := agent.allSpecs()
	require.Len(t, specs, 3)
	require.Equal(t, newRelease, specStepArgs(t, specs[1], "release.switch")["release"])
	rb := specs[2]
	require.Equal(t, []string{"release.switch", "systemd.restart", "health.wait"}, stepModules(rb.GetSteps()))
	sw := specStepArgs(t, rb, "release.switch")
	require.Equal(t, oldRelease, sw["release"])
	require.Equal(t, appCurrent, sw["current"])
	require.Equal(t, "opsx-testapp.service", specStepArgs(t, rb, "systemd.restart")["unit"])
	require.Equal(t, []any{"true"}, specStepArgs(t, rb, "health.wait")["command"])
}

func TestUpgradeRestoreRequiredStops(t *testing.T) {
	for _, strategy := range []string{"restore_required", "none"} {
		t.Run(strategy, func(t *testing.T) {
			st := openStore(t)
			arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
			agent := &fakeAgent{failIf: healthFalseSpec}
			svc, tasks, v1 := deployTestApp(t, st, arts, agent)
			ctx := context.Background()
			v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", strategy, "false")

			require.Error(t, svc.Upgrade(ctx, "dep-1", v2))

			// failed, no rollback dispatched; the previous release is kept
			// for manual recovery.
			n := nodeState(t, st, "dep-1", "node-1")
			require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
			require.Equal(t, "2.0.0", n.CurrentVersion)
			require.Equal(t, newRelease, n.ReleaseDir)
			require.Equal(t, "1.0.0", n.PreviousVersion)
			require.Equal(t, oldRelease, n.PreviousReleaseDir)

			list, err := tasks.List(ctx, "node-1", "")
			require.NoError(t, err)
			require.Len(t, list, 2, "no rollback task may be dispatched")
			require.Len(t, agent.allSpecs(), 2)

			rec, err := svc.Get(ctx, "dep-1")
			require.NoError(t, err)
			require.Equal(t, v1, rec.PackageID)
		})
	}
}

func TestUpgradeRollbackFailureMarksFailed(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	sessions := fakeSessions{"node-1": &fakeAgent{}}
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, tasks := newTestService(t, st, sessions)
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	// From now on every task fails: the upgrade and its auto rollback.
	sessions["node-1"] = &fakeAgent{failTask: true}
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	require.Error(t, svc.Upgrade(ctx, "dep-1", v2))

	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
	require.Equal(t, "2.0.0", n.CurrentVersion, "the attempted release is recorded")
	require.Equal(t, newRelease, n.ReleaseDir)
	require.Equal(t, "1.0.0", n.PreviousVersion, "previous kept for a manual retry")
	require.Equal(t, oldRelease, n.PreviousReleaseDir)

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 3, "deploy + failed upgrade + failed rollback")
}

func TestUpgradeBatchStopsOnFailure(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putSystemdPackage(t, st, arts, "testapp")
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "false")
	bad, ok := &fakeAgent{failIf: healthFalseSpec}, &fakeAgent{}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": bad, "node-2": ok})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	saveFacts(t, st, "node-2", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
		Targets: `{"nodes":["node-1","node-2"]}`,
		Rollout: `{"batch":1,"max_failures":0}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	require.Error(t, svc.Upgrade(ctx, "dep-1", v2))

	// node-1 failed the upgrade and rolled back — still a batch failure,
	// so node-2 is never upgraded.
	n1 := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRolledBack, n1.Status)
	n2 := nodeState(t, st, "dep-1", "node-2")
	require.Equal(t, store.DeploymentNodeStatusRunning, n2.Status)
	require.Equal(t, "1.0.0", n2.CurrentVersion)
	require.Equal(t, oldRelease, n2.ReleaseDir)
	require.Empty(t, n2.PreviousVersion)
	require.Len(t, ok.allSpecs(), 1, "second node must not be upgraded")
}

func TestUpgradeNeverDeployedNodeFails(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putSystemdPackage(t, st, arts, "testapp")
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	agent := &fakeAgent{}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))

	require.Error(t, svc.Upgrade(ctx, "dep-1", v2), "upgrading a never-deployed node must fail")
	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
	require.Empty(t, agent.allSpecs(), "no task may be dispatched")
}

func TestRollbackNoPrevious(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	agent := &fakeAgent{}
	svc, tasks, _ := deployTestApp(t, st, arts, agent)
	ctx := context.Background()

	err := svc.Rollback(ctx, "dep-1")
	require.Error(t, err, "rollback without a previous version must fail")
	require.Contains(t, err.Error(), "previous")

	// The node keeps running its current version; nothing was dispatched.
	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRunning, n.Status)
	require.Equal(t, "1.0.0", n.CurrentVersion)
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestRollbackSuccess(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	agent := &fakeAgent{}
	svc, tasks, _ := deployTestApp(t, st, arts, agent)
	ctx := context.Background()
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	require.NoError(t, svc.Upgrade(ctx, "dep-1", v2))

	require.NoError(t, svc.Rollback(ctx, "dep-1"))

	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRolledBack, n.Status)
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Equal(t, oldRelease, n.ReleaseDir)
	require.Empty(t, n.PreviousVersion)
	require.Empty(t, n.PreviousReleaseDir)

	// The rollback task switches current back to the previous release and
	// restarts the unit (P1: steps built from the record's current package,
	// whose unit name matches the old release here).
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 3)
	specs := agent.allSpecs()
	require.Len(t, specs, 3)
	rb := specs[2]
	require.Equal(t, []string{"release.switch", "systemd.restart", "health.wait"}, stepModules(rb.GetSteps()))
	sw := specStepArgs(t, rb, "release.switch")
	require.Equal(t, oldRelease, sw["release"])
	require.Equal(t, appCurrent, sw["current"])
	require.Equal(t, "opsx-testapp.service", specStepArgs(t, rb, "systemd.restart")["unit"])

	// A second manual rollback has no previous version left.
	require.Error(t, svc.Rollback(ctx, "dep-1"))
}

func TestUpgradeComposeAutoRollback(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putComposePackage(t, st, arts, "testcache")
	v2 := putComposePackageOpts(t, st, arts, "testcache", "2.0.0", "switch", "false")
	agent := &fakeAgent{failIf: healthFalseSpec}
	svc, tasks := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "cache", PackageID: v1, Runtime: "compose",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	require.Error(t, svc.Upgrade(ctx, "dep-1", v2))

	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusRolledBack, n.Status)
	require.Equal(t, "1.0.0", n.CurrentVersion)
	require.Equal(t, "/opt/opsx/apps/cache/releases/1.0.0-1", n.ReleaseDir)
	require.Empty(t, n.PreviousReleaseDir)

	// The compose rollback brings the project up through the current
	// symlink instead of restarting a unit.
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 3)
	rb := agent.allSpecs()[2]
	require.Equal(t, []string{"release.switch", "compose.up", "health.wait"}, stepModules(rb.GetSteps()))
	require.Equal(t, "/opt/opsx/apps/cache/releases/1.0.0-1", specStepArgs(t, rb, "release.switch")["release"])
	up := specStepArgs(t, rb, "compose.up")
	require.Equal(t, "cache", up["project"])
	require.Equal(t, "/opt/opsx/apps/cache/current/docker-compose.yml", up["file"])
}

// fileWriteContent returns the content of the file.write step targeting
// path, or "" when absent.
func fileWriteContent(steps []*agentv1.Step, path string) string {
	for _, s := range steps {
		if s.GetModule() != "file.write" {
			continue
		}
		var args map[string]any
		if json.Unmarshal(s.GetArgs(), &args) != nil {
			continue
		}
		if p, _ := args["path"].(string); p == path {
			c, _ := args["content"].(string)
			return c
		}
	}
	return ""
}

// resolveConsumerManifest is a scope:instance systemd consumer that binds a
// mysql dependency, uses the agora_web config group and injects a site
// secret, rendering all of them into one config file.
const resolveConsumerManifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: webapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
requires:
  db: { provides: mysql, version: ">=15" }
uses: [agora_web]
params:
  type: object
  properties:
    jwt_keystore_password:
      type: string
      secret: true
      scope: site
      siteKey: agora-jwt-keystore-password
      generate: random32
      immutable: true
runtimes:
  systemd:
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      exec: /bin/true
`

var resolveConsumerTemplates = map[string]string{
	"templates/app.conf.tmpl": "db={{ .Deps.db.host }}:{{ .Deps.db.port }}/{{ .Deps.db.database }}\n" +
		"pw={{ .Deps.db.password }}\n" +
		"cookie={{ .Config.agora_web.cookie_domain }}\n" +
		"secret={{ .Params.jwt_keystore_password }}\n",
}

// saveAgoraWebConfig stores the agora_web config group with a cookie_domain.
func saveAgoraWebConfig(t *testing.T, cfg *config.Service) {
	t.Helper()
	var schema yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("type: object\nproperties:\n  cookie_domain: { type: string }\n"), &schema))
	require.NoError(t, cfg.Save(context.Background(), "agora_web", schema, map[string]any{"cookie_domain": "agora.example.com"}))
}

func TestDeployResolvesDeps(t *testing.T) {
	agent := &fakeAgent{}
	svc, st, secrets, cfg, ext := newResolveFixtureSessions(t, fakeSessions{"n1": agent})
	ctx := context.Background()
	host, port := resolveTCPListener(t)
	registerExternal(t, ext, "mysql", "16.4", host, port)
	saveAgoraWebConfig(t, cfg)

	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")
	pkgID := putManifestPackage(t, st, resolveConsumerManifest, resolveConsumerTemplates)

	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-web", Name: "web", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Bind: `{"db":"customer-pg"}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-web"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-web", "n1").Status)

	// The dispatched config file carries the real dependency outputs, the
	// config group value and the injected site secret (deploy sends real
	// plaintext over mTLS; masking applies only to preview/logs/API).
	list, err := svc.tasks.List(ctx, "n1", "")
	require.NoError(t, err)
	require.Len(t, list, 1)
	conf := fileWriteContent(taskSteps(t, st, list[0].ID), "/opt/opsx/apps/web/shared/app.conf")
	require.Contains(t, conf, "db="+host+":"+strconv.Itoa(port)+"/agora")
	require.Contains(t, conf, "pw=s3cret-pw")
	require.Contains(t, conf, "cookie=agora.example.com")

	pw, err := secrets.Get(ctx, sitesecret.Scope{SiteKey: "agora-jwt-keystore-password"})
	require.NoError(t, err)
	pwStr, ok := pw.(string)
	require.True(t, ok)
	require.NotEmpty(t, pwStr)
	require.Contains(t, conf, "secret="+pwStr)
	require.NotContains(t, conf, "{{", "templates must be fully rendered")
}

func TestDepHealthPreflight(t *testing.T) {
	agent := &fakeAgent{}
	svc, st, _, cfg, ext := newResolveFixtureSessions(t, fakeSessions{"n1": agent})
	ctx := context.Background()

	// Register against a reachable listener, then close it so the deploy
	// health recheck finds the external service unreachable.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().(*net.TCPAddr)
	registerExternal(t, ext, "mysql", "16.4", addr.IP.String(), addr.Port)
	saveAgoraWebConfig(t, cfg)
	require.NoError(t, l.Close())

	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")
	pkgID := putManifestPackage(t, st, resolveConsumerManifest, resolveConsumerTemplates)
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-web", Name: "web", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Bind: `{"db":"customer-pg"}`,
	}))

	require.Error(t, svc.Deploy(ctx, "dep-web"), "an unreachable bound dependency must fail the deploy")
	require.Equal(t, store.DeploymentNodeStatusFailed, nodeState(t, st, "dep-web", "n1").Status)

	// Nothing was dispatched: the health preflight rejected the build.
	require.Nil(t, agent.lastSpec(), "no task may be dispatched when a dependency is unhealthy")
	list, err := svc.tasks.List(ctx, "n1", "")
	require.NoError(t, err)
	require.Empty(t, list)
}

// --- gateway route precheck (spec 03 section 12, D-32) ---

// putGatewayPackage stores a systemd package declaring one gateway route
// whose port renders from the http_port param (default 8080).
func putGatewayPackage(t *testing.T, st *store.Store, arts *artifact.Service, name, version, routePath string) string {
	t.Helper()
	return putGatewayPackagePort(t, st, arts, name, version, routePath, "{{ .Params.http_port }}")
}

// putGatewayPackagePort is putGatewayPackage with an explicit port template
// so tests can exercise unresolvable ports.
func putGatewayPackagePort(t *testing.T, st *store.Store, arts *artifact.Service, name, version, routePath, portTmpl string) string {
	t.Helper()
	artName := "app-" + version + ".tgz"
	meta, err := arts.Put(context.Background(), artName, bytes.NewReader([]byte("fake app binaries "+version)))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		artName: {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: ` + name + `
  version: ` + version + `
  revision: 1
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    http_port: { type: integer, default: 8080 }
runtimes:
  systemd:
    artifacts:
      - src: "app-{{ .Version }}.tgz"
        dest: bin/
        extract: true
    unit:
      name: opsx-` + name + `
      exec: "{{ .Instance.Current }}/bin/app"
gateway:
  routes:
    - path: ` + routePath + `
      port: "` + portTmpl + `"
preflight:
  - clock: {}
health:
  readiness:
    exec:
      command: ["true"]
`)
	id := name + "-" + version + "-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: id, Name: name, Version: version, Revision: 1,
		Manifest: manifest, Lock: lockBytes,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

// registerCustomRoute registers a customer-defined gateway route through
// the real parser + gateway service, mirroring the API layer's flow.
func registerCustomRoute(t *testing.T, gw *gateway.Service, name, path string, port int) {
	t.Helper()
	m, err := pkgformat.ParseGatewayRoute([]byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata: { name: ` + name + ` }
path: ` + path + `
port: ` + strconv.Itoa(port) + `
`))
	require.NoError(t, err)
	require.NoError(t, gw.Register(context.Background(), m))
}

// deployGatewayFixture creates one online node and a deployment of the
// given package, returning the deployment id.
func deployGatewayFixture(t *testing.T, st *store.Store, svc *Service, depID, name, pkgID string) {
	t.Helper()
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: depID, Name: name, PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
}

func TestDeployRouteConflictFailsNode(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgA := putGatewayPackage(t, st, arts, "appa", "1.0.0", "/system-api/")
	pkgB := putGatewayPackage(t, st, arts, "appb", "1.0.0", "/system-api")
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	svc, tasks := newTestServiceWithLogger(t, st, fakeSessions{"node-1": &fakeAgent{}}, logger)
	svc.SetGateway(gateway.NewService(st))
	ctx := context.Background()

	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgA)
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-1", "node-1").Status)

	// The second deployment serves the identical path (trailing slash
	// normalized): its node fails before anything is dispatched, and the
	// node failure error names the conflicting pair.
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-2", Name: "appb", PackageID: pkgB, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.Error(t, svc.Deploy(ctx, "dep-2"))
	require.Equal(t, store.DeploymentNodeStatusFailed, nodeState(t, st, "dep-2", "node-1").Status)
	require.Contains(t, buf.String(), "gateway route conflict")
	require.Contains(t, buf.String(), "appa")
	require.Contains(t, buf.String(), "appb")

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 1, "the conflicting deployment must not create a task")
	require.Equal(t, "appa", list[0].Instance)
}

func TestDeployNestedRouteWarns(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgA := putGatewayPackage(t, st, arts, "appa", "1.0.0", "/system/")
	pkgB := putGatewayPackage(t, st, arts, "appb", "1.0.0", "/system/api/")
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	svc, tasks := newTestServiceWithLogger(t, st, fakeSessions{"node-1": &fakeAgent{}}, logger)
	svc.SetGateway(gateway.NewService(st))
	ctx := context.Background()

	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgA)
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-2", Name: "appb", PackageID: pkgB, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))

	// Prefix nesting only warns: the deploy succeeds and the node runs.
	require.NoError(t, svc.Deploy(ctx, "dep-2"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-2", "node-1").Status)
	require.Contains(t, buf.String(), "nested overlap")

	// The warning is also recorded as a task event of the new release.
	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 2)
	var taskID string
	for _, tk := range list {
		if tk.Instance == "appb" {
			taskID = tk.ID
		}
	}
	require.NotEmpty(t, taskID)
	_, evs, err := tasks.Get(ctx, taskID)
	require.NoError(t, err)
	var warned bool
	for _, ev := range evs {
		if ev.Type != "warning" {
			continue
		}
		warned = true
		require.Contains(t, ev.Message, "appa")
		require.Contains(t, ev.Message, "appb")
	}
	require.True(t, warned, "nested route overlap must surface as a task warning event")
}

func TestDeployNoGatewayNilSafe(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgA := putGatewayPackage(t, st, arts, "appa", "1.0.0", "/system-api/")
	pkgB := putGatewayPackage(t, st, arts, "appb", "1.0.0", "/system-api/")
	// No SetGateway: the route precheck is skipped entirely (legacy behavior).
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()

	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgA)
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-2", Name: "appb", PackageID: pkgB, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-2"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-1", "node-1").Status)
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-2", "node-1").Status)
}

func TestDeployCustomRouteConflictFailsNode(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgA := putGatewayPackage(t, st, arts, "appa", "1.0.0", "/system-api/")
	gw := gateway.NewService(st)
	registerCustomRoute(t, gw, "legacy-report", "/system-api/", 9000)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	svc, tasks := newTestServiceWithLogger(t, st, fakeSessions{"node-1": &fakeAgent{}}, logger)
	svc.SetGateway(gw)
	ctx := context.Background()

	// A registered custom route participates in the same check: the
	// package route colliding with it fails the node before dispatch.
	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgA)
	require.Error(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusFailed, nodeState(t, st, "dep-1", "node-1").Status)
	require.Contains(t, buf.String(), "legacy-report")
	require.Contains(t, buf.String(), "appa")

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestDeployWithoutRoutesSkipsCheck(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "plainapp")
	gw := gateway.NewService(st)
	registerCustomRoute(t, gw, "legacy-report", "/system-api/", 9000)
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	svc.SetGateway(gw)
	ctx := context.Background()

	// A package without gateway routes is unaffected by registered routes.
	deployGatewayFixture(t, st, svc, "dep-1", "plainapp", pkgID)
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-1", "node-1").Status)
}

func TestDeployRoutePortRenderFailsNode(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putGatewayPackagePort(t, st, arts, "appa", "1.0.0", "/system-api/", "{{ .Params.nonexistent }}")
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	svc, tasks := newTestServiceWithLogger(t, st, fakeSessions{"node-1": &fakeAgent{}}, logger)
	svc.SetGateway(gateway.NewService(st))
	ctx := context.Background()

	// An unresolvable port template fails the node before dispatch.
	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgID)
	require.Error(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusFailed, nodeState(t, st, "dep-1", "node-1").Status)
	require.Contains(t, buf.String(), "port")

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestUpgradeRouteConflictFailsNode(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgA1 := putGatewayPackage(t, st, arts, "appa", "1.0.0", "/a/")
	pkgA2 := putGatewayPackage(t, st, arts, "appa", "2.0.0", "/b/")
	pkgB := putGatewayPackage(t, st, arts, "appb", "1.0.0", "/b/")
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	svc, _ := newTestServiceWithLogger(t, st, fakeSessions{"node-1": &fakeAgent{}}, logger)
	svc.SetGateway(gateway.NewService(st))
	ctx := context.Background()

	deployGatewayFixture(t, st, svc, "dep-1", "appa", pkgA1)
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-2", Name: "appb", PackageID: pkgB, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-2"))
	prev := nodeState(t, st, "dep-1", "node-1")

	// Upgrading appa onto appb's path fails before dispatch: the node keeps
	// its old release (nothing ran, no rollback needed).
	require.Error(t, svc.Upgrade(ctx, "dep-1", pkgA2))
	n := nodeState(t, st, "dep-1", "node-1")
	require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
	require.Equal(t, prev.CurrentVersion, n.CurrentVersion)
	require.Equal(t, prev.ReleaseDir, n.ReleaseDir)
	require.Contains(t, buf.String(), "gateway route conflict")
	require.Contains(t, buf.String(), "appa")
	require.Contains(t, buf.String(), "appb")
}

func TestRunningDeployPushesTargets(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	rec, err := st.GetPackage(context.Background(), pkgID)
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\nmetrics:\n  - port: \"9187\"\n    path: /metrics\n")...)
	require.NoError(t, st.PutPackage(context.Background(), rec))

	agent := &fakeAgent{}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-1", "node-1").Status)

	rows, err := st.ListScrapeTargetsByNode(ctx, "node-1")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "http://127.0.0.1:9187/metrics", rows[0].URL)

	agent.mu.Lock()
	defer agent.mu.Unlock()
	require.Len(t, agent.reloads, 1)
	require.Len(t, agent.reloads[0].GetTargets(), 1)
	require.Equal(t, "http://127.0.0.1:9187/metrics", agent.reloads[0].GetTargets()[0].GetUrl())
}

func TestScrapePushFailureDoesNotFailDeploy(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	rec, err := st.GetPackage(context.Background(), pkgID)
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\nmetrics:\n  - port: \"9187\"\n")...)
	require.NoError(t, st.PutPackage(context.Background(), rec))

	agent := &fakeAgent{reloadErr: errors.New("reload failed")}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))
	require.Equal(t, store.DeploymentNodeStatusRunning, nodeState(t, st, "dep-1", "node-1").Status)
	agent.mu.Lock()
	defer agent.mu.Unlock()
	require.Len(t, agent.reloads, 1)
}

func TestUpgradeResultConsistency(t *testing.T) {
	t.Run("unknown task keeps last confirmed version", func(t *testing.T) {
		st := openStore(t)
		arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
		agent := &fakeAgent{blockOn: 2, entered: make(chan struct{}), hold: make(chan struct{})}
		svc, tasks, _ := deployTestApp(t, st, arts, agent)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")

		done := make(chan error, 1)
		go func() { done <- svc.Upgrade(ctx, "dep-1", v2) }()
		select {
		case <-agent.entered:
		case <-ctx.Done():
			t.Fatal("upgrade task did not start")
		}
		list, err := tasks.List(context.Background(), "node-1", "")
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(list), 2)
		require.NoError(t, st.UpdateTaskStatus(context.Background(), list[0].ID, store.TaskStatusUnknown, time.Now()))
		defer close(agent.hold)
		select {
		case err := <-done:
			require.Error(t, err)
		case <-ctx.Done():
			t.Fatal("upgrade must settle when the task result is unknown")
		}
		n := nodeState(t, st, "dep-1", "node-1")
		require.Equal(t, store.DeploymentNodeStatusUnknown, n.Status)
		require.Equal(t, "1.0.0", n.CurrentVersion, "unknown must not overwrite last confirmed version")
	})

	t.Run("two node partial upgrade keeps per-node outcomes", func(t *testing.T) {
		st := openStore(t)
		arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
		v1 := putSystemdPackage(t, st, arts, "testapp")
		v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "false")
		bad, ok := &fakeAgent{failIf: healthFalseSpec}, &fakeAgent{}
		svc, _ := newTestService(t, st, fakeSessions{"node-1": bad, "node-2": ok})
		ctx := context.Background()
		createNode(t, st, "node-1", "prod")
		createNode(t, st, "node-2", "prod")
		saveFacts(t, st, "node-1", "linux", "amd64")
		saveFacts(t, st, "node-2", "linux", "amd64")
		require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
			ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
			Targets: `{"nodes":["node-1","node-2"]}`,
			Rollout: `{"batch":2,"max_failures":1}`,
		}))
		require.NoError(t, svc.Deploy(ctx, "dep-1"))
		err := svc.Upgrade(ctx, "dep-1", v2)
		require.Error(t, err, "partial upgrade must not report overall success")
		n1 := nodeState(t, st, "dep-1", "node-1")
		n2 := nodeState(t, st, "dep-1", "node-2")
		require.Equal(t, store.DeploymentNodeStatusRolledBack, n1.Status)
		require.Equal(t, "1.0.0", n1.CurrentVersion)
		require.Equal(t, store.DeploymentNodeStatusRunning, n2.Status)
		require.Equal(t, "2.0.0", n2.CurrentVersion)
	})

	t.Run("rollback boundary stops auto rollback", func(t *testing.T) {
		st := openStore(t)
		arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
		agent := &fakeAgent{failIf: healthFalseSpec}
		svc, tasks, v1 := deployTestApp(t, st, arts, agent)
		ctx := context.Background()
		v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "false")
		rec, err := st.GetPackage(ctx, v2)
		require.NoError(t, err)
		rec.Manifest = append(rec.Manifest, []byte("jobs:\n  - name: db-migrate\n    when: [upgrade]\n    rollback_boundary: true\n    run:\n      command: [\"true\"]\n")...)
		require.NoError(t, st.PutPackage(ctx, rec))

		require.Error(t, svc.Upgrade(ctx, "dep-1", v2))
		n := nodeState(t, st, "dep-1", "node-1")
		require.Equal(t, store.DeploymentNodeStatusFailed, n.Status)
		require.Equal(t, "1.0.0", n.PreviousVersion)
		list, err := tasks.List(ctx, "node-1", "")
		require.NoError(t, err)
		require.Len(t, list, 2, "rollbackCalls == 0 after boundary")
		got, err := svc.Get(ctx, "dep-1")
		require.NoError(t, err)
		require.Equal(t, v1, got.PackageID)
	})
}
