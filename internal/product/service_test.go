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

package product

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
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
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- fakes (mirrors internal/deployment/service_test.go) ---

// fakeStream replays a fixed event sequence then returns io.EOF.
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

// fakeAgent streams task_started plus a terminal event (succeeded, or failed
// when failTask is set or failIf matches the spec). Probe reports all ok.
type fakeAgent struct {
	agentv1.AgentServiceClient
	mu       sync.Mutex
	specs    []*agentv1.TaskSpec
	failTask bool
	failIf   func(*agentv1.TaskSpec) bool
}

func (f *fakeAgent) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	f.mu.Lock()
	f.specs = append(f.specs, in)
	fail := f.failTask || (f.failIf != nil && f.failIf(in))
	f.mu.Unlock()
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

func (f *fakeAgent) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgent) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgent) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("fakeAgent: unexpected TailLogs call")
}

func (f *fakeAgent) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("fakeAgent: unexpected OpenTerminal call")
}

// healthFalseSpec reports whether the spec's health.wait step runs "false".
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

type fakeSession struct{ client agentv1.AgentServiceClient }

func (s fakeSession) AgentClient() agentv1.AgentServiceClient { return s.client }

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

// newTestService wires task, deployment and product services over one store.
func newTestService(t *testing.T, st *store.Store, sessions task.SessionLookup) *Service {
	t.Helper()
	tasks := task.NewService(st, sessions, discardLogger())
	deps := deployment.NewService(st, tasks, sessions, nil, nil, nil, discardLogger())
	deps.PollInterval = 5 * time.Millisecond
	svc := NewService(st, deps, discardLogger())
	svc.SetTaskCreator(tasks)
	return svc
}

func createNode(t *testing.T, st *store.Store, id string) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: id, Hostname: id + ".example.com", Group: "prod",
		Status: store.StatusOnline, CreatedAt: time.Now(),
	}))
}

func saveFacts(t *testing.T, st *store.Store, nodeID string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{Os: "linux", Arch: "amd64"})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}

func putBundle(t *testing.T, st *store.Store, name, version, manifest string) {
	t.Helper()
	require.NoError(t, st.PutProductBundle(context.Background(), store.ProductBundleRecord{
		Name: name, Version: version, Manifest: manifest, CreatedAt: time.Now(),
	}))
}

func putExternal(t *testing.T, st *store.Store, name, provides, version string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, st.CreateExternalService(context.Background(), store.ExternalServiceRecord{
		Name: name, Provides: provides, Version: version, Outputs: "{}", Health: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
}

// stubOpts controls the generated stub package manifest.
type stubOpts struct {
	rollback    string   // upgrade.rollback strategy ("" omits the section)
	before      []string // upgrade.before actions, e.g. backup (D-35)
	readyCmd    string   // health readiness exec command (default "true")
	routes      []string // gateway route paths (port rendered from a literal)
	paramsYAML  string   // full params block override
	composeOnly bool     // declare only the compose runtime
}

// putStubPackage stores a minimal deployable package and returns its ID.
func putStubPackage(t *testing.T, st *store.Store, arts *artifact.Service, name, version string, o stubOpts) string {
	t.Helper()
	ctx := context.Background()
	ready := o.readyCmd
	if ready == "" {
		ready = "true"
	}
	var artName, runtimeBlock, tmplKey, tmplContent string
	if o.composeOnly {
		artName = "img-" + version + ".tar"
		runtimeBlock = "runtimes:\n" +
			"  compose:\n" +
			"    images:\n" +
			"      - ref: \"" + name + ":latest\"\n" +
			"        artifact: \"" + artName + "\"\n" +
			"    files:\n" +
			"      - template: templates/docker-compose.yml.tmpl\n" +
			"        dest: docker-compose.yml"
		tmplKey = "templates/docker-compose.yml.tmpl"
		tmplContent = "services:\n  app:\n    image: " + name + ":latest\n"
	} else {
		artName = "app-" + version + ".tgz"
		runtimeBlock = "runtimes:\n" +
			"  systemd:\n" +
			"    artifacts:\n" +
			"      - src: \"" + artName + "\"\n" +
			"        dest: bin/\n" +
			"        extract: true\n" +
			"    files:\n" +
			"      - template: templates/app.conf.tmpl\n" +
			"        dest: shared/app.conf\n" +
			"    unit:\n" +
			"      name: opsx-" + name + "\n" +
			"      exec: \"{{ .Instance.Current }}/bin/app\""
		tmplKey = "templates/app.conf.tmpl"
		tmplContent = "version={{ .Version }}\n"
	}
	meta, err := arts.Put(ctx, artName, bytes.NewReader([]byte("fake "+name+" "+version)))
	require.NoError(t, err)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		artName: {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	params := o.paramsYAML
	if params == "" {
		params = "params:\n  type: object\n  properties:\n    greeting: { type: string, default: hello }"
	}
	gateway := ""
	if len(o.routes) > 0 {
		var b strings.Builder
		b.WriteString("gateway:\n  routes:\n")
		for _, p := range o.routes {
			b.WriteString("    - path: " + p + "\n      port: \"8080\"\n")
		}
		gateway = b.String()
	}
	upgrade := ""
	if o.rollback != "" || len(o.before) > 0 {
		upgrade = "upgrade:\n"
		if len(o.before) > 0 {
			upgrade += "  before: [" + strings.Join(o.before, ", ") + "]\n"
		}
		if o.rollback != "" {
			upgrade += "  rollback: " + o.rollback + "\n"
		}
	}
	manifest := "apiVersion: opsx.suaniao.tech/v1alpha1\n" +
		"kind: Package\n" +
		"metadata:\n  name: " + name + "\n  version: " + version + "\n  revision: 1\n" +
		"platforms: [linux/amd64, linux/arm64]\n" +
		"scope: instance\n" +
		params + "\n" +
		runtimeBlock + "\n" +
		gateway +
		"preflight:\n  - clock: {}\n" +
		"health:\n  readiness:\n    exec:\n      command: [\"" + ready + "\"]\n" +
		upgrade
	templates, err := json.Marshal(map[string]string{tmplKey: tmplContent})
	require.NoError(t, err)
	id := name + "-" + version + "-1"
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: id, Name: name, Version: version, Revision: 1,
		Manifest: []byte(manifest), Lock: lockBytes, Templates: templates,
		Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return id
}

func newArts(t *testing.T, st *store.Store) *artifact.Service {
	t.Helper()
	return artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
}

// deploymentByName looks up a deployment record by its name.
func deploymentByName(t *testing.T, st *store.Store, name string) store.DeploymentRecord {
	t.Helper()
	list, err := st.ListDeployments(context.Background())
	require.NoError(t, err)
	for _, d := range list {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("deployment %q not found", name)
	return store.DeploymentRecord{}
}

func componentState(t *testing.T, st *store.Store, product, comp string) store.ProductComponent {
	t.Helper()
	c, err := st.GetProductComponent(context.Background(), product, comp)
	require.NoError(t, err)
	return c
}

// --- tests ---

const singleBundleTwoComp = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0, independent_rollback: true }
bindings:
  web:
    api: server
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
`

func TestInstallSingleTopology(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{rollback: "switch", composeOnly: true})
	putBundle(t, st, "agora", "2.3.0", singleBundleTwoComp)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	prod, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	require.Equal(t, "2.3.0", prod.BundleVersion)
	require.Equal(t, "single", prod.Topology)

	// One deployment per component, named <product>-<component>.
	serverDep := deploymentByName(t, st, "agora-server")
	webDep := deploymentByName(t, st, "agora-web")
	require.Equal(t, "systemd", serverDep.Runtime)
	require.Equal(t, "compose", webDep.Runtime, "compose-only package falls back to compose")

	// Default binding web.api -> server is carried into the deployment bind.
	var webBind map[string]string
	require.NoError(t, json.Unmarshal([]byte(webDep.Bind), &webBind))
	require.Equal(t, map[string]string{"api": "server"}, webBind)

	// Both components running with their package versions.
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	require.Equal(t, "1.4.0", sc.CurrentVersion)
	require.NotEmpty(t, sc.DeploymentID)
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusRunning, wc.Status)
	require.Equal(t, "2.3.0", wc.CurrentVersion)

	// Placement recorded and nodes actually rolled out.
	var placement map[string][]string
	require.NoError(t, json.Unmarshal([]byte(prod.Placement), &placement))
	require.Equal(t, []string{"node-1"}, placement["server"])
	require.Equal(t, []string{"node-1"}, placement["web"])
	nodes, err := st.ListDeploymentNodes(ctx, serverDep.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, store.DeploymentNodeStatusRunning, nodes[0].Status)
}

const replacementBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres:      { package: postgres, version: 17.5.0, replaceable_by_external: true }
  system-server: { package: system-server, version: 1.4.0 }
bindings:
  system-server:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: backend
    components: [system-server]
topologies:
  single:
    nodes: 1
    place:
      postgres:      { count: 1 }
      system-server: { count: 1 }
`

func TestInstallExternalReplacement(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	// postgres package intentionally absent: a replaced component needs no package.
	putStubPackage(t, st, arts, "system-server", "1.4.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", replacementBundle)
	putExternal(t, st, "customer-pg", "postgres", "17.5")
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	prod, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
		Topology:     "single",
		Replacements: map[string]string{"postgres": "customer-pg"},
	})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)

	// No postgres deployment; only system-server.
	list, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "agora-system-server", list[0].Name)

	// system-server bind rewritten to the external service.
	var bind map[string]string
	require.NoError(t, json.Unmarshal([]byte(list[0].Bind), &bind))
	require.Equal(t, map[string]string{"db": "customer-pg"}, bind)

	// Replaced component recorded as running against the external version.
	pc := componentState(t, st, "agora", "postgres")
	require.Empty(t, pc.DeploymentID)
	require.Equal(t, store.ProductComponentStatusRunning, pc.Status)
	require.Equal(t, "17.5", pc.CurrentVersion)
}

const clusterBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0 }
stages:
  - name: middleware
    components: [postgres]
topologies:
  medium:
    nodes: 3
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
`

func TestInstallPlacesPrimaryAndReplica(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", clusterBundle)
	sessions := fakeSessions{}
	ctx := context.Background()
	for _, id := range []string{"node-1", "node-2", "node-3"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)

	prod, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "medium"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
	var masterNode, replicaNode string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		switch m.role {
		case "master":
			masterNode = m.nodeID
		case "replica":
			replicaNode = m.nodeID
		}
	}
	require.NotEqual(t, masterNode, replicaNode)
}

func TestInstallRejectsNonReplaceable(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "system-server", "1.4.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", replacementBundle)
	putExternal(t, st, "customer-pg", "postgres", "17.5")
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")

	// system-server is not replaceable_by_external.
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
		Topology:     "single",
		Replacements: map[string]string{"system-server": "customer-pg"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "replaceable")
}

const independentBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  web: { package: web, version: 2.3.0, independent_rollback: true }
stages:
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      web: { count: 1 }
`

func TestInstallIndependentRollbackRequiresSwitch(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{rollback: "restore_required"})
	putBundle(t, st, "agora", "2.3.0", independentBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "switch")
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)
}

const routeConflictBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0 }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
`

func TestInstallRouteConflictBlocks(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{routes: []string{"/system-api/"}})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{routes: []string{"/system-api/"}})
	putBundle(t, st, "agora", "2.3.0", routeConflictBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "conflict")
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestInstallMissingPackage(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	// Only server present; web 2.3.0 is missing from the library.
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", singleBundleTwoComp)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)
}

const spreadBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0 }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  small:
    nodes: 3
    place:
      server: { count: 2, spread: true }
      web:    { count: 1 }
`

func TestInstallSpreadPlacement(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", spreadBundle)
	svc := newTestService(t, st, fakeSessions{
		"node-1": &fakeAgent{}, "node-2": &fakeAgent{}, "node-3": &fakeAgent{},
	})
	ctx := context.Background()
	for _, id := range []string{"node-1", "node-2", "node-3"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
	}

	prod, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "small"})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)

	var placement map[string][]string
	require.NoError(t, json.Unmarshal([]byte(prod.Placement), &placement))
	serverNodes := placement["server"]
	require.Len(t, serverNodes, 2)
	require.NotEqual(t, serverNodes[0], serverNodes[1], "spread must use distinct nodes")

	// The server deployment targets both distinct nodes.
	serverDep := deploymentByName(t, st, "agora-server")
	var targets struct {
		Nodes []string `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal([]byte(serverDep.Targets), &targets))
	require.Len(t, targets.Nodes, 2)
	require.NotEqual(t, targets.Nodes[0], targets.Nodes[1])
}

const requiredParamBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
stages:
  - name: backend
    components: [server]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
`

func TestInstallRequiredParamMissing(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{
		paramsYAML: "params:\n  type: object\n  properties:\n    admin_password: { type: string }\n  required: [admin_password]",
	})
	putBundle(t, st, "agora", "2.3.0", requiredParamBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "admin_password")
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)

	// Providing the required value lets the install proceed.
	prod, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
		Topology: "single",
		Values:   map[string]map[string]any{"server": {"admin_password": "s3cret"}},
	})
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusRunning, prod.Status)
}

func TestDeleteRunningRejected(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", requiredParamBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.NoError(t, err)

	err = svc.Delete(ctx, "agora")
	require.Error(t, err, "running product must not be deletable")
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err, "product must remain")
}

const failureBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  server: { package: server, version: 1.4.0 }
  web:    { package: web, version: 2.3.0 }
stages:
  - name: backend
    components: [server]
  - name: frontend
    components: [web]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
      web:    { count: 1 }
`

func TestInstallStageFailureKeepsDeployed(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	// web readiness runs "false": its task fails on the shared node agent.
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{readyCmd: "false"})
	putBundle(t, st, "agora", "2.3.0", failureBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{failIf: healthFalseSpec}})
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)

	prod, err := st.GetInstalledProduct(ctx, "agora")
	require.NoError(t, err)
	require.Equal(t, store.ProductStatusFailed, prod.Status)
	require.NotEmpty(t, prod.Error)
	require.Equal(t, "frontend", prod.CurrentStage)

	// The succeeded first-stage component is kept running for diagnosis.
	sc := componentState(t, st, "agora", "server")
	require.Equal(t, store.ProductComponentStatusRunning, sc.Status)
	wc := componentState(t, st, "agora", "web")
	require.Equal(t, store.ProductComponentStatusFailed, wc.Status)
}

func TestDeleteFailedCascades(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{readyCmd: "false"})
	putBundle(t, st, "agora", "2.3.0", failureBundle)
	svc := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{failIf: healthFalseSpec}})
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "single"})
	require.Error(t, err)

	require.NoError(t, svc.Delete(ctx, "agora"))
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)
	comps, err := st.ListProductComponents(ctx, "agora")
	require.NoError(t, err)
	require.Empty(t, comps)
	deps, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Empty(t, deps, "component deployments must be cascade-deleted")
}

func TestRetiredExternalRejectsReplacement(t *testing.T) {
	st := openStore(t)
	putBundle(t, st, "agora", "2.3.0", replacementBundle)
	putExternal(t, st, "customer-pg", "postgres", "17.5")
	require.NoError(t, st.SetExternalServiceRetired(context.Background(), "customer-pg", true))
	svc := newTestService(t, st, nil)
	ctx := context.Background()

	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{
		Topology:     "single",
		Replacements: map[string]string{"postgres": "customer-pg"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "retired")
	_, err = st.GetInstalledProduct(ctx, "agora")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestAnyHooks(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "server", "1.4.0", stubOpts{})
	putStubPackage(t, st, arts, "web", "2.3.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", singleBundleTwoComp)
	svc := &Service{store: st}
	ctx := context.Background()

	got, err := svc.AnyHooks(ctx, "agora", "2.3.0")
	require.NoError(t, err)
	require.False(t, got)

	rec, err := st.GetPackage(ctx, "server-1.4.0-1")
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\nhooks:\n  backup: { builtin: postgres.dump }\n")...)
	require.NoError(t, st.PutPackage(ctx, rec))
	got, err = svc.AnyHooks(ctx, "agora", "2.3.0")
	require.NoError(t, err)
	require.True(t, got)
}
