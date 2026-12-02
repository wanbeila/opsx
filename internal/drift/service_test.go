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

package drift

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
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func TestRunOnceDetectsDrift(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	createNode(t, st, "node-1")
	require.NoError(t, st.UpsertExpectedFile(ctx, store.ExpectedFile{
		DeploymentID: "dep-1", NodeID: "node-1",
		Path: "/opt/opsx/apps/myapp/shared/app.conf", SHA256: "expected-sha", UpdatedAt: time.Now(),
	}))
	agent := &scriptedAgent{result: mismatchResult(t, "/opt/opsx/apps/myapp/shared/app.conf", "expected-sha", "actual-sha", "hacked")}
	svc, tasks := newDriftService(t, st, fakeSessions{"node-1": agent})

	require.NoError(t, svc.RunOnce(ctx))

	got, err := st.ListDriftRecords(ctx, store.DriftFilter{NodeID: "node-1", Status: store.DriftStatusOpen})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "dep-1", got[0].DeploymentID)
	require.Equal(t, "/opt/opsx/apps/myapp/shared/app.conf", got[0].Path)
	require.Equal(t, "expected-sha", got[0].ExpectedSHA)
	require.Equal(t, "actual-sha", got[0].ActualSHA)
	require.Equal(t, "hacked", got[0].ActualContent)

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "drift-node-1", list[0].Instance)
	require.Equal(t, store.TaskStatusSucceeded, list[0].Status)
	events, err := st.TaskEvents(ctx, list[0].ID)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, string(ev.Result), "hacked", "drift.check results must not keep file content")
	}
}

func TestDriftSkipsBusyNodes(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	createNode(t, st, "node-1")
	require.NoError(t, st.UpsertExpectedFile(ctx, store.ExpectedFile{
		DeploymentID: "dep-1", NodeID: "node-1",
		Path: "/opt/opsx/apps/myapp/shared/app.conf", SHA256: "expected-sha", UpdatedAt: time.Now(),
	}))
	require.NoError(t, st.CreateTask(ctx, store.Task{
		ID: "busy-1", NodeID: "node-1", Instance: "myapp", Status: store.TaskStatusRunning,
		Spec: []byte(`[]`), CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}))
	agent := &scriptedAgent{result: mismatchResult(t, "/opt/opsx/apps/myapp/shared/app.conf", "expected-sha", "actual-sha", "hacked")}
	svc, tasks := newDriftService(t, st, fakeSessions{"node-1": agent})

	require.NoError(t, svc.RunOnce(ctx))

	list, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, list, 1, "a running task must suppress drift.check")
	require.Equal(t, "busy-1", list[0].ID)
	require.Empty(t, agent.specs())
	got, err := st.ListDriftRecords(ctx, store.DriftFilter{NodeID: "node-1"})
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestRunOnceResolvesRecovered(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	createNode(t, st, "node-1")
	const path = "/opt/opsx/apps/myapp/shared/app.conf"
	require.NoError(t, st.UpsertExpectedFile(ctx, store.ExpectedFile{
		DeploymentID: "dep-1", NodeID: "node-1", Path: path, SHA256: "expected-sha", UpdatedAt: time.Now(),
	}))
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-open", DeploymentID: "dep-1", NodeID: "node-1", Path: path,
		ExpectedSHA: "expected-sha", ActualSHA: "old", ActualContent: "old",
		Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))
	agent := &scriptedAgent{result: []byte(`{"mismatches":[],"checked":1}`)}
	svc, _ := newDriftService(t, st, fakeSessions{"node-1": agent})

	require.NoError(t, svc.RunOnce(ctx))

	got, err := st.GetDriftRecord(ctx, "d-open")
	require.NoError(t, err)
	require.Equal(t, store.DriftStatusOverwritten, got.Status)
	require.Equal(t, "system", got.ResolvedBy)
	require.False(t, got.ResolvedAt.IsZero())
}

func TestAcceptCreatesPatch(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-open", DeploymentID: "dep-1", NodeID: "node-1",
		Path:        "/opt/opsx/apps/myapp/shared/app.conf",
		ExpectedSHA: "aa", ActualSHA: "bb", ActualContent: "kept-by-hand\n",
		Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))
	svc, _ := newDriftService(t, st, fakeSessions{})

	require.NoError(t, svc.Accept(ctx, "d-open", "op"))

	got, err := st.GetDriftRecord(ctx, "d-open")
	require.NoError(t, err)
	require.Equal(t, store.DriftStatusAccepted, got.Status)
	require.Equal(t, "op", got.ResolvedBy)
	patch, err := st.GetFilePatch(ctx, "dep-1", "/opt/opsx/apps/myapp/shared/app.conf")
	require.NoError(t, err)
	require.Equal(t, "kept-by-hand\n", patch.Content)
	require.Equal(t, "op", patch.AcceptedBy)

	files, err := st.ListExpectedFiles(ctx, "dep-1", "node-1")
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, "bb", files[0].SHA256, "accept must retarget the expected hash so the next scan does not re-alert")
}

func TestAcceptRejectsTruncatedOrMissing(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	svc, _ := newDriftService(t, st, fakeSessions{})
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-cut", DeploymentID: "dep-1", NodeID: "node-1",
		Path:        "/opt/opsx/apps/myapp/shared/app.conf",
		ExpectedSHA: "aa", ActualSHA: "bb", ActualContent: "prefix-only",
		Truncated: true, Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))
	require.ErrorIs(t, svc.Accept(ctx, "d-cut", "op"), ErrDriftNotAcceptable)
	_, err := st.GetFilePatch(ctx, "dep-1", "/opt/opsx/apps/myapp/shared/app.conf")
	require.ErrorIs(t, err, store.ErrNotFound)

	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-gone", DeploymentID: "dep-1", NodeID: "node-1",
		Path:        "/opt/opsx/apps/myapp/shared/missing.conf",
		ExpectedSHA: "aa", ActualContent: "",
		Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))
	require.ErrorIs(t, svc.Accept(ctx, "d-gone", "op"), ErrDriftNotAcceptable)
}

func TestOverwriteRedeploys(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts)
	ctx := context.Background()
	createNode(t, st, "node-1")
	saveFacts(t, st, "node-1")
	agent := &scriptedAgent{}
	sessions := fakeSessions{"node-1": agent}
	deps, tasks := newDeployment(t, st, sessions)
	require.NoError(t, deps.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, deps.Deploy(ctx, "dep-1"))
	before, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)

	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-open", DeploymentID: "dep-1", NodeID: "node-1",
		Path:        "/opt/opsx/apps/myapp/shared/app.conf",
		ExpectedSHA: "aa", ActualSHA: "bb", ActualContent: "edited",
		Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))
	svc := NewService(st, tasks, sessions, deps, discardLogger())
	svc.PollInterval = 5 * time.Millisecond

	require.NoError(t, svc.Overwrite(ctx, "d-open", "op"))

	got, err := st.GetDriftRecord(ctx, "d-open")
	require.NoError(t, err)
	require.Equal(t, store.DriftStatusOverwritten, got.Status)
	require.Equal(t, "op", got.ResolvedBy)
	after, err := tasks.List(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, after, len(before)+1)
}

func TestStartIntervalFloor(t *testing.T) {
	require.Equal(t, 30*time.Second, clampInterval(time.Second))
	require.Equal(t, 30*time.Second, clampInterval(0))
	require.Equal(t, 5*time.Minute, clampInterval(5*time.Minute))

	st := openStore(t)
	svc, _ := newDriftService(t, st, fakeSessions{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		svc.Start(ctx, time.Second)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after cancel")
	}
}

func mismatchResult(t *testing.T, path, expected, actual, content string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"mismatches": []map[string]any{{
			"path": path, "expected": expected, "actual": actual, "content": content, "truncated": false,
		}},
		"checked": 1,
	})
	require.NoError(t, err)
	return b
}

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

func createNode(t *testing.T, st *store.Store, id string) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: id, Hostname: id + ".example.com", Status: store.StatusOnline, CreatedAt: time.Now(),
	}))
}

func saveFacts(t *testing.T, st *store.Store, nodeID string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{Os: "linux", Arch: "amd64"})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}

func newDriftService(t *testing.T, st *store.Store, sessions task.SessionLookup) (*Service, *task.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, discardLogger())
	deps := deployment.NewService(st, tasks, sessions, nil, nil, nil, discardLogger())
	deps.PollInterval = 5 * time.Millisecond
	svc := NewService(st, tasks, sessions, deps, discardLogger())
	svc.PollInterval = 5 * time.Millisecond
	return svc, tasks
}

func newDeployment(t *testing.T, st *store.Store, sessions task.SessionLookup) (*deployment.Service, *task.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, discardLogger())
	deps := deployment.NewService(st, tasks, sessions, nil, nil, nil, discardLogger())
	deps.PollInterval = 5 * time.Millisecond
	return deps, tasks
}

func putSystemdPackage(t *testing.T, st *store.Store, arts *artifact.Service) string {
	t.Helper()
	meta, err := arts.Put(context.Background(), "app-1.0.0.tgz", bytes.NewReader([]byte("fake app binaries")))
	require.NoError(t, err)
	lock, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"app-1.0.0.tgz": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: testapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    greeting: { type: string, default: hello }
runtimes:
  systemd:
    artifacts:
      - { src: "app-{{ .Version }}.tgz", dest: bin/, extract: true }
    files:
      - { template: templates/app.conf.tmpl, dest: shared/app.conf }
    unit:
      name: opsx-testapp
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
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: "testapp-1.0.0-1", Name: "testapp", Version: "1.0.0", Revision: 1,
		Manifest: manifest, Lock: lock, Templates: templates, Trust: "unsigned", CreatedAt: time.Now(),
	}))
	return "testapp-1.0.0-1"
}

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

// scriptedAgent succeeds every RunTask. When result is set, the stream
// includes a step_succeeded event carrying that JSON before task_succeeded.
type scriptedAgent struct {
	agentv1.AgentServiceClient
	mu      sync.Mutex
	specLog []*agentv1.TaskSpec
	result  []byte
}

func (a *scriptedAgent) specs() []*agentv1.TaskSpec {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*agentv1.TaskSpec{}, a.specLog...)
}

func (a *scriptedAgent) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	a.mu.Lock()
	a.specLog = append(a.specLog, in)
	result := a.result
	a.mu.Unlock()
	now := time.Now().UnixMilli()
	events := []*agentv1.TaskEvent{
		{TaskId: in.GetTaskId(), Seq: 1, Type: task.EventTaskStarted, Timestamp: now},
	}
	if len(result) > 0 {
		events = append(events, &agentv1.TaskEvent{
			TaskId: in.GetTaskId(), Seq: 2, StepId: "drift.check", Type: "step_succeeded",
			Result: result, Timestamp: now,
		})
	}
	events = append(events, &agentv1.TaskEvent{
		TaskId: in.GetTaskId(), Seq: int64(len(events) + 1), Type: task.EventTaskSucceeded, Timestamp: now,
	})
	return &fakeStream{ctx: ctx, events: events}, nil
}

func (a *scriptedAgent) Probe(_ context.Context, in *agentv1.ProbeRequest, _ ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	outs := make([]*agentv1.ProbeOutcome, 0, len(in.GetItems()))
	for _, it := range in.GetItems() {
		outs = append(outs, &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true})
	}
	return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
}

func (a *scriptedAgent) CancelTask(context.Context, *agentv1.CancelRequest, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}
func (a *scriptedAgent) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	return &agentv1.Facts{}, nil
}
func (a *scriptedAgent) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}
func (a *scriptedAgent) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}
func (a *scriptedAgent) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("scriptedAgent: unexpected TailLogs")
}
func (a *scriptedAgent) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("scriptedAgent: unexpected OpenTerminal")
}

type fakeSession struct{ client agentv1.AgentServiceClient }

func (s fakeSession) AgentClient() agentv1.AgentServiceClient { return s.client }

type fakeSessions map[string]agentv1.AgentServiceClient

func (f fakeSessions) Session(nodeID string) (task.AgentSession, bool) {
	c, ok := f[nodeID]
	if !ok {
		return nil, false
	}
	return fakeSession{c}, true
}
