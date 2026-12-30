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

package task

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// --- fakes ---

// fakeRunStream is a fake AgentService_RunTaskClient replaying a fixed
// event sequence. After the events it returns endErr (nil means io.EOF)
// and closes done so tests can wait for the dispatch loop to finish.
type fakeRunStream struct {
	ctx      context.Context
	events   []*agentv1.TaskEvent
	idx      int
	endErr   error
	done     chan struct{}
	doneOnce sync.Once
}

func (f *fakeRunStream) Recv() (*agentv1.TaskEvent, error) {
	if f.idx < len(f.events) {
		ev := f.events[f.idx]
		f.idx++
		return ev, nil
	}
	f.doneOnce.Do(func() { close(f.done) })
	if f.endErr != nil {
		return nil, f.endErr
	}
	return nil, io.EOF
}

func (f *fakeRunStream) Header() (metadata.MD, error) { return nil, nil }
func (f *fakeRunStream) Trailer() metadata.MD         { return nil }
func (f *fakeRunStream) CloseSend() error             { return nil }
func (f *fakeRunStream) Context() context.Context     { return f.ctx }
func (f *fakeRunStream) SendMsg(any) error            { return nil }
func (f *fakeRunStream) RecvMsg(any) error            { return nil }

// fakeAgentClient is a fake agentv1.AgentServiceClient. RunTask records
// the received spec and streams the events built by eventsFn for the
// task; CancelTask records the request. All other methods are unexpected.
type fakeAgentClient struct {
	agentv1.AgentServiceClient
	mu         sync.Mutex
	runSpec    *agentv1.TaskSpec
	stream     *fakeRunStream
	cancelReqs []*agentv1.CancelRequest

	runErr    error // returned by RunTask instead of a stream
	eventsFn  func(taskID string) []*agentv1.TaskEvent
	endErr    error // returned by the stream after its events
	cancelErr error // returned by CancelTask
}

func (f *fakeAgentClient) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	if f.runErr != nil {
		return nil, f.runErr
	}
	var events []*agentv1.TaskEvent
	if f.eventsFn != nil {
		events = f.eventsFn(in.GetTaskId())
	}
	stream := &fakeRunStream{ctx: ctx, events: events, endErr: f.endErr, done: make(chan struct{})}
	f.mu.Lock()
	f.runSpec = in
	f.stream = stream
	f.mu.Unlock()
	return stream, nil
}

func (f *fakeAgentClient) CancelTask(_ context.Context, in *agentv1.CancelRequest, _ ...grpc.CallOption) (*agentv1.Ack, error) {
	f.mu.Lock()
	f.cancelReqs = append(f.cancelReqs, in)
	f.mu.Unlock()
	if f.cancelErr != nil {
		return nil, f.cancelErr
	}
	return &agentv1.Ack{}, nil
}

func (f *fakeAgentClient) spec() *agentv1.TaskSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runSpec
}

func (f *fakeAgentClient) lastStream() *fakeRunStream {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stream
}

func (f *fakeAgentClient) cancels() []*agentv1.CancelRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*agentv1.CancelRequest(nil), f.cancelReqs...)
}

func (f *fakeAgentClient) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	panic("fakeAgentClient: unexpected GetFacts call")
}

func (f *fakeAgentClient) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("fakeAgentClient: unexpected TailLogs call")
}

func (f *fakeAgentClient) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("fakeAgentClient: unexpected OpenTerminal call")
}

func (f *fakeAgentClient) Probe(context.Context, *agentv1.ProbeRequest, ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	panic("fakeAgentClient: unexpected Probe call")
}

func (f *fakeAgentClient) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (f *fakeAgentClient) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

// fakeSession adapts a fake client to AgentSession.
type fakeSession struct{ client agentv1.AgentServiceClient }

func (s *fakeSession) AgentClient() agentv1.AgentServiceClient { return s.client }

// fakeSessions is a static node → session map; missing nodes are offline.
type fakeSessions map[string]*fakeSession

func (f fakeSessions) Session(nodeID string) (AgentSession, bool) {
	sess, ok := f[nodeID]
	if !ok {
		return nil, false
	}
	return sess, true
}

// --- helpers ---

// newTestService opens a fresh store and a service with a discard logger.
func newTestService(t *testing.T, sessions SessionLookup) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return NewService(st, sessions, slog.New(slog.NewTextHandler(io.Discard, nil))), st
}

func testSteps() []*agentv1.Step {
	return []*agentv1.Step{{
		Id:             "s1",
		IdempotencyKey: "key-1",
		Module:         "exec.command",
		Args:           []byte(`{"command":["echo","hi"]}`),
	}}
}

// taskEvent builds a task-level event with a current timestamp.
func taskEvent(taskID, typ string, seq int64) *agentv1.TaskEvent {
	return &agentv1.TaskEvent{
		TaskId:    taskID,
		Seq:       seq,
		Type:      typ,
		Timestamp: time.Now().UnixMilli(),
	}
}

// waitStatus polls until the task reaches the wanted status.
func waitStatus(t *testing.T, st *store.Store, taskID, status string) {
	t.Helper()
	require.Eventually(t, func() bool {
		got, err := st.GetTask(context.Background(), taskID)
		return err == nil && got.Status == status
	}, 2*time.Second, 10*time.Millisecond, "task %s never reached status %s", taskID, status)
}

// --- tests ---

func TestCreateLocksInstance(t *testing.T) {
	svc, _ := newTestService(t, fakeSessions{}) // node offline: no dispatch
	ctx := context.Background()

	task, err := svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)
	require.NotEmpty(t, task.ID)
	u, err := uuid.Parse(task.ID)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(7), u.Version())
	require.Equal(t, store.TaskStatusPending, task.Status)
	require.Equal(t, "n1", task.NodeID)
	require.Equal(t, "app", task.Instance)

	// The stored spec round-trips the steps, including raw JSON args.
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(task.Spec, &steps))
	require.Len(t, steps, 1)
	require.Equal(t, "s1", steps[0].GetId())
	require.Equal(t, "key-1", steps[0].GetIdempotencyKey())
	require.Equal(t, "exec.command", steps[0].GetModule())
	require.Equal(t, []byte(`{"command":["echo","hi"]}`), steps[0].GetArgs())

	// Persisted and readable through Get.
	got, evs, err := svc.Get(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, task.ID, got.ID)
	require.Empty(t, evs)

	// A second task on the same (node, instance) is locked out.
	_, err = svc.Create(ctx, "n1", "app", testSteps())
	require.ErrorIs(t, err, store.ErrTaskLocked)

	// A different instance on the same node is allowed.
	_, err = svc.Create(ctx, "n1", "other", testSteps())
	require.NoError(t, err)

	// The same instance on another node is allowed.
	_, err = svc.Create(ctx, "n2", "app", testSteps())
	require.NoError(t, err)

	// An empty instance locks the whole node.
	_, err = svc.Create(ctx, "n1", "", testSteps())
	require.ErrorIs(t, err, store.ErrTaskLocked)

	// List wraps the store filters.
	tasks, err := svc.List(ctx, "n1", store.TaskStatusPending)
	require.NoError(t, err)
	require.Len(t, tasks, 2)
	tasks, err = svc.List(ctx, "", "")
	require.NoError(t, err)
	require.Len(t, tasks, 3)
}

func TestDispatchStreamsToStore(t *testing.T) {
	client := &fakeAgentClient{
		eventsFn: func(taskID string) []*agentv1.TaskEvent {
			return []*agentv1.TaskEvent{
				taskEvent(taskID, EventTaskStarted, 1),
				{TaskId: taskID, StepId: "s1", Seq: 2, Type: "step_started", Timestamp: time.Now().UnixMilli()},
				{TaskId: taskID, StepId: "s1", Seq: 3, Type: "log", Message: "hi", Timestamp: time.Now().UnixMilli()},
				{TaskId: taskID, StepId: "s1", Seq: 4, Type: "step_succeeded", ExitCode: 0, Result: []byte(`{"exit_code":0}`), Timestamp: time.Now().UnixMilli()},
				taskEvent(taskID, EventTaskSucceeded, 5),
			}
		},
	}
	svc, st := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	task, err := svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)
	waitStatus(t, st, task.ID, store.TaskStatusSucceeded)

	// The agent received the full spec under the generated task ID.
	spec := client.spec()
	require.NotNil(t, spec)
	require.Equal(t, task.ID, spec.GetTaskId())
	require.Equal(t, "app", spec.GetInstance())
	require.Len(t, spec.GetSteps(), 1)
	require.Equal(t, "exec.command", spec.GetSteps()[0].GetModule())
	require.Equal(t, []byte(`{"command":["echo","hi"]}`), spec.GetSteps()[0].GetArgs())

	// All events are stored in seq order with their payloads.
	got, evs, err := svc.Get(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, got.Status)
	require.Len(t, evs, 5)
	for i, ev := range evs {
		require.Equal(t, int64(i+1), ev.Seq)
		require.Equal(t, task.ID, ev.TaskID)
	}
	require.Equal(t, "s1", evs[1].StepID)
	require.Equal(t, "hi", evs[2].Message)
	require.Equal(t, []byte(`{"exit_code":0}`), evs[3].Result)

	// Replaying the whole batch neither duplicates events nor changes
	// the terminal status.
	require.NoError(t, svc.IngestEvents("n1", client.eventsFn(task.ID)))
	_, evs, err = svc.Get(ctx, task.ID)
	require.NoError(t, err)
	require.Len(t, evs, 5)

	// A lone replayed task_started cannot resurrect a finished task.
	require.NoError(t, svc.IngestEvents("n1", []*agentv1.TaskEvent{taskEvent(task.ID, EventTaskStarted, 1)}))
	got, err = st.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, got.Status)
}

func TestDispatchStreamErrorLeavesRunning(t *testing.T) {
	client := &fakeAgentClient{
		eventsFn: func(taskID string) []*agentv1.TaskEvent {
			return []*agentv1.TaskEvent{taskEvent(taskID, EventTaskStarted, 1)}
		},
		endErr: errors.New("connection lost"),
	}
	svc, st := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	task, err := svc.Create(ctx, "n1", "", testSteps())
	require.NoError(t, err)
	waitStatus(t, st, task.ID, store.TaskStatusRunning)

	// Wait for the dispatch loop to observe the stream error.
	stream := client.lastStream()
	require.NotNil(t, stream)
	select {
	case <-stream.done:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatch did not finish after stream error")
	}

	// The status stays running for reconnect reconciliation; events
	// received before the error are kept.
	got, evs, err := svc.Get(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusRunning, got.Status)
	require.Len(t, evs, 1)
	require.Equal(t, EventTaskStarted, evs[0].Type)
}

func TestIngestRejectsForeignNode(t *testing.T) {
	svc, _ := newTestService(t, fakeSessions{}) // offline: no dispatch
	ctx := context.Background()

	taskA, err := svc.Create(ctx, "nodeA", "app", testSteps())
	require.NoError(t, err)
	taskB, err := svc.Create(ctx, "nodeB", "app", testSteps())
	require.NoError(t, err)

	// nodeB reporting nodeA's task is rejected.
	err = svc.IngestEvents("nodeB", []*agentv1.TaskEvent{taskEvent(taskA.ID, EventTaskStarted, 1)})
	require.ErrorIs(t, err, ErrForeignNode)

	// Nothing was stored and the status is untouched.
	got, evs, err := svc.Get(ctx, taskA.ID)
	require.NoError(t, err)
	require.Empty(t, evs)
	require.Equal(t, store.TaskStatusPending, got.Status)

	// A mixed batch is rejected as a whole, even for the owned task.
	err = svc.IngestEvents("nodeA", []*agentv1.TaskEvent{
		taskEvent(taskA.ID, EventTaskStarted, 1),
		taskEvent(taskB.ID, EventTaskStarted, 1),
	})
	require.ErrorIs(t, err, ErrForeignNode)
	_, evs, err = svc.Get(ctx, taskA.ID)
	require.NoError(t, err)
	require.Empty(t, evs)

	// An unknown task is rejected too.
	err = svc.IngestEvents("nodeA", []*agentv1.TaskEvent{taskEvent("missing", EventTaskStarted, 1)})
	require.ErrorIs(t, err, store.ErrNotFound)

	// The owning node's events are accepted and drive the status.
	require.NoError(t, svc.IngestEvents("nodeA", []*agentv1.TaskEvent{taskEvent(taskA.ID, EventTaskStarted, 1)}))
	got, evs, err = svc.Get(ctx, taskA.ID)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, store.TaskStatusRunning, got.Status)
}

func TestCancelOfflineTask(t *testing.T) {
	svc, st := newTestService(t, fakeSessions{}) // node offline
	ctx := context.Background()

	task, err := svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)

	require.NoError(t, svc.Cancel(ctx, task.ID))
	got, err := st.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusCancelled, got.Status)

	// Cancelling again is a no-op.
	require.NoError(t, svc.Cancel(ctx, task.ID))

	// Unknown tasks are reported.
	require.ErrorIs(t, svc.Cancel(ctx, "missing"), store.ErrNotFound)

	// The instance lock is released by the terminal status.
	_, err = svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)
}

func TestCancelOnlineTask(t *testing.T) {
	client := &fakeAgentClient{
		eventsFn: func(taskID string) []*agentv1.TaskEvent {
			return []*agentv1.TaskEvent{taskEvent(taskID, EventTaskStarted, 1)}
		},
	}
	svc, st := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	task, err := svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)
	waitStatus(t, st, task.ID, store.TaskStatusRunning)

	require.NoError(t, svc.Cancel(ctx, task.ID))
	reqs := client.cancels()
	require.Len(t, reqs, 1)
	require.Equal(t, task.ID, reqs[0].GetTaskId())

	// The status stays running until the agent confirms with an event.
	got, err := st.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusRunning, got.Status)

	require.NoError(t, svc.IngestEvents("n1", []*agentv1.TaskEvent{taskEvent(task.ID, EventTaskCancelled, 2)}))
	got, err = st.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusCancelled, got.Status)
}

func TestLifecycleEventReplay(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t, fakeSessions{})
	create := func(id string) {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: id, Name: "app", Runtime: "compose", Targets: `{"nodes":["n"]}`}))
		require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: id, NodeID: "n", Status: "running"}))
	}
	create("d")
	submit := func(action string) store.Task {
		dn, err := st.GetDeploymentNode(ctx, "d", "n")
		require.NoError(t, err)
		job, err := svc.CreateLifecycle(ctx, dn, "app", action, testSteps())
		require.NoError(t, err)
		return job
	}
	check := func(status, progress string) {
		dn, err := st.GetDeploymentNode(ctx, "d", "n")
		require.NoError(t, err)
		require.Equal(t, status, dn.Status)
		require.Equal(t, progress, dn.LifecycleStatus)
	}
	ingest := func(job store.Task, typ string, seq int64) {
		require.NoError(t, svc.IngestEvents("n", []*agentv1.TaskEvent{taskEvent(job.ID, typ, seq)}))
	}

	cancelled := submit("uninstall")
	require.NoError(t, svc.Cancel(ctx, cancelled.ID))
	ingest(cancelled, EventTaskSucceeded, 1)
	check("running", "cancelled")
	client := &fakeAgentClient{}
	svc.dispatch(cancelled, &fakeSession{client: client})
	require.Nil(t, client.spec())

	failed := submit("uninstall")
	ingest(failed, EventTaskFailed, 1)
	ingest(failed, EventTaskSucceeded, 2)
	check("running", "failed")

	stale := submit("uninstall")
	ingest(stale, EventTaskStarted, 1)
	// The stored event for this sequence wins, even if a duplicate
	// claims the uninstall succeeded.
	ingest(stale, EventTaskSucceeded, 1)
	check("running", "running")
	svc.settleRunning(stale.ID, 1)
	check("running", "unknown")
	newer := submit("stop")
	ingest(stale, EventTaskStarted, 1)
	ingest(stale, EventTaskSucceeded, 2)
	check("running", "pending")
	ingest(newer, EventTaskSucceeded, 1)
	check("stopped", "succeeded")

	queued := submit("uninstall")
	require.NoError(t, st.DeleteDeployment(ctx, "d"))
	create("replacement")
	restarted := NewService(st, fakeSessions{"n": {client: client}}, nil)
	restarted.Reconcile(ctx, "n")
	waitStatus(t, st, queued.ID, store.TaskStatusCancelled)
	require.Nil(t, client.spec())
	ingest(queued, EventTaskSucceeded, 1)
	replacement, err := st.GetDeploymentNode(ctx, "replacement", "n")
	require.NoError(t, err)

	valid, err := svc.CreateLifecycle(ctx, replacement, "app", "uninstall", testSteps())
	require.NoError(t, err)
	client.eventsFn = func(id string) []*agentv1.TaskEvent { return []*agentv1.TaskEvent{taskEvent(id, EventTaskStarted, 1)} }
	restarted.Reconcile(ctx, "n")
	waitStatus(t, st, valid.ID, store.TaskStatusRunning)
	require.Equal(t, valid.ID, client.spec().TaskId)
	restarted.settleRunning(valid.ID, 1)
	waitStatus(t, st, valid.ID, store.TaskStatusUnknown)

	// A failed cleanup must roll back both the task result and node removal.
	_, err = st.DB().Exec("CREATE TRIGGER fail_cleanup BEFORE DELETE ON deployments BEGIN SELECT RAISE(ABORT, 'cleanup failed'); END")
	require.NoError(t, err)
	svc = NewService(st, fakeSessions{}, nil)
	require.ErrorContains(t, svc.IngestEvents("n", []*agentv1.TaskEvent{taskEvent(valid.ID, EventTaskSucceeded, 2)}), "cleanup failed")
	dn, err := st.GetDeploymentNode(ctx, "replacement", "n")
	require.NoError(t, err)
	require.Equal(t, "unknown", dn.LifecycleStatus)
	_, err = st.DB().Exec("DROP TRIGGER fail_cleanup")
	require.NoError(t, err)
	// A zero-row delete is also a failed ledger write, even without a SQL error.
	_, err = st.DB().Exec("CREATE TRIGGER skip_cleanup BEFORE DELETE ON deployments BEGIN SELECT RAISE(IGNORE); END")
	require.NoError(t, err)
	require.Error(t, svc.IngestEvents("n", []*agentv1.TaskEvent{taskEvent(valid.ID, EventTaskSucceeded, 2)}))
	_, err = st.DB().Exec("DROP TRIGGER skip_cleanup")
	require.NoError(t, err)
	ingest(valid, EventTaskSucceeded, 2)
	ingest(valid, EventTaskSucceeded, 2)
	_, err = st.GetDeployment(ctx, "replacement")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestLifecycleRedeploy(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t, fakeSessions{})
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "app", Runtime: "compose", Targets: "{}"}))
	dn := store.DeploymentNode{DeploymentID: "d", NodeID: "n", Status: "running"}
	require.NoError(t, st.UpsertDeploymentNode(ctx, dn))
	job, err := svc.CreateLifecycle(ctx, dn, "app", "uninstall", testSteps())
	require.NoError(t, err)
	dn, err = st.GetDeploymentNode(ctx, "d", "n")
	require.NoError(t, err)
	dn.Status = "deploying"
	require.NoError(t, st.UpsertDeploymentNode(ctx, dn))
	require.NoError(t, svc.IngestEvents("n", []*agentv1.TaskEvent{taskEvent(job.ID, EventTaskSucceeded, 1)}))
	dn, err = st.GetDeploymentNode(ctx, "d", "n")
	require.NoError(t, err)
	require.Empty(t, dn.LifecycleTaskID)
	require.Equal(t, "deploying", dn.Status)
}
