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

package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// taskAgentService is a fake AgentService that records every RunTask spec
// and streams the events produced by eventsFn (none when nil).
type taskAgentService struct {
	agentv1.UnimplementedAgentServiceServer
	mu       sync.Mutex
	specs    []*agentv1.TaskSpec
	eventsFn func(taskID string) []*agentv1.TaskEvent
}

func (f *taskAgentService) RunTask(spec *agentv1.TaskSpec, stream agentv1.AgentService_RunTaskServer) error {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	eventsFn := f.eventsFn
	f.mu.Unlock()
	var events []*agentv1.TaskEvent
	if eventsFn != nil {
		events = eventsFn(spec.GetTaskId())
	}
	for _, ev := range events {
		if err := stream.Send(ev); err != nil {
			return err
		}
	}
	return nil
}

func (f *taskAgentService) runSpecs() []*agentv1.TaskSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*agentv1.TaskSpec(nil), f.specs...)
}

// connectTaskAgent dials the gateway like testAgent.connect but serves
// the supplied AgentService implementation on the client side.
func connectTaskAgent(t *testing.T, srv *Server, ta *testAgent, agent agentv1.AgentServiceServer) {
	t.Helper()
	sess, err := wire.Dial(context.Background(), "https://"+srv.Addr(), ta.tlsCfg, testAgentVersion)
	require.NoError(t, err)
	cc, err := wire.ClientConn(sess)
	require.NoError(t, err)
	agentSrv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(agentSrv, agent)
	go func() { _ = agentSrv.Serve(sess) }()
	t.Cleanup(func() {
		agentSrv.Stop()
		cc.Close()
		sess.Close()
	})
	ta.sess = sess
	ta.cc = cc
	ta.control = agentv1.NewControlServiceClient(cc)
}

// taskSteps is a minimal one-step spec for test tasks.
func taskSteps() []*agentv1.Step {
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

// waitTaskStatus polls until the task reaches the wanted status.
func waitTaskStatus(t *testing.T, srv *Server, taskID, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		got, err := srv.store.GetTask(context.Background(), taskID)
		return err == nil && got.Status == want
	}, 2*time.Second, 10*time.Millisecond, "task %s never reached status %q", taskID, want)
}

func TestReportTaskEventsIngests(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ctx := context.Background()

	// Create the task while the node is offline so it stays pending.
	task, err := srv.Tasks().Create(ctx, ta.nodeID, "app", taskSteps())
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusPending, task.Status)

	// The silent agent streams no events of its own; all progress arrives
	// through ReportTaskEvents.
	connectTaskAgent(t, srv, ta, &taskAgentService{})

	stream, err := ta.control.ReportTaskEvents(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(taskEvent(task.ID, "task_started", 1)))
	require.NoError(t, stream.Send(taskEvent(task.ID, "task_succeeded", 2)))
	_, err = stream.CloseAndRecv()
	require.NoError(t, err)

	got, evs, err := srv.Tasks().Get(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, got.Status)
	require.Len(t, evs, 2)
	require.Equal(t, int64(1), evs[0].Seq)
	require.Equal(t, "task_started", evs[0].Type)
	require.Equal(t, int64(2), evs[1].Seq)
	require.Equal(t, "task_succeeded", evs[1].Type)
}

func TestReconcileMarksUnknown(t *testing.T) {
	o := testOptions(t)
	o.ReconcileWindow = 100 * time.Millisecond
	srv := startTestServer(t, o)
	ta := testNode(t, srv)
	ctx := context.Background()

	// A task that was running when the previous session dropped.
	task, err := srv.Tasks().Create(ctx, ta.nodeID, "app", taskSteps())
	require.NoError(t, err)
	require.NoError(t, srv.Tasks().IngestEvents(ta.nodeID, []*agentv1.TaskEvent{taskEvent(task.ID, "task_started", 1)}))
	got, err := srv.store.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusRunning, got.Status)

	// Reconnect: the agent reports no further events for the task, so the
	// reconciliation window must settle it as unknown.
	connectTaskAgent(t, srv, ta, &taskAgentService{})
	waitTaskStatus(t, srv, task.ID, store.TaskStatusUnknown)

	// unknown is not terminal: a late terminal event still resolves it.
	require.NoError(t, srv.Tasks().IngestEvents(ta.nodeID, []*agentv1.TaskEvent{taskEvent(task.ID, "task_succeeded", 2)}))
	got, err = srv.store.GetTask(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, got.Status)
}

func TestReconcileDispatchesPending(t *testing.T) {
	o := testOptions(t)
	o.ReconcileWindow = 100 * time.Millisecond
	srv := startTestServer(t, o)
	ta := testNode(t, srv)
	ctx := context.Background()

	// Offline creation leaves the task pending for the next session.
	task, err := srv.Tasks().Create(ctx, ta.nodeID, "app", taskSteps())
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusPending, task.Status)

	agent := &taskAgentService{eventsFn: func(taskID string) []*agentv1.TaskEvent {
		return []*agentv1.TaskEvent{
			taskEvent(taskID, "task_started", 1),
			taskEvent(taskID, "task_succeeded", 2),
		}
	}}
	connectTaskAgent(t, srv, ta, agent)

	// Session establishment dispatched the pending task to the agent.
	waitTaskStatus(t, srv, task.ID, store.TaskStatusSucceeded)

	specs := agent.runSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, task.ID, specs[0].GetTaskId())
	require.Equal(t, "app", specs[0].GetInstance())
	require.Len(t, specs[0].GetSteps(), 1)
	require.Equal(t, "exec.command", specs[0].GetSteps()[0].GetModule())

	_, evs, err := srv.Tasks().Get(ctx, task.ID)
	require.NoError(t, err)
	require.Len(t, evs, 2)
}

func TestPolicyDenialAudited(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	_, err := ta.control.ReportPolicyDenial(ctx, &agentv1.PolicyDenial{
		TaskId: "task-1",
		StepId: "s1",
		Module: "exec.command",
		Reason: "command not allowed",
	})
	require.NoError(t, err)

	entries, err := audit.List(ctx, srv.store, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	e := entries[0]
	require.Equal(t, "node:"+ta.nodeID, e.Actor)
	require.Equal(t, "policy.denial", e.Action)
	require.Equal(t, "task", e.TargetType)
	require.Equal(t, "task-1", e.TargetID)
	require.Equal(t, "denied", e.Result)
	require.Contains(t, e.Params, "exec.command")
	require.Contains(t, e.Params, "command not allowed")
	require.NoError(t, audit.VerifyChain(ctx, srv.store))
}

func TestReportAuditAppends(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	ts := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	stream, err := ta.control.ReportAudit(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&agentv1.LocalAuditRecord{
		Timestamp: ts.UnixMilli(),
		Action:    "file.write",
		Detail:    `{"path":"/tmp/a"}`,
	}))
	require.NoError(t, stream.Send(&agentv1.LocalAuditRecord{
		Action: "exec.command",
		Detail: `{"command":["echo","hi"]}`,
	}))
	_, err = stream.CloseAndRecv()
	require.NoError(t, err)

	entries, err := audit.List(ctx, srv.store, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	// Newest first: the record without a timestamp got the receive time.
	require.Equal(t, "exec.command", entries[0].Action)
	require.Equal(t, "file.write", entries[1].Action)
	for _, e := range entries {
		require.Equal(t, "node:"+ta.nodeID, e.Actor)
		require.Equal(t, "success", e.Result)
		require.Equal(t, ta.nodeID, e.TargetID)
	}
	require.Equal(t, `{"path":"/tmp/a"}`, entries[1].Params)
	require.Equal(t, ts.UnixMilli(), entries[1].Timestamp.UnixMilli())
	require.NoError(t, audit.VerifyChain(ctx, srv.store))
}
