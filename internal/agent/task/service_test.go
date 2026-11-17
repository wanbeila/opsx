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
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// newServiceFixture wires a Service behind a real gRPC server over
// bufconn and returns the client and the underlying executor.
func newServiceFixture(t *testing.T, reg *Registry, maxConcurrent int, denial func(*agentv1.PolicyDenial)) (agentv1.AgentServiceClient, *Executor) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	exec := NewExecutor(reg, t.TempDir(), maxConcurrent, logger)
	svc := NewService(exec, denial, logger)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(srv, svc)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return agentv1.NewAgentServiceClient(conn), exec
}

// recvEvents drains a RunTask stream, returning the collected events
// and the terminal stream error (nil on a clean EOF).
func recvEvents(t *testing.T, stream grpc.ServerStreamingClient[agentv1.TaskEvent]) ([]*agentv1.TaskEvent, error) {
	t.Helper()
	var events []*agentv1.TaskEvent
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			return events, nil
		}
		if err != nil {
			return events, err
		}
		events = append(events, ev)
	}
}

func TestRunTaskStreamsEvents(t *testing.T) {
	reg := NewRegistry("manage", nil, nil, "")
	modA := &testModule{name: "test.a", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		emit("hello from a")
		return json.RawMessage(`{"a":1}`), nil
	}}
	modB := &testModule{name: "test.b", timeout: time.Second}
	reg.Register(modA)
	reg.Register(modB)
	client, exec := newServiceFixture(t, reg, 2, nil)

	spec := &agentv1.TaskSpec{TaskId: "t-stream", Steps: []*agentv1.Step{
		testStep("s1", "k1", "test.a"),
		testStep("s2", "k2", "test.b"),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.RunTask(ctx, spec)
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	events, err := recvEvents(t, stream)
	if err != nil {
		t.Fatalf("stream ended with error: %v", err)
	}
	assertEventTypes(t, events, []string{
		EventTaskStarted,
		EventStepStarted, EventLog, EventStepSucceeded,
		EventStepStarted, EventStepSucceeded,
		EventTaskSucceeded,
	})
	assertEventSeq(t, events, "t-stream")
	if events[2].Message != "hello from a" {
		t.Errorf("log message = %q, want %q", events[2].Message, "hello from a")
	}
	if string(events[3].Result) != `{"a":1}` {
		t.Errorf("s1 result = %s, want {\"a\":1}", events[3].Result)
	}
	c, err := exec.LoadCached("t-stream")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusSucceeded {
		t.Errorf("cached status = %q, want %q", c.Status, StatusSucceeded)
	}
}

func TestCancelKillsRunningStep(t *testing.T) {
	reg := NewRegistry("manage", nil, nil, "")
	reg.Register(NewExecCommand())
	client, exec := newServiceFixture(t, reg, 2, nil)

	spec := &agentv1.TaskSpec{TaskId: "t-cancel-svc", Steps: []*agentv1.Step{{
		Id:     "s1",
		Module: "exec.command",
		Args:   execCommandArgs(t, helperCommand(t, "sleep"), nil),
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := client.RunTask(ctx, spec)
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}

	evCh := make(chan *agentv1.TaskEvent, 64)
	recvErr := make(chan error, 1)
	go func() {
		for {
			ev, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			evCh <- ev
		}
	}()

	// Wait until the sleep step is running.
	select {
	case ev := <-evCh:
		if ev.Type != EventTaskStarted {
			t.Fatalf("first event = %s, want %s", ev.Type, EventTaskStarted)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("task_started not received within 5s")
	}
	select {
	case ev := <-evCh:
		if ev.Type != EventStepStarted {
			t.Fatalf("second event = %s, want %s", ev.Type, EventStepStarted)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("step_started not received within 5s")
	}
	time.Sleep(200 * time.Millisecond) // let the helper process start sleeping

	start := time.Now()
	ack, err := client.CancelTask(ctx, &agentv1.CancelRequest{TaskId: "t-cancel-svc"})
	if err != nil {
		t.Fatalf("CancelTask: %v", err)
	}
	if ack == nil {
		t.Fatal("CancelTask returned nil Ack")
	}

	// The running sleep process must be killed and the task must end
	// cancelled (not succeeded) within 1s of the cancel.
	deadline := time.After(time.Second)
waitCancel:
	for {
		select {
		case ev := <-evCh:
			switch ev.Type {
			case EventTaskCancelled:
				if elapsed := time.Since(start); elapsed > time.Second {
					t.Fatalf("task_cancelled took %v after cancel, want <= 1s", elapsed)
				}
				break waitCancel
			case EventTaskSucceeded:
				t.Fatal("task succeeded despite CancelTask")
			}
		case <-deadline:
			t.Fatal("task_cancelled not received within 1s after CancelTask")
		}
	}
	select {
	case err := <-recvErr:
		if err != io.EOF {
			t.Fatalf("stream ended with %v, want io.EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunTask stream did not close after cancellation")
	}
	c, err := exec.LoadCached("t-cancel-svc")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusCancelled {
		t.Errorf("cached status = %q, want %q", c.Status, StatusCancelled)
	}
}

func TestPolicyDenialReported(t *testing.T) {
	reg := NewRegistry("monitor", nil, nil, "")
	reg.Register(NewExecCommand())
	denials := make(chan *agentv1.PolicyDenial, 1)
	client, exec := newServiceFixture(t, reg, 2, func(d *agentv1.PolicyDenial) {
		denials <- d
	})

	spec := &agentv1.TaskSpec{TaskId: "t-denied-svc", Steps: []*agentv1.Step{{
		Id:     "s1",
		Module: "exec.command",
		Args:   execCommandArgs(t, helperCommand(t, "echo"), nil),
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.RunTask(ctx, spec)
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	// The task failure is expressed via events; the RPC itself succeeds.
	events, err := recvEvents(t, stream)
	if err != nil {
		t.Fatalf("stream ended with error: %v", err)
	}
	assertEventTypes(t, events, []string{
		EventTaskStarted, EventStepStarted, EventStepFailed, EventTaskFailed,
	})
	assertEventSeq(t, events, "t-denied-svc")

	select {
	case d := <-denials:
		if d.GetTaskId() != "t-denied-svc" {
			t.Errorf("denial task_id = %q, want t-denied-svc", d.GetTaskId())
		}
		if d.GetStepId() != "s1" {
			t.Errorf("denial step_id = %q, want s1", d.GetStepId())
		}
		if d.GetModule() != "exec.command" {
			t.Errorf("denial module = %q, want exec.command", d.GetModule())
		}
		if !strings.Contains(d.GetReason(), "policy denied") || !strings.Contains(d.GetReason(), "monitor") {
			t.Errorf("denial reason = %q, want policy denial mentioning monitor mode", d.GetReason())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("denial callback not invoked within 5s")
	}

	c, err := exec.LoadCached("t-denied-svc")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusFailed {
		t.Errorf("cached status = %q, want %q", c.Status, StatusFailed)
	}
}

func TestRunTaskTooManyTasks(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	reg := NewRegistry("manage", nil, nil, "")
	reg.Register(&testModule{name: "test.block", timeout: time.Hour, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return json.RawMessage(`{}`), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	client, _ := newServiceFixture(t, reg, 1, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	spec1 := &agentv1.TaskSpec{TaskId: "t-busy", Steps: []*agentv1.Step{testStep("s1", "", "test.block")}}
	stream1, err := client.RunTask(ctx, spec1)
	if err != nil {
		t.Fatalf("first RunTask: %v", err)
	}
	drained := make(chan error, 1)
	go func() {
		_, err := recvEvents(t, stream1)
		drained <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first task did not start")
	}

	spec2 := &agentv1.TaskSpec{TaskId: "t-rejected", Steps: []*agentv1.Step{testStep("s1", "", "test.block")}}
	stream2, err := client.RunTask(ctx, spec2)
	if err != nil {
		t.Fatalf("second RunTask: %v", err)
	}
	_, err = stream2.Recv()
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("second task error = %v (code %s), want ResourceExhausted", err, status.Code(err))
	}

	close(release)
	select {
	case err := <-drained:
		if err != nil {
			t.Fatalf("first stream ended with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first task did not finish after release")
	}
}

func TestRunTaskInternalError(t *testing.T) {
	reg := NewRegistry("manage", nil, nil, "")
	reg.Register(&testModule{name: "test.ok", timeout: time.Second})
	client, _ := newServiceFixture(t, reg, 2, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// An unsafe task ID fails inside the executor before any event is
	// emitted: that is an internal error, not a task failure.
	spec := &agentv1.TaskSpec{TaskId: "../evil", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	stream, err := client.RunTask(ctx, spec)
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	_, err = stream.Recv()
	if status.Code(err) != codes.Internal {
		t.Fatalf("error = %v (code %s), want Internal", err, status.Code(err))
	}
}

func TestCancelTaskUnknownTask(t *testing.T) {
	reg := NewRegistry("manage", nil, nil, "")
	client, _ := newServiceFixture(t, reg, 2, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ack, err := client.CancelTask(ctx, &agentv1.CancelRequest{TaskId: "missing"})
	if err != nil {
		t.Fatalf("CancelTask: %v", err)
	}
	if ack == nil {
		t.Fatal("CancelTask returned nil Ack")
	}
}
