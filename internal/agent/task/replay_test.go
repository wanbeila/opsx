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
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// replayMockClient records every ReportTaskEvents stream opened and the
// events sent on it. Only ReportTaskEvents is implemented; the embedded
// nil interface panics on any other call, which Replay must never make.
type replayMockClient struct {
	agentv1.ControlServiceClient
	mu      sync.Mutex
	openErr error // returned by ReportTaskEvents when set
	ackErr  error // returned by the stream's CloseAndRecv when set
	// blockAck makes CloseAndRecv wait for ctx cancellation, simulating
	// a connection that dies before the Ack arrives.
	blockAck bool
	streams  []*replayMockStream
}

func (m *replayMockClient) ReportTaskEvents(ctx context.Context, _ ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.TaskEvent, agentv1.Ack], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.openErr != nil {
		return nil, m.openErr
	}
	s := &replayMockStream{ctx: ctx, ackErr: m.ackErr, blockAck: m.blockAck}
	m.streams = append(m.streams, s)
	return s, nil
}

// received returns every event sent across all opened streams, in order.
func (m *replayMockClient) received() []*agentv1.TaskEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*agentv1.TaskEvent
	for _, s := range m.streams {
		out = append(out, s.snapshot()...)
	}
	return out
}

func (m *replayMockClient) streamCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// replayMockStream records sent events; CloseAndRecv returns Ack unless
// configured to fail or to block until ctx is cancelled.
type replayMockStream struct {
	grpc.ClientStreamingClient[agentv1.TaskEvent, agentv1.Ack]
	ctx      context.Context
	ackErr   error
	blockAck bool

	mu     sync.Mutex
	events []*agentv1.TaskEvent
	closed bool
}

func (s *replayMockStream) Send(ev *agentv1.TaskEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("mock: send on closed stream")
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *replayMockStream) CloseSend() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *replayMockStream) CloseAndRecv() (*agentv1.Ack, error) {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	if s.blockAck {
		<-s.ctx.Done()
		return nil, s.ctx.Err()
	}
	if s.ackErr != nil {
		return nil, s.ackErr
	}
	return &agentv1.Ack{}, nil
}

func (s *replayMockStream) snapshot() []*agentv1.TaskEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*agentv1.TaskEvent(nil), s.events...)
}

func replayTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// runOfflineTask runs spec to completion with a nil emit, simulating a
// task that finished while the control plane was unreachable: every
// event is persisted but nothing was delivered.
func runOfflineTask(t *testing.T, e *Executor, spec *agentv1.TaskSpec) *CachedTask {
	t.Helper()
	if err := e.Run(context.Background(), spec, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	c, err := e.LoadCached(spec.GetTaskId())
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	return c
}

// writeResidueCache hand-crafts the cache of a task that was running
// when the agent process died: status=running, two events, no acks.
func writeResidueCache(t *testing.T, dir, taskID string) *CachedTask {
	t.Helper()
	c := &CachedTask{
		Spec:   &agentv1.TaskSpec{TaskId: taskID, Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}},
		Status: StatusRunning,
		Events: []*agentv1.TaskEvent{
			{TaskId: taskID, Seq: 1, Type: EventTaskStarted, Timestamp: 1000},
			{TaskId: taskID, StepId: "s1", Seq: 2, Type: EventStepStarted, Timestamp: 1001},
		},
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal residue cache: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tasks"), 0o755); err != nil {
		t.Fatalf("create tasks dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tasks", taskID+".json"), data, 0o644); err != nil {
		t.Fatalf("write residue cache: %v", err)
	}
	return c
}

// assertSameEvents checks that got matches want event by event.
func assertSameEvents(t *testing.T, got, want []*agentv1.TaskEvent) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("replayed %d events, want %d", len(got), len(want))
	}
	for i := range want {
		if !proto.Equal(got[i], want[i]) {
			t.Fatalf("event %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestOfflineEventsReplayedOnce(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.log", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		emit("offline line")
		return json.RawMessage(`{"ok":true}`), nil
	}}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-offline", Steps: []*agentv1.Step{testStep("s1", "k1", "test.log")}}
	c := runOfflineTask(t, e, spec)
	if c.Status != StatusSucceeded || c.AckSeq != 0 {
		t.Fatalf("cached status = %q ack = %d, want succeeded/0", c.Status, c.AckSeq)
	}

	client := &replayMockClient{}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	assertSameEvents(t, client.received(), c.Events)
	// Terminal and fully acknowledged: the cache is pruned.
	if _, err := e.LoadCached("t-offline"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCached after replay = %v, want os.ErrNotExist", err)
	}

	// A second Replay must not resend anything.
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("second Replay: %v", err)
	}
	if n := client.streamCount(); n != 1 {
		t.Fatalf("opened %d streams in total, want 1", n)
	}
	assertSameEvents(t, client.received(), c.Events)
}

func TestReplayResumesFromAck(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-resume", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	c := runOfflineTask(t, e, spec)
	if len(c.Events) < 3 {
		t.Fatalf("cached events = %d, want >= 3", len(c.Events))
	}
	if err := e.MarkAcked("t-resume", 2); err != nil {
		t.Fatalf("MarkAcked: %v", err)
	}

	client := &replayMockClient{}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	// Only the events after AckSeq are sent.
	assertSameEvents(t, client.received(), c.Events[2:])
	if _, err := e.LoadCached("t-resume"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCached after replay = %v, want os.ErrNotExist", err)
	}
}

func TestRestartMarksRunningFailed(t *testing.T) {
	dir := t.TempDir()
	e := newTestExecutor(t, dir, 1)
	writeResidueCache(t, dir, "t-residue")

	// Phase 1: the Ack fails, so the appended task_failed must already
	// be durable and unacked when Replay returns the error.
	client := &replayMockClient{ackErr: errors.New("mock: connection lost")}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err == nil {
		t.Fatal("Replay succeeded despite failing Ack, want error")
	}
	c, err := e.LoadCached("t-residue")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", c.Status, StatusFailed)
	}
	if len(c.Events) != 3 {
		t.Fatalf("cached events = %d, want 3", len(c.Events))
	}
	last := c.Events[2]
	if last.Seq != 3 || last.Type != EventTaskFailed || last.Message != "agent 重启，任务中断" {
		t.Fatalf("last event = seq %d %s %q, want seq 3 task_failed \"agent 重启，任务中断\"", last.Seq, last.Type, last.Message)
	}
	if last.Timestamp <= 0 {
		t.Fatalf("task_failed timestamp = %d, want > 0", last.Timestamp)
	}
	if c.AckSeq != 0 {
		t.Fatalf("AckSeq = %d after failed Ack, want 0", c.AckSeq)
	}
	assertSameEvents(t, client.received(), c.Events)

	// Phase 2: a successful Replay delivers everything and prunes.
	client2 := &replayMockClient{}
	if err := Replay(context.Background(), client2, e, replayTestLogger()); err != nil {
		t.Fatalf("second Replay: %v", err)
	}
	assertSameEvents(t, client2.received(), c.Events)
	if _, err := e.LoadCached("t-residue"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCached after replay = %v, want os.ErrNotExist", err)
	}
}

func TestReplayKeepsUnackedOnCancel(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-cancel", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	c := runOfflineTask(t, e, spec)

	client := &replayMockClient{blockAck: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- Replay(ctx, client, e, replayTestLogger()) }()

	// Wait until every event was sent, then cancel before the Ack.
	require.Eventually(t, func() bool {
		return len(client.received()) == len(c.Events)
	}, 2*time.Second, 10*time.Millisecond, "events were not sent before cancel")
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Replay err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Replay did not return after cancel")
	}
	// Nothing was acknowledged: the cache keeps all events.
	got, err := e.LoadCached("t-cancel")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if got.AckSeq != 0 {
		t.Fatalf("AckSeq = %d after cancel, want 0", got.AckSeq)
	}
	assertSameEvents(t, got.Events, c.Events)

	t.Run("already cancelled", func(t *testing.T) {
		client2 := &replayMockClient{}
		cancelledCtx, cancel2 := context.WithCancel(context.Background())
		cancel2()
		err := Replay(cancelledCtx, client2, e, replayTestLogger())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Replay err = %v, want context.Canceled", err)
		}
		if client2.streamCount() != 0 {
			t.Fatalf("opened %d streams with cancelled ctx, want 0", client2.streamCount())
		}
	})
}

func TestReplaySkipsLiveRunningTask(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	release := make(chan struct{})
	block := &testModule{name: "test.block", timeout: time.Hour, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		close(started)
		select {
		case <-release:
			return json.RawMessage(`{"ok":true}`), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	e := newTestExecutor(t, dir, 2, block)
	// A restart residue next to the live task: only the residue may be
	// marked failed.
	writeResidueCache(t, dir, "t-residue")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	spec := &agentv1.TaskSpec{TaskId: "t-live", Steps: []*agentv1.Step{testStep("s1", "", "test.block")}}
	errCh := make(chan error, 1)
	go func() { errCh <- e.Run(ctx, spec, nil) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("task did not start")
	}

	client := &replayMockClient{}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("Replay: %v", err)
	}

	// The live task keeps running: no task_failed, cache kept, its two
	// unacked events replayed and acknowledged.
	live, err := e.LoadCached("t-live")
	if err != nil {
		t.Fatalf("LoadCached(t-live): %v", err)
	}
	if live.Status != StatusRunning {
		t.Fatalf("live task status = %q, want %q", live.Status, StatusRunning)
	}
	for _, ev := range live.Events {
		if ev.Type == EventTaskFailed {
			t.Fatal("live running task was marked failed")
		}
	}
	if live.AckSeq != 2 {
		t.Fatalf("live AckSeq = %d, want 2", live.AckSeq)
	}
	// ListCached order: t-live (2 events) then t-residue (2 + failed).
	got := client.received()
	if len(got) != 5 {
		t.Fatalf("replayed %d events, want 5", len(got))
	}
	assertSameEvents(t, got[:2], live.Events[:2])
	if got[2].GetTaskId() != "t-residue" || got[3].GetTaskId() != "t-residue" {
		t.Fatalf("events 2/3 task ids = %q/%q, want t-residue", got[2].GetTaskId(), got[3].GetTaskId())
	}
	last := got[4]
	if last.GetTaskId() != "t-residue" || last.GetSeq() != 3 || last.GetType() != EventTaskFailed || last.GetMessage() != "agent 重启，任务中断" {
		t.Fatalf("residue tail event = %v, want t-residue seq 3 task_failed", last)
	}
	if _, err := e.LoadCached("t-residue"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("residue cache after replay = %v, want os.ErrNotExist", err)
	}

	// Let the live task finish; its new events stay unacked until the
	// next Replay, which sends only them and then prunes the cache.
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("Run: %v", err)
	}
	done, err := e.LoadCached("t-live")
	if err != nil {
		t.Fatalf("LoadCached after finish: %v", err)
	}
	if done.Status != StatusSucceeded || len(done.Events) != 4 || done.AckSeq != 2 {
		t.Fatalf("finished cache = status %q, %d events, ack %d; want succeeded/4/2", done.Status, len(done.Events), done.AckSeq)
	}
	client2 := &replayMockClient{}
	if err := Replay(context.Background(), client2, e, replayTestLogger()); err != nil {
		t.Fatalf("second Replay: %v", err)
	}
	assertSameEvents(t, client2.received(), done.Events[2:])
	if _, err := e.LoadCached("t-live"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCached after second replay = %v, want os.ErrNotExist", err)
	}
}

func TestReplayEmptyCache(t *testing.T) {
	e := newTestExecutor(t, t.TempDir(), 1)
	client := &replayMockClient{}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if client.streamCount() != 0 {
		t.Fatalf("opened %d streams for an empty cache, want 0", client.streamCount())
	}
}

func TestReplayPrunesFullyAckedTerminal(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-acked", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	c := runOfflineTask(t, e, spec)
	// The Ack landed but the process died before pruning the cache.
	if err := e.MarkAcked("t-acked", int64(len(c.Events))); err != nil {
		t.Fatalf("MarkAcked: %v", err)
	}
	client := &replayMockClient{}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if client.streamCount() != 0 {
		t.Fatalf("opened %d streams for a fully acked task, want 0", client.streamCount())
	}
	if _, err := e.LoadCached("t-acked"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadCached after prune = %v, want os.ErrNotExist", err)
	}
}

func TestReplayStreamErrorKeepsEvents(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-err", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	c := runOfflineTask(t, e, spec)

	client := &replayMockClient{openErr: errors.New("mock: connection lost")}
	if err := Replay(context.Background(), client, e, replayTestLogger()); err == nil {
		t.Fatal("Replay succeeded despite stream open failure, want error")
	}
	got, err := e.LoadCached("t-err")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if got.AckSeq != 0 {
		t.Fatalf("AckSeq = %d after failed replay, want 0", got.AckSeq)
	}
	assertSameEvents(t, got.Events, c.Events)
}
