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
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// testModule is a configurable Module that counts Execute calls so
// tests can assert whether a step actually ran.
type testModule struct {
	name    string
	timeout time.Duration
	exec    func(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error)

	mu    sync.Mutex
	calls int
}

func (m *testModule) Name() string                  { return m.name }
func (m *testModule) DefaultTimeout() time.Duration { return m.timeout }
func (m *testModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	if m.exec != nil {
		return m.exec(ctx, args, emit)
	}
	return json.RawMessage(`{"ok":true}`), nil
}

func (m *testModule) Calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func newTestExecutor(t *testing.T, dir string, maxConcurrent int, mods ...Module) *Executor {
	t.Helper()
	reg := NewRegistry("manage", nil, nil, "")
	for _, m := range mods {
		reg.Register(m)
	}
	return NewExecutor(reg, dir, maxConcurrent, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func testStep(id, key, module string) *agentv1.Step {
	return &agentv1.Step{Id: id, IdempotencyKey: key, Module: module, Args: json.RawMessage(`{}`)}
}

// eventRecorder collects emitted events; safe for concurrent use.
type eventRecorder struct {
	mu     sync.Mutex
	events []*agentv1.TaskEvent
}

func (r *eventRecorder) emit(ev *agentv1.TaskEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *eventRecorder) snapshot() []*agentv1.TaskEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*agentv1.TaskEvent, len(r.events))
	copy(out, r.events)
	return out
}

func eventTypes(events []*agentv1.TaskEvent) []string {
	out := make([]string, len(events))
	for i, ev := range events {
		out[i] = ev.Type
	}
	return out
}

func assertEventTypes(t *testing.T, events []*agentv1.TaskEvent, want []string) {
	t.Helper()
	got := eventTypes(events)
	if len(got) != len(want) {
		t.Fatalf("event types = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event types = %v, want %v", got, want)
		}
	}
}

// assertEventSeq checks that seq is contiguous from 1 and every event
// carries the task ID and a timestamp.
func assertEventSeq(t *testing.T, events []*agentv1.TaskEvent, taskID string) {
	t.Helper()
	for i, ev := range events {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event %d (%s): seq = %d, want %d", i, ev.Type, ev.Seq, i+1)
		}
		if ev.TaskId != taskID {
			t.Fatalf("event %d (%s): task_id = %q, want %q", i, ev.Type, ev.TaskId, taskID)
		}
		if ev.Timestamp <= 0 {
			t.Fatalf("event %d (%s): timestamp = %d, want > 0", i, ev.Type, ev.Timestamp)
		}
	}
}

func TestExecutorRunsStepsInOrder(t *testing.T) {
	dir := t.TempDir()
	modA := &testModule{name: "test.a", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		emit("hello from a")
		return json.RawMessage(`{"a":1}`), nil
	}}
	modB := &testModule{name: "test.b", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		return json.RawMessage(`{"b":2}`), nil
	}}
	e := newTestExecutor(t, dir, 2, modA, modB)
	spec := &agentv1.TaskSpec{TaskId: "t-order", Steps: []*agentv1.Step{
		testStep("s1", "k1", "test.a"),
		testStep("s2", "k2", "test.b"),
	}}

	var rec eventRecorder
	if err := e.Run(context.Background(), spec, rec.emit); err != nil {
		t.Fatalf("Run: %v", err)
	}
	events := rec.snapshot()
	assertEventTypes(t, events, []string{
		EventTaskStarted,
		EventStepStarted, EventLog, EventStepSucceeded,
		EventStepStarted, EventStepSucceeded,
		EventTaskSucceeded,
	})
	assertEventSeq(t, events, "t-order")

	// Step-level events carry the step ID; task-level events do not.
	for _, i := range []int{1, 2, 3} {
		if events[i].StepId != "s1" {
			t.Errorf("event %d: step_id = %q, want s1", i, events[i].StepId)
		}
	}
	for _, i := range []int{4, 5} {
		if events[i].StepId != "s2" {
			t.Errorf("event %d: step_id = %q, want s2", i, events[i].StepId)
		}
	}
	for _, i := range []int{0, 6} {
		if events[i].StepId != "" {
			t.Errorf("event %d: task-level event has step_id %q", i, events[i].StepId)
		}
	}
	if events[2].Message != "hello from a" {
		t.Errorf("log message = %q", events[2].Message)
	}
	if string(events[3].Result) != `{"a":1}` {
		t.Errorf("s1 result = %s", events[3].Result)
	}
	if string(events[5].Result) != `{"b":2}` {
		t.Errorf("s2 result = %s", events[5].Result)
	}
	if e.ActiveCount() != 0 {
		t.Errorf("ActiveCount = %d after run, want 0", e.ActiveCount())
	}

	// The full event sequence is persisted at the expected path.
	if _, err := os.Stat(filepath.Join(dir, "tasks", "t-order.json")); err != nil {
		t.Fatalf("cache file: %v", err)
	}
	c, err := e.LoadCached("t-order")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusSucceeded {
		t.Errorf("Status = %q, want %q", c.Status, StatusSucceeded)
	}
	if len(c.Events) != len(events) {
		t.Errorf("cached events = %d, want %d", len(c.Events), len(events))
	}
	if c.Spec.GetTaskId() != "t-order" || len(c.Spec.GetSteps()) != 2 {
		t.Errorf("cached spec = %v", c.Spec)
	}
}

func TestExecutorIdempotentReplay(t *testing.T) {
	dir := t.TempDir()
	spec := &agentv1.TaskSpec{TaskId: "t-replay", Steps: []*agentv1.Step{
		testStep("s1", "k1", "test.count"),
		testStep("s2", "k2", "test.count"),
	}}
	result := json.RawMessage(`{"n":42}`)
	countFn := func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		return result, nil
	}

	m1 := &testModule{name: "test.count", timeout: time.Second, exec: countFn}
	e1 := newTestExecutor(t, dir, 1, m1)
	var rec1 eventRecorder
	if err := e1.Run(context.Background(), spec, rec1.emit); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if m1.Calls() != 2 {
		t.Fatalf("first run calls = %d, want 2", m1.Calls())
	}

	// Simulate an agent restart: a fresh executor and module instance
	// share only the state directory. Succeeded steps must not run again.
	m2 := &testModule{name: "test.count", timeout: time.Second, exec: countFn}
	e2 := newTestExecutor(t, dir, 1, m2)
	var rec2 eventRecorder
	if err := e2.Run(context.Background(), spec, rec2.emit); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if m2.Calls() != 0 {
		t.Fatalf("succeeded steps re-executed after restart: %d calls", m2.Calls())
	}
	events := rec2.snapshot()
	assertEventTypes(t, events, []string{
		EventTaskStarted, EventStepSucceeded, EventStepSucceeded, EventTaskSucceeded,
	})
	assertEventSeq(t, events, "t-replay")
	for _, i := range []int{1, 2} {
		if string(events[i].Result) != `{"n":42}` {
			t.Errorf("replayed result = %s, want {\"n\":42}", events[i].Result)
		}
	}
	if events[1].StepId != "s1" || events[2].StepId != "s2" {
		t.Errorf("replayed step ids = %q, %q", events[1].StepId, events[2].StepId)
	}

	t.Run("partial replay after failure", func(t *testing.T) {
		dir := t.TempDir()
		// The module fails when args carry "fail":true.
		m := &testModule{name: "test.flaky", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
			var a struct {
				Fail bool `json:"fail"`
			}
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, err
			}
			if a.Fail {
				return nil, errors.New("boom")
			}
			return json.RawMessage(`{"ok":true}`), nil
		}}
		e := newTestExecutor(t, dir, 1, m)
		s1 := testStep("s1", "k1", "test.flaky")
		s2 := testStep("s2", "k2", "test.flaky")
		s2.Args = json.RawMessage(`{"fail":true}`)
		spec := &agentv1.TaskSpec{TaskId: "t-partial", Steps: []*agentv1.Step{s1, s2}}

		var rec eventRecorder
		if err := e.Run(context.Background(), spec, rec.emit); err == nil {
			t.Fatal("first Run succeeded, want failure")
		}
		if m.Calls() != 2 {
			t.Fatalf("first run calls = %d, want 2", m.Calls())
		}

		// Retry with s2 fixed: s1 replays, only s2 executes.
		s2.Args = json.RawMessage(`{}`)
		var rec2 eventRecorder
		if err := e.Run(context.Background(), spec, rec2.emit); err != nil {
			t.Fatalf("second Run: %v", err)
		}
		if m.Calls() != 3 {
			t.Fatalf("calls = %d, want 3 (only s2 re-executed)", m.Calls())
		}
		events := rec2.snapshot()
		assertEventTypes(t, events, []string{
			EventTaskStarted,
			EventStepSucceeded,                   // s1 replayed, no step_started
			EventStepStarted, EventStepSucceeded, // s2 executed
			EventTaskSucceeded,
		})
		if events[1].StepId != "s1" || events[2].StepId != "s2" {
			t.Errorf("step ids = %q, %q", events[1].StepId, events[2].StepId)
		}
	})
}

func TestExecutorStepTimeout(t *testing.T) {
	sleepFn := func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	t.Run("step timeout_seconds", func(t *testing.T) {
		dir := t.TempDir()
		m := &testModule{name: "test.sleep", timeout: time.Hour, exec: sleepFn}
		e := newTestExecutor(t, dir, 1, m)
		s := testStep("s1", "", "test.sleep")
		s.TimeoutSeconds = 1
		spec := &agentv1.TaskSpec{TaskId: "t-timeout", Steps: []*agentv1.Step{s}}

		var rec eventRecorder
		start := time.Now()
		err := e.Run(context.Background(), spec, rec.emit)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("Run succeeded, want timeout failure")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed < time.Second {
			t.Fatalf("returned before the 1s timeout: %v", elapsed)
		}
		if elapsed > 10*time.Second {
			t.Fatalf("timeout took too long: %v", elapsed)
		}
		events := rec.snapshot()
		assertEventTypes(t, events, []string{
			EventTaskStarted, EventStepStarted, EventStepFailed, EventTaskFailed,
		})
		assertEventSeq(t, events, "t-timeout")
		c, err := e.LoadCached("t-timeout")
		if err != nil {
			t.Fatalf("LoadCached: %v", err)
		}
		if c.Status != StatusFailed {
			t.Errorf("Status = %q, want %q", c.Status, StatusFailed)
		}
	})

	t.Run("module default timeout", func(t *testing.T) {
		dir := t.TempDir()
		m := &testModule{name: "test.sleep", timeout: 100 * time.Millisecond, exec: sleepFn}
		e := newTestExecutor(t, dir, 1, m)
		spec := &agentv1.TaskSpec{TaskId: "t-default", Steps: []*agentv1.Step{
			testStep("s1", "", "test.sleep"), // TimeoutSeconds 0 → module default
		}}
		var rec eventRecorder
		start := time.Now()
		err := e.Run(context.Background(), spec, rec.emit)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("default timeout not applied: %v", elapsed)
		}
		assertEventTypes(t, rec.snapshot(), []string{
			EventTaskStarted, EventStepStarted, EventStepFailed, EventTaskFailed,
		})
	})
}

func TestExecutorStepFailureStopsTask(t *testing.T) {
	dir := t.TempDir()
	boom := errors.New("boom")
	ok := &testModule{name: "test.ok", timeout: time.Second}
	fail := &testModule{name: "test.fail", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		return nil, boom
	}}
	never := &testModule{name: "test.never", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, ok, fail, never)
	spec := &agentv1.TaskSpec{TaskId: "t-fail", Steps: []*agentv1.Step{
		testStep("s1", "k1", "test.ok"),
		testStep("s2", "k2", "test.fail"),
		testStep("s3", "k3", "test.never"),
	}}

	var rec eventRecorder
	err := e.Run(context.Background(), spec, rec.emit)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped boom", err)
	}
	events := rec.snapshot()
	assertEventTypes(t, events, []string{
		EventTaskStarted,
		EventStepStarted, EventStepSucceeded,
		EventStepStarted, EventStepFailed,
		EventTaskFailed,
	})
	assertEventSeq(t, events, "t-fail")
	if events[4].Message == "" {
		t.Error("step_failed has empty message")
	}
	if never.Calls() != 0 {
		t.Errorf("third step executed %d times, want 0", never.Calls())
	}
	for _, ev := range events {
		if ev.StepId == "s3" {
			t.Errorf("unexpected event for s3: %s", ev.Type)
		}
	}
	c, err := e.LoadCached("t-fail")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusFailed {
		t.Errorf("Status = %q, want %q", c.Status, StatusFailed)
	}
}

func TestExecutorConcurrencyLimit(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	block := &testModule{name: "test.block", timeout: time.Hour, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return json.RawMessage(`{}`), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	plain := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, block, plain)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	errCh := make(chan error, 1)
	go func() {
		errCh <- e.Run(ctx, &agentv1.TaskSpec{TaskId: "t1", Steps: []*agentv1.Step{
			testStep("s1", "", "test.block"),
		}}, nil)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first task did not start")
	}
	if e.ActiveCount() != 1 {
		t.Fatalf("ActiveCount = %d, want 1", e.ActiveCount())
	}

	spec2 := &agentv1.TaskSpec{TaskId: "t2", Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
	if err := e.Run(context.Background(), spec2, nil); !errors.Is(err, ErrTooManyTasks) {
		t.Fatalf("second Run err = %v, want ErrTooManyTasks", err)
	}

	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if e.ActiveCount() != 0 {
		t.Fatalf("ActiveCount = %d after completion, want 0", e.ActiveCount())
	}
	// The slot is free again.
	if err := e.Run(context.Background(), spec2, nil); err != nil {
		t.Fatalf("Run after slot freed: %v", err)
	}

	t.Run("duplicate task id rejected while running", func(t *testing.T) {
		dir := t.TempDir()
		started := make(chan struct{})
		release := make(chan struct{})
		block := &testModule{name: "test.block", timeout: time.Hour, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
			close(started)
			select {
			case <-release:
				return json.RawMessage(`{}`), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
		e := newTestExecutor(t, dir, 2, block)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		spec := &agentv1.TaskSpec{TaskId: "dup", Steps: []*agentv1.Step{testStep("s1", "", "test.block")}}
		errCh := make(chan error, 1)
		go func() { errCh <- e.Run(ctx, spec, nil) }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("task did not start")
		}
		err := e.Run(context.Background(), spec, nil)
		if err == nil {
			t.Fatal("duplicate Run succeeded, want error")
		}
		if errors.Is(err, ErrTooManyTasks) {
			t.Fatalf("err = ErrTooManyTasks, want already-running error")
		}
		close(release)
		if err := <-errCh; err != nil {
			t.Fatalf("Run: %v", err)
		}
	})
}

func TestExecutorCancel(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	m := &testModule{name: "test.wait", timeout: time.Hour, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	e := newTestExecutor(t, dir, 1, m)
	spec := &agentv1.TaskSpec{TaskId: "t-cancel", Steps: []*agentv1.Step{
		testStep("s1", "", "test.wait"),
	}}

	var rec eventRecorder
	errCh := make(chan error, 1)
	go func() { errCh <- e.Run(context.Background(), spec, rec.emit) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("task did not start")
	}
	e.Cancel("t-cancel")
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after Cancel")
	}

	events := rec.snapshot()
	if len(events) == 0 {
		t.Fatal("no events emitted")
	}
	assertEventTypes(t, events, []string{EventTaskStarted, EventStepStarted, EventTaskCancelled})
	assertEventSeq(t, events, "t-cancel")
	if e.ActiveCount() != 0 {
		t.Errorf("ActiveCount = %d after cancel, want 0", e.ActiveCount())
	}
	c, err := e.LoadCached("t-cancel")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusCancelled {
		t.Errorf("Status = %q, want %q", c.Status, StatusCancelled)
	}
	// Cancelling an unknown task is a no-op.
	e.Cancel("missing")
}

func TestExecutorPolicyDenial(t *testing.T) {
	dir := t.TempDir()
	reg := NewRegistry("monitor", nil, nil, "")
	m := &testModule{name: "test.mutating", timeout: time.Second}
	reg.Register(m)
	e := NewExecutor(reg, dir, 1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	spec := &agentv1.TaskSpec{TaskId: "t-denied", Steps: []*agentv1.Step{
		testStep("s1", "", "test.mutating"),
	}}

	var rec eventRecorder
	err := e.Run(context.Background(), spec, rec.emit)
	if !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("err = %v, want ErrPolicyDenied", err)
	}
	if m.Calls() != 0 {
		t.Errorf("denied step executed %d times", m.Calls())
	}
	assertEventTypes(t, rec.snapshot(), []string{
		EventTaskStarted, EventStepStarted, EventStepFailed, EventTaskFailed,
	})
	c, err := e.LoadCached("t-denied")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.Status != StatusFailed {
		t.Errorf("Status = %q, want %q", c.Status, StatusFailed)
	}
}

func TestExecutorEventsPersistedBeforeEmit(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.log", timeout: time.Second, exec: func(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
		emit("line one")
		return json.RawMessage(`{}`), nil
	}}
	e := newTestExecutor(t, dir, 1, m)
	path := filepath.Join(dir, "tasks", "t-durable.json")
	// Read the file directly (not via LoadCached, which would lock the
	// executor) and verify the emitted event is already durable.
	emit := func(ev *agentv1.TaskEvent) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("event %s (seq %d) emitted before persist: %v", ev.Type, ev.Seq, err)
			return
		}
		var c CachedTask
		if err := json.Unmarshal(data, &c); err != nil {
			t.Errorf("parse cache during emit: %v", err)
			return
		}
		if len(c.Events) == 0 {
			t.Errorf("event %s (seq %d) emitted with empty cache file", ev.Type, ev.Seq)
			return
		}
		last := c.Events[len(c.Events)-1]
		if last.Seq != ev.Seq || last.Type != ev.Type {
			t.Errorf("file tail = seq %d %s, emitted seq %d %s", last.Seq, last.Type, ev.Seq, ev.Type)
		}
	}
	spec := &agentv1.TaskSpec{TaskId: "t-durable", Steps: []*agentv1.Step{testStep("s1", "", "test.log")}}
	if err := e.Run(context.Background(), spec, emit); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestExecutorCachedLifecycle(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 2, m)
	for _, id := range []string{"t-a", "t-b"} {
		spec := &agentv1.TaskSpec{TaskId: id, Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
		if err := e.Run(context.Background(), spec, nil); err != nil {
			t.Fatalf("Run %s: %v", id, err)
		}
	}

	list, err := e.ListCached()
	if err != nil {
		t.Fatalf("ListCached: %v", err)
	}
	if len(list) != 2 || list[0].Spec.GetTaskId() != "t-a" || list[1].Spec.GetTaskId() != "t-b" {
		t.Fatalf("ListCached = %d entries, want t-a and t-b", len(list))
	}

	if err := e.MarkAcked("t-a", 3); err != nil {
		t.Fatalf("MarkAcked: %v", err)
	}
	c, err := e.LoadCached("t-a")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.AckSeq != 3 {
		t.Errorf("AckSeq = %d, want 3", c.AckSeq)
	}
	// AckSeq is monotonic.
	if err := e.MarkAcked("t-a", 2); err != nil {
		t.Fatalf("MarkAcked regression: %v", err)
	}
	c, err = e.LoadCached("t-a")
	if err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	if c.AckSeq != 3 {
		t.Errorf("AckSeq regressed to %d", c.AckSeq)
	}

	if err := e.RemoveCached("t-a"); err != nil {
		t.Fatalf("RemoveCached: %v", err)
	}
	if _, err := e.LoadCached("t-a"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("LoadCached after remove = %v, want os.ErrNotExist", err)
	}
	// Removing a missing file is a no-op.
	if err := e.RemoveCached("t-a"); err != nil {
		t.Errorf("second RemoveCached: %v", err)
	}
	list, err = e.ListCached()
	if err != nil {
		t.Fatalf("ListCached: %v", err)
	}
	if len(list) != 1 || list[0].Spec.GetTaskId() != "t-b" {
		t.Fatalf("ListCached after remove = %d entries, want only t-b", len(list))
	}
	if err := e.MarkAcked("missing", 1); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("MarkAcked(missing) = %v, want os.ErrNotExist", err)
	}
}

func TestExecutorRejectsUnsafeTaskID(t *testing.T) {
	dir := t.TempDir()
	m := &testModule{name: "test.ok", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, m)
	for _, id := range []string{"", "..", "../evil", `a\b`, "x/y"} {
		spec := &agentv1.TaskSpec{TaskId: id, Steps: []*agentv1.Step{testStep("s1", "", "test.ok")}}
		if err := e.Run(context.Background(), spec, nil); err == nil {
			t.Errorf("Run(%q) succeeded, want invalid-id error", id)
		}
		if _, err := e.LoadCached(id); err == nil {
			t.Errorf("LoadCached(%q) succeeded, want invalid-id error", id)
		}
	}
	if m.Calls() != 0 {
		t.Errorf("module executed for invalid ids: %d calls", m.Calls())
	}
	// Nothing escaped the tasks directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("state dir has %d entries, want 0", len(entries))
	}
}

func TestExecutorStepRunnerSkipsExecute(t *testing.T) {
	dir := t.TempDir()
	mod := &testModule{name: "demo.mod", timeout: time.Second}
	e := newTestExecutor(t, dir, 1, mod)
	e.SetStepRunner(func(ctx context.Context, taskID string, step *agentv1.Step, emit func(string)) (json.RawMessage, error) {
		if taskID != "t-remote" || step.GetModule() != "demo.mod" {
			t.Errorf("runner got task %q module %q", taskID, step.GetModule())
		}
		emit("remote")
		return json.RawMessage(`{"ok":true}`), nil
	})
	spec := &agentv1.TaskSpec{TaskId: "t-remote", Steps: []*agentv1.Step{testStep("s1", "k1", "demo.mod")}}
	if err := e.Run(context.Background(), spec, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if mod.Calls() != 0 {
		t.Fatalf("module Execute calls = %d, want 0", mod.Calls())
	}

	e.SetStepRunner(func(context.Context, string, *agentv1.Step, func(string)) (json.RawMessage, error) {
		return nil, errors.New("执行进程不可用")
	})
	spec = &agentv1.TaskSpec{TaskId: "t-down", Steps: []*agentv1.Step{testStep("s1", "k2", "demo.mod")}}
	err := e.Run(context.Background(), spec, nil)
	if err == nil || !strings.Contains(err.Error(), "执行进程不可用") {
		t.Fatalf("Run err = %v, want 执行进程不可用", err)
	}
	if mod.Calls() != 0 {
		t.Fatalf("module Execute calls after unavailable runner = %d, want 0", mod.Calls())
	}
}
