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
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// probeAgentClient extends fakeAgentClient with a configurable Probe;
// RunTask/CancelTask keep the embedded fake's recording behavior so
// dispatch after a successful preflight is observable.
type probeAgentClient struct {
	fakeAgentClient
	mu        sync.Mutex
	probeReqs []*agentv1.ProbeRequest
	probeFn   func(*agentv1.ProbeRequest) (*agentv1.ProbeResult, error)
}

func (p *probeAgentClient) Probe(_ context.Context, in *agentv1.ProbeRequest, _ ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	p.mu.Lock()
	p.probeReqs = append(p.probeReqs, in)
	fn := p.probeFn
	p.mu.Unlock()
	if fn == nil {
		return &agentv1.ProbeResult{AgentTime: time.Now().UnixMilli()}, nil
	}
	return fn(in)
}

func (p *probeAgentClient) probes() []*agentv1.ProbeRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*agentv1.ProbeRequest(nil), p.probeReqs...)
}

// okOutcomes builds an all-ok outcome list echoing the request's item ids.
func okOutcomes(req *agentv1.ProbeRequest) []*agentv1.ProbeOutcome {
	outs := make([]*agentv1.ProbeOutcome, 0, len(req.GetItems()))
	for _, it := range req.GetItems() {
		outs = append(outs, &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true})
	}
	return outs
}

// preflightItems is a small mixed check list used across the tests.
func preflightItems() []pkgformat.PreflightItem {
	return []pkgformat.PreflightItem{
		{Type: "port_free", Args: json.RawMessage(`{"port":8080}`)},
		{Type: "disk_free", Args: json.RawMessage(`{"path":"/","min":"1G"}`)},
		{Type: "clock", Args: json.RawMessage(`{}`)},
	}
}

func TestPreflightAllPass(t *testing.T) {
	client := &probeAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		return &agentv1.ProbeResult{Outcomes: okOutcomes(req), AgentTime: time.Now().UnixMilli()}, nil
	}}
	svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	require.NoError(t, svc.RunPreflight(ctx, "n1", preflightItems(), nil))

	reqs := client.probes()
	require.Len(t, reqs, 1)
	items := reqs[0].GetItems()
	require.Len(t, items, 3)
	require.Equal(t, "port_free", items[0].GetType())
	require.JSONEq(t, `{"port":8080}`, string(items[0].GetArgs()))
	require.Equal(t, "disk_free", items[1].GetType())
	require.Equal(t, "clock", items[2].GetType())
	for _, it := range items {
		require.NotEmpty(t, it.GetId())
	}

	// An empty check list passes without probing.
	require.NoError(t, svc.RunPreflight(ctx, "n1", nil, nil))
	require.Len(t, client.probes(), 1)

	// An offline node cannot be preflighted.
	err := svc.RunPreflight(ctx, "offline", preflightItems(), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "offline")
}

func TestPreflightFailureBlocks(t *testing.T) {
	client := &probeAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		outs := okOutcomes(req)
		for _, o := range outs {
			if o.GetId() == "disk_free-1" {
				o.Ok = false
				o.Message = "insufficient disk space"
			}
		}
		return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
	}}
	svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})

	err := svc.RunPreflight(context.Background(), "n1", preflightItems(), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "disk_free-1")
	require.Contains(t, err.Error(), "insufficient disk space")

	// A missing outcome is a failure too.
	client.probeFn = func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		return &agentv1.ProbeResult{AgentTime: time.Now().UnixMilli()}, nil
	}
	err = svc.RunPreflight(context.Background(), "n1", preflightItems(), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "port_free-0")
}

func TestPreflightClockBlocksDeploy(t *testing.T) {
	clockItems := []pkgformat.PreflightItem{{Type: "clock", Args: json.RawMessage(`{}`)}}
	probeWithSkew := func(skew time.Duration) func(*agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		return func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
			return &agentv1.ProbeResult{
				Outcomes:  okOutcomes(req), // clock ignores outcome.Ok
				AgentTime: time.Now().Add(skew).UnixMilli(),
			}, nil
		}
	}

	t.Run("3s skew fails", func(t *testing.T) {
		client := &probeAgentClient{probeFn: probeWithSkew(3 * time.Second)}
		svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})
		err := svc.RunPreflight(context.Background(), "n1", clockItems, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "clock")
	})

	t.Run("negative 3s skew fails", func(t *testing.T) {
		client := &probeAgentClient{probeFn: probeWithSkew(-3 * time.Second)}
		svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})
		require.Error(t, svc.RunPreflight(context.Background(), "n1", clockItems, nil))
	})

	t.Run("1s skew passes", func(t *testing.T) {
		client := &probeAgentClient{probeFn: probeWithSkew(1 * time.Second)}
		svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})
		require.NoError(t, svc.RunPreflight(context.Background(), "n1", clockItems, nil))
	})

	t.Run("threshold configurable", func(t *testing.T) {
		client := &probeAgentClient{probeFn: probeWithSkew(3 * time.Second)}
		st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
		require.NoError(t, err)
		t.Cleanup(func() { st.Close() })
		svc := NewService(st, fakeSessions{"n1": {client: client}},
			slog.New(slog.NewTextHandler(io.Discard, nil)), WithClockSkewThreshold(5*time.Second))
		require.NoError(t, svc.RunPreflight(context.Background(), "n1", clockItems, nil))
	})
}

func TestPreflightRendersTemplates(t *testing.T) {
	ctxData := map[string]any{"Params": map[string]any{"port": 9090}}
	items := []pkgformat.PreflightItem{
		{Type: "port_free", Args: json.RawMessage(`{"port":"{{ .Params.port }}"}`)},
		{Type: "http", Args: json.RawMessage(`{"url":"http://127.0.0.1:{{ .Params.port }}/healthz"}`)},
	}
	client := &probeAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		return &agentv1.ProbeResult{Outcomes: okOutcomes(req), AgentTime: time.Now().UnixMilli()}, nil
	}}
	svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})

	require.NoError(t, svc.RunPreflight(context.Background(), "n1", items, ctxData))

	reqs := client.probes()
	require.Len(t, reqs, 1)
	got := reqs[0].GetItems()
	require.Len(t, got, 2)
	require.JSONEq(t, `{"port":"9090"}`, string(got[0].GetArgs()))
	require.JSONEq(t, `{"url":"http://127.0.0.1:9090/healthz"}`, string(got[1].GetArgs()))

	// A missing template key is an error (missingkey=error).
	err := svc.RunPreflight(context.Background(), "n1", items, map[string]any{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "port_free")

	// A rendered value that breaks the JSON structure is rejected.
	broken := map[string]any{"Params": map[string]any{"port": `9090"`}}
	err = svc.RunPreflight(context.Background(), "n1", items[:1], broken)
	require.Error(t, err)
	require.Contains(t, err.Error(), "JSON")
}

func TestCreateWithPreflightFailedTask(t *testing.T) {
	client := &probeAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		outs := okOutcomes(req)
		outs[0].Ok = false
		outs[0].Message = "port 8080 already in use"
		return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
	}}
	svc, _ := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	task, err := svc.CreateWithPreflight(ctx, "n1", "app", testSteps(), preflightItems(), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "port 8080 already in use")
	require.NotEmpty(t, task.ID)
	require.Equal(t, store.TaskStatusFailed, task.Status)

	// The stored task is failed with a task_failed event carrying the reason.
	got, evs, err := svc.Get(ctx, task.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusFailed, got.Status)
	require.Len(t, evs, 1)
	require.Equal(t, EventTaskFailed, evs[0].Type)
	require.Equal(t, int64(1), evs[0].Seq)
	require.Contains(t, evs[0].Message, "port_free-0")
	require.Contains(t, evs[0].Message, "port 8080 already in use")

	// Nothing was dispatched to the agent.
	require.Nil(t, client.spec())

	// The terminal status released the instance lock.
	_, err = svc.Create(ctx, "n1", "app", testSteps())
	require.NoError(t, err)

	// An offline node fails preflight and records a failed task too.
	offline, err := svc.CreateWithPreflight(ctx, "offline", "app", testSteps(), preflightItems(), nil)
	require.Error(t, err)
	require.Equal(t, store.TaskStatusFailed, offline.Status)
	got, evs, err = svc.Get(ctx, offline.ID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusFailed, got.Status)
	require.Len(t, evs, 1)
	require.Equal(t, EventTaskFailed, evs[0].Type)
}

func TestCreateWithPreflightSuccessDispatches(t *testing.T) {
	client := &probeAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		return &agentv1.ProbeResult{Outcomes: okOutcomes(req), AgentTime: time.Now().UnixMilli()}, nil
	}}
	client.eventsFn = func(taskID string) []*agentv1.TaskEvent {
		return []*agentv1.TaskEvent{
			taskEvent(taskID, EventTaskStarted, 1),
			taskEvent(taskID, EventTaskSucceeded, 2),
		}
	}
	svc, st := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	task, err := svc.CreateWithPreflight(ctx, "n1", "app", testSteps(), preflightItems(), nil)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusPending, task.Status)

	waitStatus(t, st, task.ID, store.TaskStatusSucceeded)
	require.Len(t, client.probes(), 1)
	spec := client.spec()
	require.NotNil(t, spec)
	require.Equal(t, task.ID, spec.GetTaskId())

	// An empty preflight list behaves like Create (no probe call).
	client2 := &probeAgentClient{}
	client2.eventsFn = client.eventsFn
	svc2, st2 := newTestService(t, fakeSessions{"n1": {client: client2}})
	task2, err := svc2.CreateWithPreflight(ctx, "n1", "app", testSteps(), nil, nil)
	require.NoError(t, err)
	waitStatus(t, st2, task2.ID, store.TaskStatusSucceeded)
	require.Empty(t, client2.probes())
}
