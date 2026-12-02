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

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- fakes ---

// baselineRunStream replays a fixed event sequence, then io.EOF.
type baselineRunStream struct {
	ctx    context.Context
	events []*agentv1.TaskEvent
	idx    int
}

func (s *baselineRunStream) Recv() (*agentv1.TaskEvent, error) {
	if s.idx < len(s.events) {
		ev := s.events[s.idx]
		s.idx++
		return ev, nil
	}
	return nil, io.EOF
}

func (s *baselineRunStream) Header() (metadata.MD, error) { return nil, nil }
func (s *baselineRunStream) Trailer() metadata.MD         { return nil }
func (s *baselineRunStream) CloseSend() error             { return nil }
func (s *baselineRunStream) Context() context.Context     { return s.ctx }
func (s *baselineRunStream) SendMsg(any) error            { return nil }
func (s *baselineRunStream) RecvMsg(any) error            { return nil }

// baselineAgentClient is a fake agentv1.AgentServiceClient: Probe
// records requests and answers all-ok with the current wall clock (or
// probeFn when set); RunTask records the spec and streams eventsFn's
// events. The remaining RPCs are unexpected.
type baselineAgentClient struct {
	agentv1.AgentServiceClient
	mu        sync.Mutex
	probeReqs []*agentv1.ProbeRequest
	runSpec   *agentv1.TaskSpec
	probeFn   func(*agentv1.ProbeRequest) (*agentv1.ProbeResult, error)
	eventsFn  func(taskID string) []*agentv1.TaskEvent
}

func (c *baselineAgentClient) RunTask(ctx context.Context, in *agentv1.TaskSpec, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	var events []*agentv1.TaskEvent
	if c.eventsFn != nil {
		events = c.eventsFn(in.GetTaskId())
	}
	c.mu.Lock()
	c.runSpec = in
	c.mu.Unlock()
	return &baselineRunStream{ctx: ctx, events: events}, nil
}

func (c *baselineAgentClient) CancelTask(context.Context, *agentv1.CancelRequest, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (c *baselineAgentClient) Probe(_ context.Context, in *agentv1.ProbeRequest, _ ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	c.mu.Lock()
	c.probeReqs = append(c.probeReqs, in)
	fn := c.probeFn
	c.mu.Unlock()
	if fn != nil {
		return fn(in)
	}
	outs := make([]*agentv1.ProbeOutcome, 0, len(in.GetItems()))
	for _, it := range in.GetItems() {
		outs = append(outs, &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true})
	}
	return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().UnixMilli()}, nil
}

func (c *baselineAgentClient) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	panic("baselineAgentClient: unexpected GetFacts call")
}

func (c *baselineAgentClient) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("baselineAgentClient: unexpected TailLogs call")
}

func (c *baselineAgentClient) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("baselineAgentClient: unexpected OpenTerminal call")
}

func (c *baselineAgentClient) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (c *baselineAgentClient) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (c *baselineAgentClient) spec() *agentv1.TaskSpec {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runSpec
}

func (c *baselineAgentClient) probes() []*agentv1.ProbeRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*agentv1.ProbeRequest(nil), c.probeReqs...)
}

// baselineSession adapts a fake client to task.AgentSession.
type baselineSession struct{ client agentv1.AgentServiceClient }

func (s baselineSession) AgentClient() agentv1.AgentServiceClient { return s.client }

// baselineSessions is a static node → session map; missing nodes are
// offline.
type baselineSessions map[string]baselineSession

func (m baselineSessions) Session(nodeID string) (task.AgentSession, bool) {
	s, ok := m[nodeID]
	return s, ok
}

// --- helpers ---

// newBaselineTestRouter registers the built-in baseline package and
// builds a CSRF-enabled router with a task service over the given
// sessions.
func newBaselineTestRouter(t *testing.T, st *store.Store, sessions task.SessionLookup) http.Handler {
	t.Helper()
	require.NoError(t, builtin.Register(context.Background(), st))
	return NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: task.NewService(st, sessions, nil)})
}

// baselineApplyBody builds an apply request body.
func baselineApplyBody(nodeID string, params map[string]any) map[string]any {
	return map[string]any{"node_id": nodeID, "params": params}
}

// decodeBaselineApply extracts task_id/status/error of an apply response.
func decodeBaselineApply(t *testing.T, w *httptest.ResponseRecorder) (taskID, status, errMsg string) {
	t.Helper()
	var body struct {
		TaskID string `json:"task_id"`
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	return body.TaskID, body.Status, body.Error
}

// storedBaselineSteps loads the task and decodes its stored step list.
func storedBaselineSteps(t *testing.T, st *store.Store, taskID string) (store.Task, []*agentv1.Step) {
	t.Helper()
	stored, err := st.GetTask(context.Background(), taskID)
	require.NoError(t, err)
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(stored.Spec, &steps))
	return stored, steps
}

// wantBaselineKey recomputes the documented idempotency key formula:
// hex(sha256(module + "\x00" + args))[:16].
func wantBaselineKey(module string, args []byte) string {
	h := sha256.New()
	h.Write([]byte(module))
	h.Write([]byte{0})
	h.Write(args)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// requireBaselineKeys checks every step's idempotency key against the
// formula and its 16-char hex shape.
func requireBaselineKeys(t *testing.T, steps []*agentv1.Step) {
	t.Helper()
	for _, s := range steps {
		require.Len(t, s.GetIdempotencyKey(), 16, "step %s", s.GetId())
		require.Equal(t, wantBaselineKey(s.GetModule(), s.GetArgs()), s.GetIdempotencyKey(), "step %s", s.GetId())
	}
}

// stepModules lists the modules of a step sequence in order.
func stepModules(steps []*agentv1.Step) []string {
	names := make([]string, 0, len(steps))
	for _, s := range steps {
		names = append(names, s.GetModule())
	}
	return names
}

// --- tests ---

func TestBaselineApplyCreatesTask(t *testing.T) {
	st := openTestStore(t)
	client := &baselineAgentClient{}
	defaultsClient := &baselineAgentClient{}
	h := newBaselineTestRouter(t, st, baselineSessions{
		"node-1": {client: client},
		"node-2": {client: defaultsClient},
	})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOnline, "prod"))

	// Full params: every conditional step is present, sysctl keys are
	// sorted and numeric values are stringified.
	w := postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{
		"hostname":    "web-01",
		"ntp_servers": []string{"ntp1.example.com", "ntp2.example.com"},
		"ops_user":    "ops",
		"swap_off":    true,
		"serve":       false,
		"ports":       []map[string]any{{"port": 8080, "proto": "tcp"}, {"port": 9100, "proto": "tcp"}},
		"sysctl":      map[string]any{"vm.swappiness": "10", "vm.overcommit_memory": "1", "vm.max_map_count": 262144},
		"nofile":      65536,
		"dry_run":     false,
	}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskID, status, errMsg := decodeBaselineApply(t, w)
	require.NotEmpty(t, taskID)
	require.Equal(t, store.TaskStatusPending, status)
	require.Empty(t, errMsg)

	// The middleware wrote exactly one baseline.apply audit record.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "baseline.apply", entries[0].Action)
	require.Equal(t, "baseline", entries[0].TargetType)
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "success", entries[0].Result)
	require.NoError(t, audit.VerifyChain(ctx, st))

	// Stored task: fixed instance and the full step sequence.
	stored, steps := storedBaselineSteps(t, st, taskID)
	require.Equal(t, "node-1", stored.NodeID)
	require.Equal(t, "baseline", stored.Instance)
	require.Equal(t, []string{
		"hostname.set",
		"time.sync",
		"user.create",
		"sysctl.set", "sysctl.set", "sysctl.set",
		"ulimit.set", "ulimit.set",
		"swap.off",
		"firewall.open",
		"selinux.check",
		"disk.identify",
	}, stepModules(steps))
	requireBaselineKeys(t, steps)

	// Step args carry the merged params.
	require.JSONEq(t, `{"hostname":"web-01"}`, string(steps[0].GetArgs()))
	require.JSONEq(t, `{"servers":["ntp1.example.com","ntp2.example.com"],"serve":false,"allow_subnet":"10.0.0.0/8"}`, string(steps[1].GetArgs()))
	require.JSONEq(t, `{"name":"ops","system":true}`, string(steps[2].GetArgs()))
	require.JSONEq(t, `{"key":"vm.max_map_count","value":"262144"}`, string(steps[3].GetArgs()))
	require.JSONEq(t, `{"key":"vm.overcommit_memory","value":"1"}`, string(steps[4].GetArgs()))
	require.JSONEq(t, `{"key":"vm.swappiness","value":"10"}`, string(steps[5].GetArgs()))
	require.JSONEq(t, `{"domain":"*","type":"soft","item":"nofile","value":"65536"}`, string(steps[6].GetArgs()))
	require.JSONEq(t, `{"domain":"*","type":"hard","item":"nofile","value":"65536"}`, string(steps[7].GetArgs()))
	require.JSONEq(t, `{}`, string(steps[8].GetArgs()))
	require.JSONEq(t, `{"ports":[{"port":8080,"proto":"tcp"},{"port":9100,"proto":"tcp"}]}`, string(steps[9].GetArgs()))
	require.JSONEq(t, `{}`, string(steps[10].GetArgs()))
	require.JSONEq(t, `{}`, string(steps[11].GetArgs()))

	// The package preflight (clock) ran before dispatch.
	probes := client.probes()
	require.Len(t, probes, 1)
	require.Len(t, probes[0].GetItems(), 1)
	require.Equal(t, "clock", probes[0].GetItems()[0].GetType())

	// The task was dispatched to the fake agent with the same steps.
	require.Eventually(t, func() bool { return client.spec() != nil }, 2*time.Second, 10*time.Millisecond)
	spec := client.spec()
	require.Equal(t, taskID, spec.GetTaskId())
	require.Equal(t, "baseline", spec.GetInstance())
	require.Len(t, spec.GetSteps(), len(steps))

	// Empty params merge over the schema defaults: no hostname, no
	// time.sync, no firewall.open; ops_user/sysctl/nofile/swap defaults.
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-2", map[string]any{}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	defaultsID, _, _ := decodeBaselineApply(t, w)
	_, defaultsSteps := storedBaselineSteps(t, st, defaultsID)
	require.Equal(t, []string{
		"user.create",
		"sysctl.set",
		"ulimit.set", "ulimit.set",
		"swap.off",
		"selinux.check",
		"disk.identify",
	}, stepModules(defaultsSteps))
	requireBaselineKeys(t, defaultsSteps)
	require.JSONEq(t, `{"name":"ops","system":true}`, string(defaultsSteps[0].GetArgs()))
	require.JSONEq(t, `{"key":"vm.overcommit_memory","value":"1"}`, string(defaultsSteps[1].GetArgs()))
	require.JSONEq(t, `{"domain":"*","type":"soft","item":"nofile","value":"65536"}`, string(defaultsSteps[2].GetArgs()))

	// Unknown node → 404; missing node_id and invalid params → 400.
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("no-such-node", nil))
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/baseline/apply", map[string]any{"params": map[string]any{}})
	require.Equal(t, http.StatusBadRequest, w.Code)
	badParams := []map[string]any{
		{"bogus_key": 1},  // unknown param
		{"nofile": "abc"}, // wrong type
		{"nofile": 0},     // non-positive
		{"ops_user": ""},  // empty user
		{"ports": []map[string]any{{"port": 8080, "proto": "sctp"}}}, // bad proto
		{"ports": []map[string]any{{"port": 0, "proto": "tcp"}}},     // bad port
		{"sysctl": map[string]any{"k": []string{"not", "scalar"}}},   // non-scalar sysctl value
	}
	for i, params := range badParams {
		w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", params))
		require.Equal(t, http.StatusBadRequest, w.Code, "case %d: %s", i, w.Body.String())
	}

	// A malformed JSON body is rejected.
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/baseline/apply", strings.NewReader("{not json")), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestBaselineApplyDryRun(t *testing.T) {
	st := openTestStore(t)
	client := &baselineAgentClient{}
	h := newBaselineTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// dry_run keeps only the two read-only steps even when every
	// mutating param is set.
	w := postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{
		"dry_run":     true,
		"hostname":    "web-01",
		"ntp_servers": []string{"ntp1.example.com"},
		"swap_off":    true,
		"ports":       []map[string]any{{"port": 8080, "proto": "tcp"}},
	}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskID, status, _ := decodeBaselineApply(t, w)
	require.Equal(t, store.TaskStatusPending, status)

	stored, steps := storedBaselineSteps(t, st, taskID)
	require.Equal(t, "baseline", stored.Instance)
	require.Equal(t, []string{"selinux.check", "disk.identify"}, stepModules(steps))
	requireBaselineKeys(t, steps)
	require.JSONEq(t, `{}`, string(steps[0].GetArgs()))
	require.JSONEq(t, `{}`, string(steps[1].GetArgs()))
}

func TestBaselineApplyServeMode(t *testing.T) {
	st := openTestStore(t)
	h := newBaselineTestRouter(t, st, baselineSessions{"node-1": {client: &baselineAgentClient{}}})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// serve=true with no ntp_servers still emits time.sync (D-30).
	w := postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{
		"serve":        true,
		"allow_subnet": "192.168.0.0/16",
	}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskID, _, _ := decodeBaselineApply(t, w)
	_, steps := storedBaselineSteps(t, st, taskID)
	require.Equal(t, "time.sync", steps[0].GetModule())
	require.JSONEq(t, `{"servers":[],"serve":true,"allow_subnet":"192.168.0.0/16"}`, string(steps[0].GetArgs()))
}

func TestBaselineApplyLockConflict(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	// The agent reports only task_started, so the first task stays
	// active (running) until the test ingests its terminal event.
	client := &baselineAgentClient{eventsFn: func(taskID string) []*agentv1.TaskEvent {
		return []*agentv1.TaskEvent{
			{TaskId: taskID, Seq: 1, Type: task.EventTaskStarted, Timestamp: time.Now().UnixMilli()},
		}
	}}
	svc := task.NewService(st, baselineSessions{"node-1": {client: client}}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// First apply succeeds; the task stays active until its events settle.
	w := postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	firstID, _, _ := decodeBaselineApply(t, w)

	// A second apply on the same node conflicts on the baseline instance
	// (the first task is pending or running, both hold the lock).
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusConflict, w.Code)
	var errBody map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errBody))
	require.Equal(t, "instance already has an active task", errBody["error"])

	// Other instances are not blocked by the baseline lock.
	w = postTask(t, h, sess, "/api/v1/tasks", taskCreateBody("app"))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	// Once the first task reaches a terminal status the lock is released.
	require.NoError(t, svc.IngestEvents("node-1", []*agentv1.TaskEvent{
		{TaskId: firstID, Seq: 2, Type: task.EventTaskSucceeded, Timestamp: time.Now().UnixMilli()},
	}))
	got, err := st.GetTask(ctx, firstID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusSucceeded, got.Status)
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	secondID, _, _ := decodeBaselineApply(t, w)
	require.NotEqual(t, firstID, secondID)
}

func TestBaselineApplyPreflightFailure(t *testing.T) {
	st := openTestStore(t)
	client := &baselineAgentClient{probeFn: func(req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
		outs := make([]*agentv1.ProbeOutcome, 0, len(req.GetItems()))
		for _, it := range req.GetItems() {
			outs = append(outs, &agentv1.ProbeOutcome{Id: it.GetId(), Ok: true})
		}
		// 3s skew exceeds the default 2s threshold.
		return &agentv1.ProbeResult{Outcomes: outs, AgentTime: time.Now().Add(3 * time.Second).UnixMilli()}, nil
	}}
	h := newBaselineTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOffline, "prod"))

	// Clock skew fails the preflight: the task is recorded failed and the
	// response carries its ID plus the reason.
	w := postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	taskID, status, errMsg := decodeBaselineApply(t, w)
	require.NotEmpty(t, taskID)
	require.Equal(t, store.TaskStatusFailed, status)
	require.Contains(t, errMsg, "clock")

	got, evs, err := task.NewService(st, offlineSessions{}, nil).Get(ctx, taskID)
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusFailed, got.Status)
	require.Len(t, evs, 1)
	require.Equal(t, task.EventTaskFailed, evs[0].Type)
	require.Contains(t, evs[0].Message, "clock")

	// The failed task released the lock: a passing preflight allows a
	// fresh apply.
	client.probeFn = nil
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	_, status, _ = decodeBaselineApply(t, w)
	require.Equal(t, store.TaskStatusPending, status)

	// An offline node cannot be preflighted: failed task with the reason.
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-2", map[string]any{"dry_run": true}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	_, status, errMsg = decodeBaselineApply(t, w)
	require.Equal(t, store.TaskStatusFailed, status)
	require.Contains(t, errMsg, "offline")
}

func TestBaselineParamsAPI(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	// Schema, defaults and a null last_task before any baseline run.
	w := getTask(t, h, sess, "/api/v1/baseline/params?node_id=node-1")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var body struct {
		Package struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Version  string `json:"version"`
			Revision int    `json:"revision"`
			Trust    string `json:"trust"`
		} `json:"package"`
		Params struct {
			Type       string `json:"type"`
			Properties map[string]struct {
				Type    string `json:"type"`
				Default any    `json:"default"`
			} `json:"properties"`
		} `json:"params"`
		Defaults map[string]any `json:"defaults"`
		LastTask *struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"last_task"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	require.Equal(t, "server-baseline-1.0.0-1", body.Package.ID)
	require.Equal(t, "server-baseline", body.Package.Name)
	require.Equal(t, "1.0.0", body.Package.Version)
	require.Equal(t, 1, body.Package.Revision)
	require.Equal(t, "builtin", body.Package.Trust)
	require.Equal(t, "object", body.Params.Type)
	require.Equal(t, "ops", body.Params.Properties["ops_user"].Default)
	require.Equal(t, "string", body.Params.Properties["hostname"].Type)
	require.Equal(t, "ops", body.Defaults["ops_user"])
	require.EqualValues(t, 65536, body.Defaults["nofile"])
	require.Equal(t, true, body.Defaults["swap_off"])
	require.Equal(t, false, body.Defaults["dry_run"])
	require.Equal(t, "10.0.0.0/8", body.Defaults["allow_subnet"])
	require.Nil(t, body.LastTask)

	// Two baseline tasks plus a newer non-baseline task: last_task must
	// be the newest baseline one, not the newest task overall. Space the
	// creations across distinct milliseconds: ListTasks orders by
	// created_at (millisecond resolution) and ties break by id.
	step := []*agentv1.Step{{Id: "s1", IdempotencyKey: "k1", Module: "selinux.check", Args: []byte(`{}`)}}
	t1, err := svc.Create(ctx, "node-1", "baseline", step)
	require.NoError(t, err)
	require.NoError(t, st.UpdateTaskStatus(ctx, t1.ID, store.TaskStatusSucceeded, time.Now()))
	time.Sleep(5 * time.Millisecond)
	t2, err := svc.Create(ctx, "node-1", "baseline", step)
	require.NoError(t, err)
	time.Sleep(5 * time.Millisecond)
	_, err = svc.Create(ctx, "node-1", "app", step)
	require.NoError(t, err)

	w = getTask(t, h, sess, "/api/v1/baseline/params?node_id=node-1")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.NotNil(t, body.LastTask)
	require.Equal(t, t2.ID, body.LastTask.ID)
	require.Equal(t, store.TaskStatusPending, body.LastTask.Status)

	// Missing node_id → 400; unknown node → 404.
	w = getTask(t, h, sess, "/api/v1/baseline/params")
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = getTask(t, h, sess, "/api/v1/baseline/params?node_id=no-such-node")
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestBaselineEndpointsNotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	w := getTask(t, h, sess, "/api/v1/baseline/params?node_id=node-1")
	require.Equal(t, http.StatusNotImplemented, w.Code)
	w = postTask(t, h, sess, "/api/v1/baseline/apply", baselineApplyBody("node-1", nil))
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

// TestBaselineOpenAPICoverage keeps the hand-maintained spec in sync
// with the two baseline routes.
func TestBaselineOpenAPICoverage(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/baseline/apply"},
		{http.MethodGet, "/api/v1/baseline/params"},
	} {
		pathItem, ok := doc.Paths[rt.path]
		require.True(t, ok, "missing path %s", rt.path)
		opRaw, ok := pathItem[strings.ToLower(rt.method)]
		require.True(t, ok, "missing operation %s %s", rt.method, rt.path)
		var op struct {
			Responses map[string]json.RawMessage `json:"responses"`
		}
		require.NoError(t, json.Unmarshal(opRaw, &op))
		require.NotEmpty(t, op.Responses)
	}
}
