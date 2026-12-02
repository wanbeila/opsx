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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// --- fakes ---

// logsAgentClient is a fake agentv1.AgentServiceClient: TailLogs records
// the request and stream context, then returns tailFn's stream. The
// remaining RPCs are unexpected.
type logsAgentClient struct {
	agentv1.AgentServiceClient
	mu        sync.Mutex
	req       *agentv1.LogRequest
	streamCtx context.Context
	tailFn    func(context.Context, *agentv1.LogRequest) (grpc.ServerStreamingClient[agentv1.LogLine], error)
}

func (c *logsAgentClient) TailLogs(ctx context.Context, in *agentv1.LogRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	c.mu.Lock()
	c.req = in
	c.streamCtx = ctx
	fn := c.tailFn
	c.mu.Unlock()
	return fn(ctx, in)
}

func (c *logsAgentClient) request() *agentv1.LogRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.req
}

func (c *logsAgentClient) streamContext() context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streamCtx
}

func (c *logsAgentClient) RunTask(context.Context, *agentv1.TaskSpec, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	panic("logsAgentClient: unexpected RunTask call")
}

func (c *logsAgentClient) CancelTask(context.Context, *agentv1.CancelRequest, ...grpc.CallOption) (*agentv1.Ack, error) {
	panic("logsAgentClient: unexpected CancelTask call")
}

func (c *logsAgentClient) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	panic("logsAgentClient: unexpected GetFacts call")
}

func (c *logsAgentClient) Probe(context.Context, *agentv1.ProbeRequest, ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	panic("logsAgentClient: unexpected Probe call")
}

func (c *logsAgentClient) OpenTerminal(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	panic("logsAgentClient: unexpected OpenTerminal call")
}

func (c *logsAgentClient) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (c *logsAgentClient) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

// logLinesStream replays a fixed line sequence, then terminalErr (or
// io.EOF when nil).
type logLinesStream struct {
	ctx         context.Context
	lines       []*agentv1.LogLine
	idx         int
	terminalErr error
}

func (s *logLinesStream) Recv() (*agentv1.LogLine, error) {
	if s.idx < len(s.lines) {
		l := s.lines[s.idx]
		s.idx++
		return l, nil
	}
	if s.terminalErr != nil {
		return nil, s.terminalErr
	}
	return nil, io.EOF
}

func (s *logLinesStream) Header() (metadata.MD, error) { return nil, nil }
func (s *logLinesStream) Trailer() metadata.MD         { return nil }
func (s *logLinesStream) CloseSend() error             { return nil }
func (s *logLinesStream) Context() context.Context     { return s.ctx }
func (s *logLinesStream) SendMsg(any) error            { return nil }
func (s *logLinesStream) RecvMsg(any) error            { return nil }

// blockingLogStream sends nothing and blocks in Recv until its context
// is cancelled, mimicking a follow=true stream waiting for new lines.
type blockingLogStream struct{ ctx context.Context }

func (s *blockingLogStream) Recv() (*agentv1.LogLine, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func (s *blockingLogStream) Header() (metadata.MD, error) { return nil, nil }
func (s *blockingLogStream) Trailer() metadata.MD         { return nil }
func (s *blockingLogStream) CloseSend() error             { return nil }
func (s *blockingLogStream) Context() context.Context     { return s.ctx }
func (s *blockingLogStream) SendMsg(any) error            { return nil }
func (s *blockingLogStream) RecvMsg(any) error            { return nil }

// logsSession adapts a fake client to task.AgentSession.
type logsSession struct{ client agentv1.AgentServiceClient }

func (s logsSession) AgentClient() agentv1.AgentServiceClient { return s.client }

// logsSessions is a static node → agent client map; missing nodes are
// offline.
type logsSessions map[string]agentv1.AgentServiceClient

func (m logsSessions) Session(nodeID string) (task.AgentSession, bool) {
	c, ok := m[nodeID]
	if !ok {
		return nil, false
	}
	return logsSession{client: c}, true
}

// --- helpers ---

// newLogsTestRouter builds a CSRF-enabled router with the given session
// lookup.
func newLogsTestRouter(t *testing.T, st *store.Store, sessions task.SessionLookup) http.Handler {
	t.Helper()
	return NewRouter(st, RouterOptions{CSRFEnabled: true, Sessions: sessions})
}

// getLogs sends an authenticated GET to the logs endpoint.
func getLogs(t *testing.T, h http.Handler, sess *auth.Session, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1/logs?"+query, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// sseEvents splits an SSE body into its events (blank-line separated
// blocks), dropping empty trailing blocks.
func sseEvents(body string) []string {
	var events []string
	for _, block := range strings.Split(strings.TrimRight(body, "\n"), "\n\n") {
		if strings.TrimSpace(block) != "" {
			events = append(events, block)
		}
	}
	return events
}

// sseDataLine extracts and decodes the LogLine JSON of a `data:` event.
func sseDataLine(t *testing.T, event string) logLineView {
	t.Helper()
	require.True(t, strings.HasPrefix(event, "data: "), "event %q is not a data event", event)
	var line logLineView
	require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(event, "data: ")), &line))
	return line
}

// fixedLogLines builds a tailFn replaying lines then EOF.
func fixedLogLines(lines []*agentv1.LogLine) func(context.Context, *agentv1.LogRequest) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	return func(ctx context.Context, _ *agentv1.LogRequest) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
		return &logLinesStream{ctx: ctx, lines: lines}, nil
	}
}

// --- tests ---

// TestSSELogsStreams checks the happy path: a fake agent streaming 3
// lines yields exactly 3 SSE data events carrying the LogLine JSON, with
// the event-stream headers, and the query parameters reach the agent as
// a LogRequest (including the tail=100/follow=true defaults).
func TestSSELogsStreams(t *testing.T) {
	st := openTestStore(t)
	lines := []*agentv1.LogLine{
		{Timestamp: 1701111100000, Stream: "stdout", Message: "line-one"},
		{Timestamp: 1701111101000, Stream: "stderr", Message: "line-two"},
		{Timestamp: 1701111102000, Stream: "stdout", Message: "line-three"},
	}
	client := &logsAgentClient{tailFn: fixedLogLines(lines)}
	h := newLogsTestRouter(t, st, logsSessions{"node-1": client})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	w := getLogs(t, h, sess, "source=journald&unit=opsx-docker&tail=50&follow=false")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Equal(t, "text/event-stream", w.Header().Get("Content-Type"))
	require.Equal(t, "no-cache", w.Header().Get("Cache-Control"))
	require.Equal(t, "keep-alive", w.Header().Get("Connection"))

	events := sseEvents(w.Body.String())
	require.Len(t, events, 3, "body: %s", w.Body.String())
	for i, event := range events {
		got := sseDataLine(t, event)
		require.Equal(t, lines[i].GetTimestamp(), got.Timestamp)
		require.Equal(t, lines[i].GetStream(), got.Stream)
		require.Equal(t, lines[i].GetMessage(), got.Message)
	}

	// The explicit query parameters reached the agent verbatim.
	req := client.request()
	require.NotNil(t, req)
	require.Equal(t, "journald", req.GetSource())
	require.Equal(t, "opsx-docker", req.GetUnit())
	require.Empty(t, req.GetContainer())
	require.EqualValues(t, 50, req.GetTailLines())
	require.False(t, req.GetFollow())

	// Defaults: tail=100 and follow=true when the parameters are absent;
	// container source forwards the container name.
	w = getLogs(t, h, sess, "source=container&container=web-1")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Len(t, sseEvents(w.Body.String()), 3)
	req = client.request()
	require.Equal(t, "container", req.GetSource())
	require.Equal(t, "web-1", req.GetContainer())
	require.EqualValues(t, 100, req.GetTailLines())
	require.True(t, req.GetFollow())
}

// TestSSEDisconnectCancelsStream checks the leak guard (plan review
// focus 3): when the SSE client disconnects, the request context is
// cancelled, the fake agent stream's context is cancelled with it, and
// the handler returns instead of streaming forever.
func TestSSEDisconnectCancelsStream(t *testing.T) {
	st := openTestStore(t)
	client := &logsAgentClient{tailFn: func(ctx context.Context, _ *agentv1.LogRequest) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
		return &blockingLogStream{ctx: ctx}, nil
	}}
	router := newLogsTestRouter(t, st, logsSessions{"node-1": client})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// Track handler completion so a leaked stream goroutine fails the
	// test instead of hanging it.
	handlerDone := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		router.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		srv.URL+"/api/v1/nodes/node-1/logs?source=journald&unit=opsx-docker", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))

	// Headers arrived, so TailLogs was called and the handler is blocked
	// in Recv. The fake stream runs under the request context itself.
	var streamCtx context.Context
	require.Eventually(t, func() bool {
		streamCtx = client.streamContext()
		return streamCtx != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, streamCtx.Err(), "stream must stay alive while the client is connected")

	// Disconnect: cancel the request and close the body.
	cancel()
	_ = resp.Body.Close()

	// The stream context must be cancelled (on the real agent this kills
	// the journalctl/docker child process)...
	require.Eventually(t, func() bool { return streamCtx.Err() != nil },
		2*time.Second, 10*time.Millisecond, "stream context not cancelled after client disconnect")

	// ...and the handler must return instead of streaming forever.
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not return after client disconnect (stream leak)")
	}
}

// TestSSELogsStreamError checks that a non-EOF stream error ends the
// response with a terminal `event: error` SSE event after the lines
// already received.
func TestSSELogsStreamError(t *testing.T) {
	st := openTestStore(t)
	client := &logsAgentClient{tailFn: func(ctx context.Context, _ *agentv1.LogRequest) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
		return &logLinesStream{
			ctx:         ctx,
			lines:       []*agentv1.LogLine{{Timestamp: 1701111100000, Stream: "stdout", Message: "before-error"}},
			terminalErr: status.Error(codes.Internal, "journalctl exited"),
		}, nil
	}}
	h := newLogsTestRouter(t, st, logsSessions{"node-1": client})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	w := getLogs(t, h, sess, "source=journald&unit=opsx-docker")
	require.Equal(t, http.StatusOK, w.Code)
	events := sseEvents(w.Body.String())
	require.Len(t, events, 2, "body: %s", w.Body.String())
	require.Equal(t, "before-error", sseDataLine(t, events[0]).Message)
	require.True(t, strings.HasPrefix(events[1], "event: error\n"), "event %q", events[1])
	var errBody struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(events[1], "event: error\ndata: ")), &errBody))
	require.Contains(t, errBody.Error, "journalctl exited")
}

// TestSSELogsOfflineNode503 checks that an offline node yields 503 with
// the JSON error shape, and an unknown node is 404.
func TestSSELogsOfflineNode503(t *testing.T) {
	st := openTestStore(t)
	h := newLogsTestRouter(t, st, logsSessions{})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	w := getLogs(t, h, sess, "source=journald&unit=opsx-docker")
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Contains(t, w.Header().Get("Content-Type"), "application/json")
	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Contains(t, body["error"], "offline")

	// An unknown node is hidden before the session lookup.
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/no-such-node/logs?source=journald&unit=opsx-docker", nil), sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)
}

// TestSSELogsRequiresSession checks the endpoint sits behind session
// authentication: no cookie yields 401 even though GET is CSRF-exempt.
func TestSSELogsRequiresSession(t *testing.T) {
	st := openTestStore(t)
	client := &logsAgentClient{tailFn: fixedLogLines(nil)}
	h := newLogsTestRouter(t, st, logsSessions{"node-1": client})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1/logs?source=journald&unit=opsx-docker", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Nil(t, client.request(), "TailLogs must not be called without a session")
}

// TestSSELogsValidation checks malformed query parameters yield 400
// before any agent RPC.
func TestSSELogsValidation(t *testing.T) {
	st := openTestStore(t)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	client := &logsAgentClient{tailFn: fixedLogLines(nil)}
	h := newLogsTestRouter(t, st, logsSessions{"node-1": client})
	sess := newSession(t, st)

	for _, query := range []string{
		"",                                         // missing source
		"source=bogus",                             // unknown source
		"source=journald",                          // missing unit
		"source=journald&unit=nginx.service",       // non-opsx unit
		"source=container",                         // missing container
		"source=journald&unit=opsx-d&tail=abc",     // non-numeric tail
		"source=journald&unit=opsx-d&tail=0",       // non-positive tail
		"source=journald&unit=opsx-d&follow=maybe", // non-boolean follow
	} {
		w := getLogs(t, h, sess, query)
		require.Equal(t, http.StatusBadRequest, w.Code, "query %q: %s", query, w.Body.String())
	}
	require.Nil(t, client.request(), "TailLogs must not be called for invalid queries")
}

// TestSSELogsNotConfigured checks the endpoint reports 501 when no
// session registry is wired in.
func TestSSELogsNotConfigured(t *testing.T) {
	st := openTestStore(t)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	w := getLogs(t, h, sess, "source=journald&unit=opsx-docker")
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

// TestLogsOpenAPICoverage keeps the hand-maintained spec in sync with
// the logs route.
func TestLogsOpenAPICoverage(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal([]byte(openAPISpec), &doc))
	pathItem, ok := doc.Paths["/api/v1/nodes/{id}/logs"]
	require.True(t, ok, "missing path /api/v1/nodes/{id}/logs")
	opRaw, ok := pathItem["get"]
	require.True(t, ok, "missing operation GET /api/v1/nodes/{id}/logs")
	var op struct {
		Responses map[string]json.RawMessage `json:"responses"`
	}
	require.NoError(t, json.Unmarshal(opRaw, &op))
	require.NotEmpty(t, op.Responses)
}
