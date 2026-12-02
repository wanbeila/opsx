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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

// terminalAgentClient counts OpenTerminal calls. The other RPCs are not
// part of this flow. open, when set, supplies the stream.
type terminalAgentClient struct {
	agentv1.AgentServiceClient
	mu    sync.Mutex
	opens int
	open  func(context.Context) grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput]
}

func (c *terminalAgentClient) Opens() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opens
}

func (c *terminalAgentClient) OpenTerminal(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput], error) {
	c.mu.Lock()
	c.opens++
	open := c.open
	c.mu.Unlock()
	if open != nil {
		return open(ctx), nil
	}
	return newEchoTerminalClient(ctx), nil
}

func (c *terminalAgentClient) RunTask(context.Context, *agentv1.TaskSpec, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	panic("terminalAgentClient: unexpected RunTask call")
}

func (c *terminalAgentClient) CancelTask(context.Context, *agentv1.CancelRequest, ...grpc.CallOption) (*agentv1.Ack, error) {
	panic("terminalAgentClient: unexpected CancelTask call")
}

func (c *terminalAgentClient) GetFacts(context.Context, *agentv1.FactsRequest, ...grpc.CallOption) (*agentv1.Facts, error) {
	panic("terminalAgentClient: unexpected GetFacts call")
}

func (c *terminalAgentClient) TailLogs(context.Context, *agentv1.LogRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.LogLine], error) {
	panic("terminalAgentClient: unexpected TailLogs call")
}

func (c *terminalAgentClient) Probe(context.Context, *agentv1.ProbeRequest, ...grpc.CallOption) (*agentv1.ProbeResult, error) {
	panic("terminalAgentClient: unexpected Probe call")
}

func (c *terminalAgentClient) ReloadScrapeTargets(context.Context, *agentv1.ScrapeTargets, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

func (c *terminalAgentClient) SetRelays(context.Context, *agentv1.RelayList, ...grpc.CallOption) (*agentv1.Ack, error) {
	return &agentv1.Ack{}, nil
}

// echoTerminalClient copies sent input into output. Close ends Recv.
type echoTerminalClient struct {
	ctx context.Context
	ch  chan *agentv1.TerminalOutput
}

func newEchoTerminalClient(ctx context.Context) *echoTerminalClient {
	c := &echoTerminalClient{ctx: ctx, ch: make(chan *agentv1.TerminalOutput, 4)}
	// The agent sends this empty output after the PTY opens, before it reads.
	c.ch <- &agentv1.TerminalOutput{}
	return c
}

func (c *echoTerminalClient) Send(in *agentv1.TerminalInput) error {
	if in.GetClose() {
		close(c.ch)
		return nil
	}
	if len(in.GetData()) > 0 {
		c.ch <- &agentv1.TerminalOutput{
			SessionId:   in.GetSessionId(),
			Data:        append([]byte(nil), in.GetData()...),
			TimestampMs: time.Now().UnixMilli(),
		}
	}
	return nil
}

func (c *echoTerminalClient) Recv() (*agentv1.TerminalOutput, error) {
	out, ok := <-c.ch
	if !ok {
		return nil, io.EOF
	}
	return out, nil
}

func (c *echoTerminalClient) Header() (metadata.MD, error) { return nil, nil }
func (c *echoTerminalClient) Trailer() metadata.MD         { return nil }
func (c *echoTerminalClient) CloseSend() error             { return nil }
func (c *echoTerminalClient) Context() context.Context     { return c.ctx }
func (c *echoTerminalClient) SendMsg(any) error            { return nil }
func (c *echoTerminalClient) RecvMsg(any) error            { return io.EOF }

// TestTerminalRequiresApproval does not call the agent when the caller
// has no terminal.open approval.
func TestTerminalRequiresApproval(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	client := &terminalAgentClient{}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     t.TempDir(),
	})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/terminal/ws?node_id=node-1", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusAccepted, w.Code)
	require.Zero(t, client.Opens())
}

// TestRecordingStaysOutOfAuditParams writes a marker into the session.
// The recording file keeps it. Audit params do not.
func TestRecordingStaysOutOfAuditParams(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	dataDir := t.TempDir()
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "ap-1", "terminal.open", "node-1", "admin", now))
	require.NoError(t, st.ApproveApproval(context.Background(), "ap-1", "approver", now))

	client := &terminalAgentClient{}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     dataDir,
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/terminal/ws?node_id=node-1&approval_id=ap-1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{auth.SessionCookieName + "=" + sess.ID}},
	})
	require.NoError(t, err)
	defer conn.Close(websocket.StatusNormalClosure, "bye")

	require.Equal(t, 1, client.Opens())
	require.NoError(t, conn.Write(ctx, websocket.MessageText, []byte("SECRET-KEYSTROKE")))
	_, got, err := conn.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("SECRET-KEYSTROKE"), got)
	require.NoError(t, conn.Close(websocket.StatusNormalClosure, "bye"))

	rec, err := st.GetApproval(context.Background(), "ap-1")
	require.NoError(t, err)
	require.Equal(t, "consumed", rec.Status)

	require.Eventually(t, func() bool {
		return recordingHas(t, dataDir, "SECRET-KEYSTROKE") &&
			len(auditByAction(t, st, "terminal.open")) > 0 &&
			len(auditByAction(t, st, "terminal.close")) > 0
	}, 3*time.Second, 20*time.Millisecond)
	require.Equal(t, "success", auditByAction(t, st, "terminal.open")[0].Result)
	require.Equal(t, "success", auditByAction(t, st, "terminal.close")[0].Result)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	for _, e := range entries {
		require.NotContains(t, e.Params, "SECRET-KEYSTROKE")
	}
	require.True(t, recordingHas(t, dataDir, "SECRET-KEYSTROKE"))
}

// TestTerminalOpenWithoutApprovalWhenPolicyOmitsIt connects when the
// stored approval policy does not list terminal.open. The session is
// still opened, recorded, and audited.
func TestTerminalOpenWithoutApprovalWhenPolicyOmitsIt(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, "deployment.delete"))
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	dataDir := t.TempDir()
	client := &terminalAgentClient{}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     dataDir,
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/terminal/ws?node_id=node-1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{auth.SessionCookieName + "=" + sess.ID}},
	})
	require.NoError(t, err)
	defer conn.Close(websocket.StatusNormalClosure, "bye")

	require.Equal(t, 1, client.Opens())
	require.NoError(t, conn.Write(ctx, websocket.MessageText, []byte("FREE-KEYSTROKE")))
	_, got, err := conn.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("FREE-KEYSTROKE"), got)
	require.NoError(t, conn.Close(websocket.StatusNormalClosure, "bye"))

	require.Eventually(t, func() bool {
		return len(auditByAction(t, st, "terminal.open")) > 0 &&
			len(auditByAction(t, st, "terminal.close")) > 0 &&
			recordingHas(t, dataDir, "FREE-KEYSTROKE")
	}, 3*time.Second, 20*time.Millisecond)
	require.Equal(t, "success", auditByAction(t, st, "terminal.open")[0].Result)
}

// TestTerminalOfflineDoesNotConsumeApproval keeps the approval when the
// node has no live session. A 503 must not spend a second person's approval.
func TestTerminalOfflineDoesNotConsumeApproval(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "ap-off", "terminal.open", "node-1", "admin", now))
	require.NoError(t, st.ApproveApproval(context.Background(), "ap-off", "approver", now))
	client := &terminalAgentClient{}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{},
		DataDir:     t.TempDir(),
	})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/terminal/ws?node_id=node-1&approval_id=ap-off", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Zero(t, client.Opens())
	rec, err := st.GetApproval(context.Background(), "ap-off")
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
}

// TestTerminalOutOfScopeDoesNotOpen hides a node outside the caller's
// group. The agent is not called and the approval stays unused.
func TestTerminalOutOfScopeDoesNotOpen(t *testing.T) {
	st := openTestStore(t)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "west"))
	sess := sessionFor(t, st, "ops1", "ops", authz.Scope{Groups: []string{"east"}})
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "ap-scope", "terminal.open", "node-1", "ops1", now))
	require.NoError(t, st.ApproveApproval(context.Background(), "ap-scope", "approver", now))
	client := &terminalAgentClient{}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     t.TempDir(),
	})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/terminal/ws?node_id=node-1&approval_id=ap-scope", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusNotFound, w.Code)
	require.Zero(t, client.Opens())
	rec, err := st.GetApproval(context.Background(), "ap-scope")
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
}

// TestTerminalClosedStatusAuditsOpenFailure covers a bidi OpenTerminal
// whose stream exists before the agent handler finishes. The first Recv
// carries the status message 终端已关闭. The HTTP body is that exact
// string and terminal.open is a failure. The socket is not accepted.
func TestTerminalClosedStatusAuditsOpenFailure(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "ap-closed", "terminal.open", "node-1", "admin", now))
	require.NoError(t, st.ApproveApproval(context.Background(), "ap-closed", "approver", now))

	client := &terminalAgentClient{open: func(ctx context.Context) grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput] {
		return &scriptedTerminalStream{
			ctx: ctx,
			steps: []scriptedRecv{{
				err: status.Error(codes.PermissionDenied, "终端已关闭"),
			}},
		}
	}}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     t.TempDir(),
	})
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/terminal/ws?node_id=node-1&approval_id=ap-closed", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusForbidden, w.Code)
	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "终端已关闭", body["error"])
	opens := auditByAction(t, st, "terminal.open")
	require.Len(t, opens, 1)
	require.Equal(t, "failure", opens[0].Result)
	require.Empty(t, auditByAction(t, st, "terminal.close"))
	require.NotEqual(t, http.StatusSwitchingProtocols, w.Code)
}

// TestTerminalRecvErrorEndsSocket audits terminal.close as failure when
// a later Recv is not EOF, and the browser socket ends without the client
// closing it.
func TestTerminalRecvErrorEndsSocket(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "east"))
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "ap-drop", "terminal.open", "node-1", "admin", now))
	require.NoError(t, st.ApproveApproval(context.Background(), "ap-drop", "approver", now))

	client := &terminalAgentClient{open: func(ctx context.Context) grpc.BidiStreamingClient[agentv1.TerminalInput, agentv1.TerminalOutput] {
		return &scriptedTerminalStream{
			ctx: ctx,
			steps: []scriptedRecv{
				{out: &agentv1.TerminalOutput{}},
				{err: status.Error(codes.Internal, "agent lost")},
			},
		}
	}}
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Sessions:    logsSessions{"node-1": client},
		DataDir:     t.TempDir(),
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/api/v1/terminal/ws?node_id=node-1&approval_id=ap-drop"
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{auth.SessionCookieName + "=" + sess.ID}},
	})
	require.NoError(t, err)
	defer conn.Close(websocket.StatusNormalClosure, "bye")

	readCtx, readCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer readCancel()
	_, _, err = conn.Read(readCtx)
	require.Error(t, err)

	require.Eventually(t, func() bool {
		closes := auditByAction(t, st, "terminal.close")
		return len(closes) == 1 && closes[0].Result == "failure"
	}, 2*time.Second, 20*time.Millisecond)
	opens := auditByAction(t, st, "terminal.open")
	require.Len(t, opens, 1)
	require.Equal(t, "success", opens[0].Result)
}

// scriptedRecv is one Recv result from a fake terminal stream.
type scriptedRecv struct {
	out *agentv1.TerminalOutput
	err error
}

// scriptedTerminalStream is a bidi client with a fixed Recv script.
// It is not a Windows console.
type scriptedTerminalStream struct {
	ctx   context.Context
	steps []scriptedRecv
	i     int
}

func (c *scriptedTerminalStream) Send(*agentv1.TerminalInput) error { return nil }

func (c *scriptedTerminalStream) Recv() (*agentv1.TerminalOutput, error) {
	if c.i >= len(c.steps) {
		<-c.ctx.Done()
		return nil, c.ctx.Err()
	}
	step := c.steps[c.i]
	c.i++
	if step.err != nil {
		return nil, step.err
	}
	return step.out, nil
}

func (c *scriptedTerminalStream) Header() (metadata.MD, error) { return nil, nil }
func (c *scriptedTerminalStream) Trailer() metadata.MD         { return nil }
func (c *scriptedTerminalStream) CloseSend() error             { return nil }
func (c *scriptedTerminalStream) Context() context.Context     { return c.ctx }
func (c *scriptedTerminalStream) SendMsg(any) error            { return nil }
func (c *scriptedTerminalStream) RecvMsg(any) error            { return io.EOF }

func recordingHas(t *testing.T, root, marker string) bool {
	t.Helper()
	found := false
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		body, rerr := os.ReadFile(path)
		if rerr == nil && bytes.Contains(body, []byte(marker)) {
			found = true
		}
		return nil
	})
	return found
}
