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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

type fakePFAgentClient struct {
	agentv1.AgentServiceClient
	denyMsg string
}

type fakePFClientStream struct {
	ctx  context.Context
	in   chan *agentv1.PortForwardFrame
	out  chan *agentv1.PortForwardFrame
	deny string
}

func (c *fakePFAgentClient) PortForward(ctx context.Context, _ ...grpc.CallOption) (agentv1.AgentService_PortForwardClient, error) {
	s := &fakePFClientStream{
		ctx:  ctx,
		in:   make(chan *agentv1.PortForwardFrame, 16),
		out:  make(chan *agentv1.PortForwardFrame, 16),
		deny: c.denyMsg,
	}
	go func() {
		defer close(s.out)
		first, ok := <-s.in
		if !ok {
			return
		}
		if s.deny != "" {
			s.out <- &agentv1.PortForwardFrame{Error: s.deny, Close: true}
			return
		}
		_ = first
		s.out <- &agentv1.PortForwardFrame{Ready: true}
		for frame := range s.in {
			if len(frame.GetData()) > 0 {
				s.out <- &agentv1.PortForwardFrame{Data: append([]byte("pong:"), frame.GetData()...)}
			}
			if frame.GetClose() {
				s.out <- &agentv1.PortForwardFrame{Close: true}
				return
			}
		}
	}()
	return s, nil
}

func (s *fakePFClientStream) Send(f *agentv1.PortForwardFrame) error {
	s.in <- f
	return nil
}
func (s *fakePFClientStream) Recv() (*agentv1.PortForwardFrame, error) {
	f, ok := <-s.out
	if !ok {
		return nil, io.EOF
	}
	if f.GetError() != "" {
		return nil, status.Error(codes.PermissionDenied, f.GetError())
	}
	return f, nil
}
func (s *fakePFClientStream) CloseSend() error             { close(s.in); return nil }
func (s *fakePFClientStream) Header() (metadata.MD, error) { return nil, nil }
func (s *fakePFClientStream) Trailer() metadata.MD         { return nil }
func (s *fakePFClientStream) Context() context.Context     { return s.ctx }
func (s *fakePFClientStream) SendMsg(any) error            { return nil }
func (s *fakePFClientStream) RecvMsg(any) error            { return nil }

type fakePFNodeSession struct{ client agentv1.AgentServiceClient }

func (s fakePFNodeSession) AgentClient() agentv1.AgentServiceClient { return s.client }

type fakePFSessionLookup struct{ sessions map[string]task.AgentSession }

func (l fakePFSessionLookup) Session(nodeID string) (task.AgentSession, bool) {
	s, ok := l.sessions[nodeID]
	return s, ok
}

func seedPFNode(t *testing.T, st *store.Store, id, hostname string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID:           id,
		Hostname:     hostname,
		Group:        "prod",
		Status:       store.StatusOnline,
		AgentVersion: "0.1.0",
		CertSerial:   "ser-" + id,
		CertNotAfter: now.Add(24 * time.Hour),
		LastSeen:     &now,
	}))
	require.NoError(t, st.SaveNodePolicySummary(context.Background(), id, store.NodePolicySummary{
		Mode:        "manage",
		PortForward: true,
	}))
}

func TestPortForwardManagedLifecycleAndTCPProxy(t *testing.T) {
	st := openTestStore(t)
	seedPFNode(t, st, "node-pf-1", "tx-cloud-1")

	lookup := fakePFSessionLookup{
		sessions: map[string]task.AgentSession{
			"node-pf-1": fakePFNodeSession{client: &fakePFAgentClient{}},
		},
	}
	mgr := NewPortForwardManager(lookup)
	t.Cleanup(mgr.Close)

	h := NewRouter(st, RouterOptions{Sessions: lookup, PortForwards: mgr})
	cookie := loginAdminCookie(t, st, h)

	// Start managed listener on an ephemeral localhost port.
	payload, _ := json.Marshal(map[string]any{
		"node_id":     "node-pf-1",
		"listen_host": "127.0.0.1",
		"listen_port": 0,
		"target_host": "127.0.0.1",
		"target_port": 5432,
		"note":        "test-pg",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/port-forwards", bytes.NewReader(payload))
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var created struct {
		Tunnel PortForwardView `json:"tunnel"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotEmpty(t, created.Tunnel.ID)
	require.NotEmpty(t, created.Tunnel.ListenAddr)

	// Connect over real TCP to the control-plane listener and verify relay.
	conn, err := net.DialTimeout("tcp", created.Tunnel.ListenAddr, 3*time.Second)
	require.NoError(t, err)
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	buf := make([]byte, 32)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "pong:hello", string(buf[:n]))
	require.NoError(t, conn.Close())

	// List endpoint returns tunnel and node policy map.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/port-forwards", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var listed struct {
		Tunnels      []PortForwardView `json:"tunnels"`
		NodePolicies map[string]bool   `json:"node_policies"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
	require.Len(t, listed.Tunnels, 1)
	require.True(t, listed.NodePolicies["node-pf-1"])
	require.GreaterOrEqual(t, listed.Tunnels[0].TotalConns, int64(1))

	// Stop tunnel.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/port-forwards/"+created.Tunnel.ID, nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)
}

func TestPortForwardWSBridgeAndPolicyDenial(t *testing.T) {
	st := openTestStore(t)
	seedPFNode(t, st, "node-ws-ok", "tx-ok")
	seedPFNode(t, st, "node-ws-deny", "tx-deny")

	lookup := fakePFSessionLookup{
		sessions: map[string]task.AgentSession{
			"node-ws-ok":   fakePFNodeSession{client: &fakePFAgentClient{}},
			"node-ws-deny": fakePFNodeSession{client: &fakePFAgentClient{denyMsg: "端口转发已关闭"}},
		},
	}
	h := NewRouter(st, RouterOptions{Sessions: lookup})
	cookie := loginAdminCookie(t, st, h)

	// Denied by agent policy returns 403 before WebSocket upgrade.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-ws-deny/port-forward/ws?host=127.0.0.1&port=5432", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "端口转发已关闭")

	// Live WebSocket relay over httptest.Server.
	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + ts.URL[4:] + "/api/v1/nodes/node-ws-ok/port-forward/ws?host=127.0.0.1&port=5432"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": {cookie.String()}},
	})
	require.NoError(t, err)
	defer ws.Close(websocket.StatusNormalClosure, "")

	require.NoError(t, ws.Write(ctx, websocket.MessageBinary, []byte("cli-ping")))
	_, msg, err := ws.Read(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("pong:cli-ping"), msg)
}
