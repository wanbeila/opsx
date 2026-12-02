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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// ErrPortForwardNodeOffline is returned when starting a managed tunnel
// against a node with no live agent session.
var ErrPortForwardNodeOffline = errors.New("node is offline")

// PortForwardView is the JSON snapshot of one control-plane managed
// TCP port-forward tunnel.
type PortForwardView struct {
	ID           string `json:"id"`
	NodeID       string `json:"node_id"`
	NodeHostname string `json:"node_hostname"`
	NodeGroup    string `json:"node_group"`
	ListenAddr   string `json:"listen_addr"`
	TargetHost   string `json:"target_host"`
	TargetPort   int    `json:"target_port"`
	Note         string `json:"note"`
	CreatedBy    string `json:"created_by"`
	CreatedAt    string `json:"created_at"`
	ActiveConns  int64  `json:"active_conns"`
	TotalConns   int64  `json:"total_conns"`
	BytesIn      int64  `json:"bytes_in"`
	BytesOut     int64  `json:"bytes_out"`
	LastError    string `json:"last_error,omitempty"`
}

// PortForwardStartOptions configures a new managed control-plane listener.
type PortForwardStartOptions struct {
	NodeID       string
	NodeHostname string
	NodeGroup    string
	ListenHost   string
	ListenPort   int
	TargetHost   string
	TargetPort   int
	Note         string
	CreatedBy    string
}

type managedTunnel struct {
	id           string
	nodeID       string
	nodeHostname string
	nodeGroup    string
	listenAddr   string
	targetHost   string
	targetPort   int
	note         string
	createdBy    string
	createdAt    time.Time

	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc

	activeConns atomic.Int64
	totalConns  atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64

	errMu     sync.Mutex
	lastError string
}

func (t *managedTunnel) setLastError(msg string) {
	t.errMu.Lock()
	t.lastError = msg
	t.errMu.Unlock()
}

func (t *managedTunnel) snapshot() PortForwardView {
	t.errMu.Lock()
	lastErr := t.lastError
	t.errMu.Unlock()
	return PortForwardView{
		ID:           t.id,
		NodeID:       t.nodeID,
		NodeHostname: t.nodeHostname,
		NodeGroup:    t.nodeGroup,
		ListenAddr:   t.listenAddr,
		TargetHost:   t.targetHost,
		TargetPort:   t.targetPort,
		Note:         t.note,
		CreatedBy:    t.createdBy,
		CreatedAt:    t.createdAt.UTC().Format(time.RFC3339),
		ActiveConns:  t.activeConns.Load(),
		TotalConns:   t.totalConns.Load(),
		BytesIn:      t.bytesIn.Load(),
		BytesOut:     t.bytesOut.Load(),
		LastError:    lastErr,
	}
}

// PortForwardManager owns active control-plane TCP listeners that forward
// connections to remote agents over the existing mTLS reverse tunnels.
type PortForwardManager struct {
	sessions task.SessionLookup
	mu       sync.Mutex
	tunnels  map[string]*managedTunnel
}

// NewPortForwardManager creates a manager backed by sessions.
func NewPortForwardManager(sessions task.SessionLookup) *PortForwardManager {
	return &PortForwardManager{
		sessions: sessions,
		tunnels:  make(map[string]*managedTunnel),
	}
}

// Start opens a TCP listener on the control plane and forwards every
// accepted connection to opts.NodeID's target_host:target_port.
func (m *PortForwardManager) Start(opts PortForwardStartOptions) (PortForwardView, error) {
	if m.sessions == nil {
		return PortForwardView{}, errors.New("agent sessions not configured")
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		return PortForwardView{}, errors.New("node_id is required")
	}
	if opts.TargetPort < 1 || opts.TargetPort > 65535 {
		return PortForwardView{}, errors.New("target_port must be between 1 and 65535")
	}
	if opts.ListenPort < 0 || opts.ListenPort > 65535 {
		return PortForwardView{}, errors.New("listen_port must be between 0 and 65535")
	}
	targetHost := strings.TrimSpace(opts.TargetHost)
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	listenHost := strings.TrimSpace(opts.ListenHost)
	if listenHost == "" {
		listenHost = "127.0.0.1"
	}
	if _, ok := m.sessions.Session(nodeID); !ok {
		return PortForwardView{}, ErrPortForwardNodeOffline
	}

	rawID, err := auth.GenerateSessionID()
	if err != nil {
		return PortForwardView{}, err
	}
	id := "pf-" + rawID[:12]

	ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(opts.ListenPort)))
	if err != nil {
		return PortForwardView{}, fmt.Errorf("监听 %s:%d 失败: %w", listenHost, opts.ListenPort, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &managedTunnel{
		id:           id,
		nodeID:       nodeID,
		nodeHostname: opts.NodeHostname,
		nodeGroup:    opts.NodeGroup,
		listenAddr:   ln.Addr().String(),
		targetHost:   targetHost,
		targetPort:   opts.TargetPort,
		note:         strings.TrimSpace(opts.Note),
		createdBy:    opts.CreatedBy,
		createdAt:    time.Now(),
		ln:           ln,
		ctx:          ctx,
		cancel:       cancel,
	}

	m.mu.Lock()
	m.tunnels[id] = t
	m.mu.Unlock()

	go m.acceptLoop(t)
	return t.snapshot(), nil
}

// List returns snapshots of all active tunnels, newest first.
func (m *PortForwardManager) List() []PortForwardView {
	m.mu.Lock()
	out := make([]PortForwardView, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		out = append(out, t.snapshot())
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// Get returns the snapshot of one tunnel by id.
func (m *PortForwardManager) Get(id string) (PortForwardView, bool) {
	m.mu.Lock()
	t, ok := m.tunnels[id]
	m.mu.Unlock()
	if !ok {
		return PortForwardView{}, false
	}
	return t.snapshot(), true
}

// Stop closes a tunnel's listener and cancels all active streams.
func (m *PortForwardManager) Stop(id string) error {
	m.mu.Lock()
	t, ok := m.tunnels[id]
	if ok {
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	if !ok {
		return store.ErrNotFound
	}
	t.cancel()
	_ = t.ln.Close()
	return nil
}

// Close shuts down every active tunnel.
func (m *PortForwardManager) Close() {
	m.mu.Lock()
	all := make([]*managedTunnel, 0, len(m.tunnels))
	for id, t := range m.tunnels {
		all = append(all, t)
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	for _, t := range all {
		t.cancel()
		_ = t.ln.Close()
	}
}

func (m *PortForwardManager) acceptLoop(t *managedTunnel) {
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			t.setLastError(err.Error())
			continue
		}
		go m.serveTCPConn(t, conn)
	}
}

func (m *PortForwardManager) serveTCPConn(t *managedTunnel, conn net.Conn) {
	defer conn.Close()
	t.activeConns.Add(1)
	t.totalConns.Add(1)
	defer t.activeConns.Add(-1)

	sess, ok := m.sessions.Session(t.nodeID)
	if !ok {
		t.setLastError("目标节点当前离线")
		return
	}

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()

	stream, err := openAgentPortForward(ctx, sess.AgentClient(), t.targetHost, t.targetPort)
	if err != nil {
		t.setLastError(err.Error())
		return
	}
	t.setLastError("")

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			frame, rerr := stream.Recv()
			if rerr != nil {
				_ = conn.Close()
				return
			}
			if data := frame.GetData(); len(data) > 0 {
				n, werr := conn.Write(data)
				if n > 0 {
					t.bytesIn.Add(int64(n))
				}
				if werr != nil {
					cancel()
					return
				}
			}
			if frame.GetClose() {
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				} else {
					_ = conn.Close()
				}
				return
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if serr := stream.Send(&agentv1.PortForwardFrame{Data: chunk}); serr != nil {
				break
			}
			t.bytesOut.Add(int64(n))
		}
		if rerr != nil {
			_ = stream.Send(&agentv1.PortForwardFrame{Close: true})
			_ = stream.CloseSend()
			break
		}
	}
	wg.Wait()
}

func openAgentPortForward(
	ctx context.Context,
	client agentv1.AgentServiceClient,
	targetHost string,
	targetPort int,
) (agentv1.AgentService_PortForwardClient, error) {
	stream, err := client.PortForward(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&agentv1.PortForwardFrame{
		TargetHost: targetHost,
		TargetPort: uint32(targetPort),
	}); err != nil {
		return nil, err
	}
	ready, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	if ready.GetError() != "" {
		return nil, errors.New(ready.GetError())
	}
	if !ready.GetReady() {
		return nil, errors.New("agent did not acknowledge port-forward")
	}
	return stream, nil
}

func listPortForwardsHandler(st *store.Store, mgr *PortForwardManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "port forward is not configured")
			return
		}
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		all := mgr.List()
		visible := make([]PortForwardView, 0, len(all))
		for _, t := range all {
			if authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Group: t.NodeGroup}) {
				visible = append(visible, t)
			}
		}
		nodes, err := st.ListNodes(r.Context())
		if err != nil {
			slog.Error("api: list nodes for port-forward policies", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		policies := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Group: n.Group}) {
				continue
			}
			if sum, ok, err := st.GetNodePolicySummary(r.Context(), n.ID); err == nil && ok {
				policies[n.ID] = sum.PortForward
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tunnels":       visible,
			"node_policies": policies,
		})
	}
}

func createPortForwardHandler(st *store.Store, mgr *PortForwardManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "port forward is not configured")
			return
		}
		var req struct {
			NodeID     string `json:"node_id"`
			ListenHost string `json:"listen_host"`
			ListenPort int    `json:"listen_port"`
			TargetHost string `json:"target_host"`
			TargetPort int    `json:"target_port"`
			Note       string `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		node, err := st.GetNode(r.Context(), req.NodeID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node for port-forward", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, node.Group) {
			return
		}
		actor := ""
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		view, err := mgr.Start(PortForwardStartOptions{
			NodeID:       node.ID,
			NodeHostname: node.Hostname,
			NodeGroup:    node.Group,
			ListenHost:   req.ListenHost,
			ListenPort:   req.ListenPort,
			TargetHost:   req.TargetHost,
			TargetPort:   req.TargetPort,
			Note:         req.Note,
			CreatedBy:    actor,
		})
		if err != nil {
			if errors.Is(err, ErrPortForwardNodeOffline) {
				writeError(w, http.StatusServiceUnavailable, "目标节点离线")
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"tunnel": view})
	}
}

func deletePortForwardHandler(st *store.Store, mgr *PortForwardManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "port forward is not configured")
			return
		}
		id := chi.URLParam(r, "id")
		view, ok := mgr.Get(id)
		if !ok {
			writeError(w, http.StatusNotFound, "port forward not found")
			return
		}
		if !hideOutOfScope(w, r, st, view.NodeGroup) {
			return
		}
		if err := mgr.Stop(id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "port forward not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// portForwardWSHandler serves GET /api/v1/nodes/{id}/port-forward/ws?host=...&port=...
// It bridges a raw binary WebSocket connection (used by "opsx port-forward")
// directly to the agent's PortForward gRPC bidirectional stream.
func portForwardWSHandler(st *store.Store, sessions task.SessionLookup) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sessions == nil {
			writeError(w, http.StatusNotImplemented, "port forward is not configured")
			return
		}
		nodeID := strings.TrimSpace(chi.URLParam(r, "id"))
		targetHost := strings.TrimSpace(r.URL.Query().Get("host"))
		if targetHost == "" {
			targetHost = "127.0.0.1"
		}
		targetPort, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("port")))
		if err != nil || targetPort < 1 || targetPort > 65535 {
			writeError(w, http.StatusBadRequest, "port must be between 1 and 65535")
			return
		}

		node, err := st.GetNode(r.Context(), nodeID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: port-forward ws node", "node_id", nodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, node.Group) {
			return
		}
		agentSess, ok := sessions.Session(nodeID)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "目标节点离线")
			return
		}

		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		stream, err := openAgentPortForward(ctx, agentSess.AgentClient(), targetHost, targetPort)
		if err != nil {
			stErr := status.Convert(err)
			if stErr.Code() == codes.PermissionDenied {
				writePortForwardAudit(r, st, nodeID, targetHost, targetPort, actor, "denied")
				writeError(w, http.StatusForbidden, stErr.Message())
				return
			}
			writePortForwardAudit(r, st, nodeID, targetHost, targetPort, actor, "failure")
			writeError(w, http.StatusBadGateway, stErr.Message())
			return
		}
		writePortForwardAudit(r, st, nodeID, targetHost, targetPort, actor, "success")

		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			slog.Warn("api: port-forward websocket accept", "node_id", nodeID, "error", err)
			return
		}
		ws.SetReadLimit(1 << 20)
		defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				frame, rerr := stream.Recv()
				if rerr != nil {
					_ = ws.Close(websocket.StatusNormalClosure, "")
					cancel()
					return
				}
				if data := frame.GetData(); len(data) > 0 {
					if werr := ws.Write(ctx, websocket.MessageBinary, data); werr != nil {
						cancel()
						return
					}
				}
				if frame.GetClose() {
					_ = ws.Close(websocket.StatusNormalClosure, "")
					return
				}
			}
		}()

		for {
			_, data, rerr := ws.Read(ctx)
			if rerr != nil {
				_ = stream.Send(&agentv1.PortForwardFrame{Close: true})
				_ = stream.CloseSend()
				break
			}
			if len(data) > 0 {
				if serr := stream.Send(&agentv1.PortForwardFrame{Data: data}); serr != nil {
					break
				}
			}
		}
		cancel()
		wg.Wait()
	}
}

func writePortForwardAudit(r *http.Request, st *store.Store, nodeID, host string, port int, actor, result string) {
	params, err := json.Marshal(map[string]any{
		"node_id":     nodeID,
		"target_host": host,
		"target_port": port,
	})
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "portforward.ws",
		TargetType: "node",
		TargetID:   nodeID,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write portforward audit", "error", err)
	}
}
