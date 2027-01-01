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
	"errors"
	"net"
	"net/http"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// existingPingTimeout bounds the liveness ping sent to an existing session
// during the handshake of a new connection.
const existingPingTimeout = 3 * time.Second

// handleConnect is the WebSocket gateway. All admission checks happen here,
// in order, before the connection is upgraded:
//
//  1. verified client certificate (401);
//  2. node identity extractable from the certificate (401);
//  3. node not denylisted and still present (403 "node revoked");
//  4. protocol version supported (400);
//  5. single-session rule, pinging the existing session when present
//     (409 "certificate in use from another address" for a live copy).
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Capture one term for the whole connection, including the time spent
	// checking an existing session. A new lease must not revive an old one.
	term := s.leadershipContext()
	if term == nil {
		http.Error(w, "控制面处于备机", http.StatusServiceUnavailable)
		return
	}

	// 1. A verified client certificate is mandatory. With
	// VerifyClientCertIfGiven a presented-but-invalid certificate already
	// fails the TLS handshake; reaching HTTP without verified chains means
	// the client sent none.
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	cert := r.TLS.PeerCertificates[0]

	// 2. Node identity from the certificate.
	nodeID, role, err := pki.NodeFromCert(cert)
	if err != nil {
		http.Error(w, "invalid node certificate", http.StatusUnauthorized)
		return
	}

	// 3. Revocation and existence.
	denied, err := s.store.IsDenied(ctx, nodeID)
	if err != nil {
		s.logger.Error("server: check denylist", "node", nodeID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if denied {
		http.Error(w, "node revoked", http.StatusForbidden)
		return
	}
	node, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "node revoked", http.StatusForbidden)
			return
		}
		s.logger.Error("server: get node", "node", nodeID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Reject certificates belonging to nodes downgraded to SSH agentless mode
	// or whose recorded certificate serial was cleared/rotated on uninstall.
	if node.AccessMode == store.AccessModeSSH || node.CertSerial == "" || node.CertSerial != cert.SerialNumber.String() {
		http.Error(w, "node revoked", http.StatusForbidden)
		return
	}

	// 4. Protocol version.
	if err := wire.CheckProto(r.URL.Query().Get("proto")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// 5. Single-session rule.
	remoteIP := remoteIPOf(r.RemoteAddr)
	existing, _ := s.sessions.get(nodeID)
	existingAlive := false
	if existing != nil {
		existingAlive = pingAlive(existing.yamux, existingPingTimeout)
	}
	if decide(existing, remoteIP, existingAlive) == decideRejectCopy {
		if err := s.store.MarkSuspectedCopy(ctx, nodeID); err != nil {
			s.logger.Error("server: mark suspected copy", "node", nodeID, "err", err)
		}
		s.logger.Warn("certificate in use from another address",
			"node", nodeID, "existing_ip", existing.RemoteIP, "remote_ip", remoteIP)
		http.Error(w, "certificate in use from another address", http.StatusConflict)
		return
	}

	// Admission passed: upgrade to WebSocket + yamux.
	ysess, err := wire.Accept(w, r)
	if err != nil {
		s.logger.Warn("server: websocket accept", "node", nodeID, "err", err)
		return
	}

	// One gRPC server per session, with ControlService bound to this node.
	grpcSrv := grpc.NewServer(
		grpc.MaxRecvMsgSize(wire.MaxMessageBytes),
		grpc.MaxSendMsgSize(wire.MaxMessageBytes),
	)
	sess := &Session{
		NodeID:   nodeID,
		RemoteIP: remoteIP,
		yamux:    ysess,
		grpcSrv:  grpcSrv,
		cert:     cert,
		role:     role,
		closed:   make(chan struct{}),
	}
	agentv1.RegisterControlServiceServer(grpcSrv, &controlService{srv: s, sess: sess})
	cc, err := wire.ClientConn(ysess)
	if err != nil {
		s.logger.Error("server: agent client conn", "node", nodeID, "err", err)
		ysess.Close()
		return
	}
	sess.cc = cc
	sess.Agent = agentv1.NewAgentServiceClient(cc)

	// Publish the session and mark the node online before serving RPCs.
	// The same lock covers session removal, so a replaced session cannot
	// write offline over its successor.
	s.mu.Lock()
	if s.closed || term.Err() != nil {
		s.mu.Unlock()
		sess.close()
		return
	}
	s.statusMu.Lock()
	if err := s.setNodeStatus(term, nodeID, store.StatusOnline, time.Now()); err != nil {
		s.statusMu.Unlock()
		s.mu.Unlock()
		s.logger.Warn("server: mark online", "node", nodeID, "err", err)
		sess.close()
		return
	}
	old := s.sessions.replace(nodeID, sess)
	s.statusMu.Unlock()
	s.wg.Add(1)
	s.mu.Unlock()

	go func() { _ = grpcSrv.Serve(ysess) }()

	// Close the replaced session only after the new one is registered, so
	// its cleanup can never overwrite the successor's status.
	if old != nil {
		old.close()
	}
	go s.runSession(term, sess)

	// A (re)connected node may carry tasks from a previous session:
	// dispatch pending ones and settle running ones without fresh events.
	go s.tasks.Reconcile(term, nodeID)
}

// runSession monitors the session until the peer closes it, stops
// answering pings, or the server shuts down, then records the final node
// status — but only while this session is still the node's current one.
func (s *Server) runSession(term context.Context, sess *Session) {
	defer s.wg.Done()
	monErr := make(chan error, 1)
	go func() {
		monErr <- wire.Monitor(term, sess.yamux, s.opts.Timing)
	}()
	select {
	case err := <-monErr:
		if err != nil && !errors.Is(err, context.Canceled) {
			s.logger.Debug("server: session monitor ended", "node", sess.NodeID, "err", err)
		}
	case <-sess.yamux.CloseChan():
	case <-term.Done():
	}
	s.finishSession(term, sess)
}

// finishSession closes the session and, when it is still current, records
// stopped after an orderly shutdown and offline otherwise.
func (s *Server) finishSession(term context.Context, sess *Session) {
	sess.close()
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if !s.sessions.removeIf(sess.NodeID, sess) {
		return
	}
	status := store.StatusOffline
	if sess.isShuttingDown() {
		status = store.StatusStopped
	}
	// A former leader must not overwrite the new leader's node status.
	// Standalone servers still persist final statuses during shutdown.
	parent := context.Background()
	if s.opts.Standby {
		if term.Err() != nil {
			return
		}
		parent = term
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if err := s.setNodeStatus(ctx, sess.NodeID, status, time.Now()); err != nil {
		s.logger.Debug("server: final node status", "node", sess.NodeID, "status", status, "err", err)
	}
}

// offlineAfter is how long an online node may go without a live session
// before the sweep marks it offline. It matches the ping miss window.
func (s *Server) offlineAfter() time.Duration {
	d := s.opts.Timing.Interval * time.Duration(s.opts.Timing.Misses)
	if d <= 0 {
		return 45 * time.Second
	}
	return d
}

// offlineSweepLoop marks nodes offline when this process is the leader,
// the row is still online, the session is gone, and last_seen is older
// than the ping-miss window. A follower must not touch the shared
// database: its empty session table is not evidence that the leader's
// agents are down. last_seen is not refreshed, so a restart that finishes
// inside the window does not look like a fresh heartbeat and does not
// page on the brief reconnect gap.
func (s *Server) offlineSweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.opts.Timing.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.sweepOrphanedOnline()
		}
	}
}

// sweepOrphanedOnline corrects online rows left behind by a crash.
func (s *Server) sweepOrphanedOnline() {
	if !s.leader.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		if s.ctx.Err() == nil {
			s.logger.Error("server: list nodes for offline sweep", "err", err)
		}
		return
	}
	now := time.Now()
	limit := s.offlineAfter()
	for _, n := range nodes {
		if n.AccessMode == store.AccessModeSSH {
			continue
		}
		if n.Status != store.StatusOnline {
			continue
		}
		if n.LastSeen != nil && now.Sub(*n.LastSeen) <= limit {
			continue
		}
		s.statusMu.Lock()
		if _, live := s.sessions.get(n.ID); live {
			s.statusMu.Unlock()
			continue
		}
		cur, err := s.store.GetNode(ctx, n.ID)
		stale := err == nil && cur.AccessMode != store.AccessModeSSH && cur.Status == store.StatusOnline && (cur.LastSeen == nil || now.Sub(*cur.LastSeen) > limit)
		if !stale {
			s.statusMu.Unlock()
			continue
		}
		changed, err := s.store.SetNodeStatusIf(ctx, n.ID, store.StatusOnline, store.StatusOffline)
		s.statusMu.Unlock()
		if err != nil && s.ctx.Err() == nil {
			s.logger.Debug("server: mark orphaned node offline", "node", n.ID, "err", err)
			continue
		}
		if changed {
			s.logger.Info("server: node offline, session gone", "node", n.ID)
		}
	}
}

// ownsSession reports whether sess is the node's current session.
func (s *Server) ownsSession(sess *Session) bool {
	current, ok := s.sessions.get(sess.NodeID)
	return ok && current == sess
}

// denySweepLoop periodically closes live sessions of denylisted nodes.
func (s *Server) denySweepLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.opts.DenySweep)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			ids, err := s.store.DeniedIDs(s.ctx)
			if err != nil {
				if s.ctx.Err() == nil {
					s.logger.Error("server: deny sweep", "err", err)
				}
				continue
			}
			for _, sess := range s.sessions.snapshot() {
				if _, denied := ids[sess.NodeID]; denied {
					s.logger.Info("server: closing revoked node session", "node", sess.NodeID)
					sess.close()
				}
			}
		}
	}
}

// pingAlive reports whether p answers a ping within timeout.
func pingAlive(p wire.Pinger, timeout time.Duration) bool {
	ch := make(chan error, 1)
	go func() {
		_, err := p.Ping()
		ch <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		return err == nil
	case <-timer.C:
		return false
	}
}

// remoteIPOf strips the port from a remote address.
func remoteIPOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
