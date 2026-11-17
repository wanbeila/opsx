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
	if _, err := s.store.GetNode(ctx, nodeID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "node revoked", http.StatusForbidden)
			return
		}
		s.logger.Error("server: get node", "node", nodeID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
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
	go func() { _ = grpcSrv.Serve(ysess) }()

	// Publish the session and mark the node online. The mutex keeps this
	// atomic against Close so no session is registered after shutdown.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		sess.close()
		return
	}
	if err := s.setNodeStatus(s.ctx, nodeID, store.StatusOnline, time.Now()); err != nil {
		s.mu.Unlock()
		s.logger.Warn("server: mark online", "node", nodeID, "err", err)
		sess.close()
		return
	}
	old := s.sessions.replace(nodeID, sess)
	s.wg.Add(1)
	s.mu.Unlock()

	// Close the replaced session only after the new one is registered, so
	// its cleanup can never overwrite the successor's status.
	if old != nil {
		old.close()
	}
	go s.runSession(sess)

	// A (re)connected node may carry tasks from a previous session:
	// dispatch pending ones and settle running ones without fresh events.
	go s.tasks.Reconcile(s.ctx, nodeID)
}

// runSession monitors the session until the peer stops answering pings or
// the server shuts down, then records the final node status — but only
// while this session is still the node's current one.
func (s *Server) runSession(sess *Session) {
	defer s.wg.Done()
	if err := wire.Monitor(s.ctx, sess.yamux, s.opts.Timing); err != nil && !errors.Is(err, context.Canceled) {
		s.logger.Debug("server: session monitor ended", "node", sess.NodeID, "err", err)
	}
	sess.close()
	if !s.sessions.removeIf(sess.NodeID, sess) {
		return
	}
	status := store.StatusOffline
	if sess.isShuttingDown() {
		status = store.StatusStopped
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.setNodeStatus(ctx, sess.NodeID, status, time.Now()); err != nil {
		s.logger.Debug("server: final node status", "node", sess.NodeID, "status", status, "err", err)
	}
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
