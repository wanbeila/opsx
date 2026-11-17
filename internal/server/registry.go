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
	"crypto/x509"
	"sync"

	"github.com/hashicorp/yamux"
	"google.golang.org/grpc"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

// decision is the outcome of the single-session rule for a connecting node.
type decision int

const (
	// decideAccept applies when the node has no live session.
	decideAccept decision = iota
	// decideReplace kicks the existing session and accepts the new one.
	decideReplace
	// decideRejectCopy refuses the new connection because the certificate
	// is still live from a different address (suspected clone).
	decideRejectCopy
)

// decide applies the single-session rule:
//   - no existing session → accept;
//   - same source IP → replace (reconnect from the same machine);
//   - different IP and the old session still answers pings → reject as a
//     suspected certificate copy;
//   - different IP and the old session is dead → replace.
func decide(existing *Session, remoteIP string, existingAlive bool) decision {
	if existing == nil {
		return decideAccept
	}
	if existing.RemoteIP == remoteIP {
		return decideReplace
	}
	if existingAlive {
		return decideRejectCopy
	}
	return decideReplace
}

// Session is one live agent connection: a yamux session carrying a gRPC
// server (ControlService bound to the node) and a gRPC client to the
// agent's AgentService.
type Session struct {
	NodeID   string
	RemoteIP string
	Agent    agentv1.AgentServiceClient

	yamux   *yamux.Session
	grpcSrv *grpc.Server
	cc      *grpc.ClientConn
	cert    *x509.Certificate // client certificate presented at handshake
	role    pki.Role

	mu           sync.Mutex
	shuttingDown bool

	closeOnce sync.Once
	closed    chan struct{}
}

// Closed returns a channel that is closed once the session has ended.
func (sess *Session) Closed() <-chan struct{} {
	return sess.closed
}

// markShuttingDown records that the agent announced an orderly shutdown.
func (sess *Session) markShuttingDown() {
	sess.mu.Lock()
	sess.shuttingDown = true
	sess.mu.Unlock()
}

// isShuttingDown reports whether the agent announced an orderly shutdown.
func (sess *Session) isShuttingDown() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.shuttingDown
}

// close tears down the session exactly once: gRPC server, gRPC client
// connection and the underlying yamux session.
func (sess *Session) close() {
	sess.closeOnce.Do(func() {
		sess.grpcSrv.Stop()
		sess.cc.Close()
		sess.yamux.Close()
		close(sess.closed)
	})
}

// registry tracks the current session of every connected node.
type registry struct {
	mu       sync.Mutex
	sessions map[string]*Session
}

func newRegistry() *registry {
	return &registry{sessions: make(map[string]*Session)}
}

// get returns the node's current session, if any.
func (r *registry) get(nodeID string) (*Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[nodeID]
	return sess, ok
}

// replace installs sess as the node's current session and returns the
// previous one (nil when there was none). The caller must close the
// returned session.
func (r *registry) replace(nodeID string, sess *Session) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.sessions[nodeID]
	r.sessions[nodeID] = sess
	return old
}

// removeIf removes sess only when it is still the node's current session,
// reporting whether it did. A replaced session must not overwrite the
// status written by its successor.
func (r *registry) removeIf(nodeID string, sess *Session) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[nodeID] != sess {
		return false
	}
	delete(r.sessions, nodeID)
	return true
}

// snapshot returns all current sessions.
func (r *registry) snapshot() []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	sessions := make([]*Session, 0, len(r.sessions))
	for _, sess := range r.sessions {
		sessions = append(sessions, sess)
	}
	return sessions
}

// closeAll closes every current session.
func (r *registry) closeAll() {
	for _, sess := range r.snapshot() {
		sess.close()
	}
}
