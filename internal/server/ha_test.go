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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestStandbyRejectsSQLiteBeforeListen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	s := &Server{opts: Options{Standby: true, Listen: addr}}
	err = s.Start()
	require.EqualError(t, err, "主备需要外部 PostgreSQL")

	ln, err = net.Listen("tcp", addr)
	require.NoError(t, err)
	ln.Close()
}

func TestStandbyGuardsBothAgentListeners(t *testing.T) {
	o := testOptions(t)
	o.Standby = true
	// Exercise the handlers without starting a lease loop. Switch the term
	// explicitly so that both listeners see the same transitions.
	s, err := New(t.Context(), o)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	for name, handler := range map[string]http.Handler{"management": s.handler, "agent": s.agentHandler} {
		t.Run(name, func(t *testing.T) {
			check := func(method, path string, want int) {
				t.Helper()
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
				require.Equal(t, want, rec.Code, "%s %s", method, path)
			}
			s.setLeader(false)
			check(http.MethodGet, "/health", http.StatusOK)
			check(http.MethodPost, "/api/v1/agent/join", http.StatusServiceUnavailable)
			check(http.MethodGet, wire.WSPath, http.StatusServiceUnavailable)
			s.setLeader(true)
			check(http.MethodGet, wire.WSPath, http.StatusUnauthorized) // needs a client certificate
			s.setLeader(false)
			check(http.MethodGet, wire.WSPath, http.StatusServiceUnavailable)
		})
	}
}

func TestAgentSessionEndsOnLeadershipLoss(t *testing.T) {
	o := testOptions(t)
	o.Standby = true
	s, err := New(t.Context(), o)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	s.setLeader(true)
	ts := httptest.NewUnstartedServer(s.agentHandler)
	ts.TLS = s.agentTLSCfg.Clone()
	ts.StartTLS()
	t.Cleanup(ts.Close)
	node := testNode(t, s)
	session, err := wire.Dial(t.Context(), ts.URL, node.tlsCfg, testAgentVersion)
	require.NoError(t, err)
	t.Cleanup(func() { session.Close() })
	requireNodeStatus(t, s, node.nodeID, store.StatusOnline)

	s.setLeader(false)
	s.setLeader(true) // fast re-election must not revive the previous connection
	select {
	case <-session.CloseChan():
	case <-time.After(2 * time.Second):
		t.Fatal("agent still connected on the previous lease")
	}
	require.Eventually(t, func() bool {
		_, connected := s.sessions.get(node.nodeID)
		return !connected
	}, time.Second, 10*time.Millisecond)
	// A demoted session must not mark the new leader's node offline.
	n, err := s.store.GetNode(t.Context(), node.nodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusOnline, n.Status)
}
