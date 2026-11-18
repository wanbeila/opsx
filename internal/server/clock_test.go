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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// lockedBuffer is a concurrency-safe log sink: the server writes logs
// from session goroutines while the test reads them.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestJoinClockSkewWarns(t *testing.T) {
	var logs lockedBuffer
	o := testOptions(t)
	o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	srv := startTestServer(t, o)
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	// Join succeeds even though the agent's clock is skewed: the warning
	// must not reject the node.
	_, err := ta.control.Hello(ctx, &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOnline)

	// The first heartbeat after join carries the skewed agent clock.
	_, err = ta.control.Heartbeat(ctx, &agentv1.HeartbeatRequest{
		AgentTime: timestamppb.New(time.Now().Add(3 * time.Second)),
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return strings.Contains(logs.String(), "clock skew")
	}, 2*time.Second, 10*time.Millisecond, "expected a clock skew warning in the server log")
	out := logs.String()
	require.Contains(t, out, "WARN")
	require.Contains(t, out, ta.nodeID)

	// The skew is still recorded for the UI/API.
	n, err := srv.store.GetNode(ctx, ta.nodeID)
	require.NoError(t, err)
	require.InDelta(t, float64(3*time.Second), float64(n.ClockSkew), float64(time.Second))
}

func TestJoinSmallClockSkewDoesNotWarn(t *testing.T) {
	var logs lockedBuffer
	o := testOptions(t)
	o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	srv := startTestServer(t, o)
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	_, err := ta.control.Hello(ctx, &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	_, err = ta.control.Heartbeat(ctx, &agentv1.HeartbeatRequest{
		AgentTime: timestamppb.New(time.Now().Add(500 * time.Millisecond)),
	})
	require.NoError(t, err)

	require.NotContains(t, logs.String(), "clock skew")
}
