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

package agent

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/relay"
)

func TestServerDialUsesPreferredOrder(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	primary := "https://primary.example"
	secondary := "https://secondary.example"
	var tried []string
	r := &runner{
		opts: Options{Config: Config{Servers: []string{primary, secondary}}},
		log:  slog.New(slog.DiscardHandler),
		now:  func() time.Time { return now },
		serverDial: func(_ context.Context, server string) (*yamux.Session, error) {
			tried = append(tried, server)
			return nil, errors.New("refused")
		},
		activeServer:  1,
		lastPreferred: now.Add(-relay.PreferredRelayInterval - time.Second),
	}

	_, ok := r.dialAny(context.Background())
	require.False(t, ok)
	require.NotEmpty(t, tried)
	require.Equal(t, primary, tried[0])

	// Inside the preferred interval the active address stays first.
	// Today's fixed server list would still start at the first address.
	tried = nil
	r.activeServer = 1
	r.lastPreferred = now.Add(-time.Second)
	_, ok = r.dialAny(context.Background())
	require.False(t, ok)
	require.Equal(t, secondary, tried[0])
}

func TestPreferredRetryDoesNotDropSession(t *testing.T) {
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	closes := 0
	counted := &countConn{Conn: left, n: &closes}
	errCh := make(chan error, 1)
	go func() {
		srv, err := yamux.Server(right, nil)
		if err != nil {
			errCh <- err
			return
		}
		errCh <- nil
		<-srv.CloseChan()
	}()

	sess, err := yamux.Client(counted, nil)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	t.Cleanup(func() { _ = sess.Close() })

	now := time.Unix(1_700_000_000, 0)
	r := &runner{
		opts: Options{Config: Config{Servers: []string{
			"https://primary.example",
			"https://secondary.example",
		}}},
		log:           slog.New(slog.DiscardHandler),
		now:           func() time.Time { return now },
		activeServer:  1,
		lastPreferred: now.Add(-relay.PreferredRelayInterval - time.Second),
		session:       sess,
		serverDial: func(context.Context, string) (*yamux.Session, error) {
			return nil, errors.New("should not dial over an open session")
		},
	}

	// Advance the clock and ask for the next dial. The preferred-address
	// judgment runs, and the session that is already open stays open.
	r.now = func() time.Time { return now.Add(relay.PreferredRelayInterval) }
	_, ok := r.dialAny(context.Background())
	require.True(t, ok)
	require.Equal(t, 0, closes)
	require.False(t, sess.IsClosed())
}

type countConn struct {
	net.Conn
	n *int
}

func (c *countConn) Close() error {
	*c.n++
	return c.Conn.Close()
}
