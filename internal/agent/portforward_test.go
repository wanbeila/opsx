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
	"io"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

type fakePFStream struct {
	ctx  context.Context
	in   chan *agentv1.PortForwardFrame
	out  chan *agentv1.PortForwardFrame
	once sync.Once
}

func newFakePFStream(ctx context.Context) *fakePFStream {
	return &fakePFStream{
		ctx: ctx,
		in:  make(chan *agentv1.PortForwardFrame, 16),
		out: make(chan *agentv1.PortForwardFrame, 16),
	}
}

func (f *fakePFStream) Context() context.Context { return f.ctx }
func (f *fakePFStream) Recv() (*agentv1.PortForwardFrame, error) {
	frame, ok := <-f.in
	if !ok {
		return nil, io.EOF
	}
	return frame, nil
}
func (f *fakePFStream) Send(frame *agentv1.PortForwardFrame) error {
	f.out <- frame
	return nil
}
func (f *fakePFStream) closeIn() { f.once.Do(func() { close(f.in) }) }

func TestPolicyAllowsPortForwardTarget(t *testing.T) {
	off := DefaultPolicy()
	require.ErrorIs(t, off.AllowsPortForwardTarget("127.0.0.1", 5432), errPortForwardClosed)

	p := Policy{Mode: ModeMonitor, PortForward: true}
	require.NoError(t, p.AllowsPortForwardTarget("", 5432))
	require.NoError(t, p.AllowsPortForwardTarget("127.0.0.1", 5432))
	require.NoError(t, p.AllowsPortForwardTarget("localhost", 8080))
	require.NoError(t, p.AllowsPortForwardTarget("::1", 6379))
	require.Error(t, p.AllowsPortForwardTarget("10.0.0.8", 5432))
	require.Error(t, p.AllowsPortForwardTarget("127.0.0.1", 0))
	require.Error(t, p.AllowsPortForwardTarget("127.0.0.1", 70000))

	p.PortForwardAllowHosts = []string{"127.0.0.1", "10.0.0.0/24"}
	p.PortForwardAllowPorts = []int{5432, 6379}
	require.NoError(t, p.AllowsPortForwardTarget("10.0.0.8", 5432))
	require.Error(t, p.AllowsPortForwardTarget("10.0.1.8", 5432))
	require.Error(t, p.AllowsPortForwardTarget("10.0.0.8", 22))
}

func TestServePortForwardRefusesWhenPolicyOff(t *testing.T) {
	st := newFakePFStream(context.Background())
	st.in <- &agentv1.PortForwardFrame{TargetHost: "127.0.0.1", TargetPort: 5432}
	st.closeIn()

	var denied *agentv1.PolicyDenial
	err := servePortForward(DefaultPolicy(), nil, st, func(d *agentv1.PolicyDenial) {
		denied = d
	})
	require.ErrorIs(t, err, errPortForwardClosed)
	require.NotNil(t, denied)
	require.Equal(t, "port_forward", denied.GetModule())
}

func TestServePortForwardRelaysBytesBidirectionally(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()

	// Echo server on the far end of the pipe.
	go func() {
		defer serverSide.Close()
		buf := make([]byte, 1024)
		for {
			n, err := serverSide.Read(buf)
			if n > 0 {
				_, _ = serverSide.Write(append([]byte("echo:"), buf[:n]...))
			}
			if err != nil {
				return
			}
		}
	}()

	st := newFakePFStream(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- servePortForward(
			Policy{Mode: ModeMonitor, PortForward: true},
			func(_ context.Context, addr string) (net.Conn, error) {
				require.Equal(t, "127.0.0.1:5432", addr)
				return clientSide, nil
			},
			st,
			nil,
		)
	}()

	st.in <- &agentv1.PortForwardFrame{TargetHost: "127.0.0.1", TargetPort: 5432}
	ready := <-st.out
	require.True(t, ready.GetReady())

	st.in <- &agentv1.PortForwardFrame{Data: []byte("ping")}
	reply := <-st.out
	require.Equal(t, []byte("echo:ping"), reply.GetData())

	st.in <- &agentv1.PortForwardFrame{Close: true}
	st.closeIn()
	require.NoError(t, <-done)
}
