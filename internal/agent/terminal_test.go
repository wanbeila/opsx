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
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
	"github.com/suaniao-tech/opsx/internal/terminal"
)

// TestTerminalMessageFields checks that a terminal stream message survives
// a protobuf round trip. Dropping session_id, data, or close (and, on the
// output, timestamp_ms or closed) would make the web terminal unable to
// name a session or finish it.
func TestTerminalMessageFields(t *testing.T) {
	in := &agentv1.TerminalInput{
		SessionId: "sess-1",
		Data:      []byte("echo hi"),
		Close:     true,
	}
	raw, err := proto.Marshal(in)
	require.NoError(t, err)
	var gotIn agentv1.TerminalInput
	require.NoError(t, proto.Unmarshal(raw, &gotIn))
	require.Equal(t, "sess-1", gotIn.GetSessionId())
	require.Equal(t, []byte("echo hi"), gotIn.GetData())
	require.True(t, gotIn.GetClose())

	out := &agentv1.TerminalOutput{
		SessionId:   "sess-1",
		Data:        []byte("hi\n"),
		TimestampMs: 1_700_000_000_000,
		Closed:      true,
	}
	raw, err = proto.Marshal(out)
	require.NoError(t, err)
	var gotOut agentv1.TerminalOutput
	require.NoError(t, proto.Unmarshal(raw, &gotOut))
	require.Equal(t, "sess-1", gotOut.GetSessionId())
	require.Equal(t, []byte("hi\n"), gotOut.GetData())
	require.Equal(t, int64(1_700_000_000_000), gotOut.GetTimestampMs())
	require.True(t, gotOut.GetClosed())
}

// TestTerminalDisabledOpensNothing refuses a terminal when the local
// policy has terminal off (including a missing field, which decodes as
// false). The stand-in PTY constructor must not run, and the refusal is
// the policy-denial reason.
func TestTerminalDisabledOpensNothing(t *testing.T) {
	policies := []Policy{{Terminal: false}, {}}
	for _, policy := range policies {
		var opened int
		var denials []*agentv1.PolicyDenial
		svc := &agentService{
			Service: &task.Service{},
			policy:  policy,
			openPTY: func() (io.ReadWriteCloser, error) {
				opened++
				return nil, io.ErrClosedPipe
			},
			deny: func(d *agentv1.PolicyDenial) {
				denials = append(denials, d)
			},
		}
		err := svc.OpenTerminal(&scriptTerminalStream{
			ctx: context.Background(),
			inputs: []*agentv1.TerminalInput{{
				SessionId: "sess-disabled",
				Data:      []byte("id"),
			}},
		})
		require.ErrorContains(t, err, "终端已关闭")
		require.Zero(t, opened)
		require.NotEmpty(t, denials)
		require.Equal(t, "终端已关闭", denials[0].GetReason())
	}
}

// TestTerminalEchoesWhenEnabled writes bytes into an enabled terminal and
// reads those same bytes back from the injected pipe stand-in.
func TestTerminalEchoesWhenEnabled(t *testing.T) {
	pty := newEchoPTY()
	var opened int
	stream := &scriptTerminalStream{
		ctx: context.Background(),
		inputs: []*agentv1.TerminalInput{
			{SessionId: "sess-echo", Data: []byte("ping")},
			{SessionId: "sess-echo", Close: true},
		},
	}
	svc := &agentService{
		Service: &task.Service{},
		policy:  Policy{Terminal: true},
		openPTY: func() (io.ReadWriteCloser, error) {
			opened++
			return pty, nil
		},
	}
	err := svc.OpenTerminal(stream)
	require.NoError(t, err)
	require.Equal(t, 1, opened)

	var got []byte
	for _, out := range stream.outputs() {
		got = append(got, out.GetData()...)
	}
	require.Equal(t, []byte("ping"), got)
}

// TestTerminalResizeDoesNotWriteToPTY applies a resize frame to the PTY
// and leaves those bytes out of the shell input.
func TestTerminalResizeDoesNotWriteToPTY(t *testing.T) {
	pty := &recordingPTY{echoPTY: newEchoPTY()}
	stream := &scriptTerminalStream{
		ctx: context.Background(),
		inputs: []*agentv1.TerminalInput{
			{SessionId: "sess-size", Data: terminal.EncodeResize(120, 40)},
			{SessionId: "sess-size", Data: []byte("x")},
			{SessionId: "sess-size", Close: true},
		},
	}
	svc := &agentService{
		Service: &task.Service{},
		policy:  Policy{Terminal: true},
		openPTY: func() (io.ReadWriteCloser, error) { return pty, nil },
	}
	require.NoError(t, svc.OpenTerminal(stream))
	require.Equal(t, uint16(120), pty.cols)
	require.Equal(t, uint16(40), pty.rows)
	require.Equal(t, []byte("x"), pty.written)
}

type recordingPTY struct {
	*echoPTY
	written []byte
	cols    uint16
	rows    uint16
}

func (p *recordingPTY) Write(b []byte) (int, error) {
	p.written = append(p.written, b...)
	return p.echoPTY.Write(b)
}

func (p *recordingPTY) Resize(cols, rows uint16) error {
	p.cols = cols
	p.rows = rows
	return nil
}

// TestTerminalReadyBeforePTYRead requires one empty output after the PTY
// opens and before the stand-in is read. The control plane waits for that
// frame before it records a successful open.
func TestTerminalReadyBeforePTYRead(t *testing.T) {
	var ready atomic.Bool
	var readBeforeReady atomic.Bool
	pty := &readHookPTY{
		ReadWriteCloser: newEchoPTY(),
		beforeRead: func() {
			if !ready.Load() {
				readBeforeReady.Store(true)
			}
		},
	}
	base := &scriptTerminalStream{
		ctx: context.Background(),
		inputs: []*agentv1.TerminalInput{
			{SessionId: "sess-ready", Data: []byte("ping")},
			{SessionId: "sess-ready", Close: true},
		},
	}
	stream := &readyMarkStream{
		scriptTerminalStream: base,
		mark: func(out *agentv1.TerminalOutput) {
			if len(out.GetData()) == 0 && !out.GetClosed() {
				ready.Store(true)
			}
		},
	}
	svc := &agentService{
		Service: &task.Service{},
		policy:  Policy{Terminal: true},
		openPTY: func() (io.ReadWriteCloser, error) {
			return pty, nil
		},
	}
	require.NoError(t, svc.OpenTerminal(stream))
	require.False(t, readBeforeReady.Load(), "PTY was read before the empty ready output")
	outs := base.outputs()
	require.NotEmpty(t, outs)
	require.Empty(t, outs[0].GetData())
	require.False(t, outs[0].GetClosed())
}

// readHookPTY wraps a stand-in and runs beforeRead on every Read.
type readHookPTY struct {
	io.ReadWriteCloser
	beforeRead func()
}

func (p *readHookPTY) Read(b []byte) (int, error) {
	if p.beforeRead != nil {
		p.beforeRead()
	}
	return p.ReadWriteCloser.Read(b)
}

// readyMarkStream observes each output before the script records it.
type readyMarkStream struct {
	*scriptTerminalStream
	mark func(*agentv1.TerminalOutput)
}

func (s *readyMarkStream) Send(out *agentv1.TerminalOutput) error {
	if s.mark != nil {
		s.mark(out)
	}
	return s.scriptTerminalStream.Send(out)
}

// echoPTY is a pipe stand-in: bytes written to it are read back unchanged.
// It is not a Windows console.
type echoPTY struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newEchoPTY() *echoPTY {
	r, w := io.Pipe()
	return &echoPTY{r: r, w: w}
}

func (p *echoPTY) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *echoPTY) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *echoPTY) Close() error {
	errW := p.w.Close()
	errR := p.r.Close()
	if errW != nil {
		return errW
	}
	return errR
}

// scriptTerminalStream is a bidi stream with a fixed input list.
type scriptTerminalStream struct {
	ctx    context.Context
	inputs []*agentv1.TerminalInput
	mu     sync.Mutex
	i      int
	sent   []*agentv1.TerminalOutput
}

func (s *scriptTerminalStream) Context() context.Context { return s.ctx }

func (s *scriptTerminalStream) Recv() (*agentv1.TerminalInput, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.i >= len(s.inputs) {
		return nil, io.EOF
	}
	in := s.inputs[s.i]
	s.i++
	return in, nil
}

func (s *scriptTerminalStream) Send(out *agentv1.TerminalOutput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cloned, _ := proto.Clone(out).(*agentv1.TerminalOutput)
	s.sent = append(s.sent, cloned)
	return nil
}

func (s *scriptTerminalStream) outputs() []*agentv1.TerminalOutput {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*agentv1.TerminalOutput, len(s.sent))
	copy(out, s.sent)
	return out
}

func (s *scriptTerminalStream) SetHeader(metadata.MD) error  { return nil }
func (s *scriptTerminalStream) SendHeader(metadata.MD) error { return nil }
func (s *scriptTerminalStream) SetTrailer(metadata.MD)       {}
func (s *scriptTerminalStream) SendMsg(any) error            { return nil }
func (s *scriptTerminalStream) RecvMsg(any) error            { return io.EOF }
