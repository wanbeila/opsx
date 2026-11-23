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

package execd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// countingModule records Execute calls. The network process must leave
// the count at zero: it only writes the task onto a socket.
type countingModule struct {
	name  string
	calls atomic.Int32
}

func (m *countingModule) Name() string { return m.name }

func (m *countingModule) DefaultTimeout() time.Duration { return time.Second }

func (m *countingModule) Execute(context.Context, json.RawMessage, func(string)) (json.RawMessage, error) {
	m.calls.Add(1)
	return json.RawMessage(`{"ok":true}`), nil
}

func demoSpec(mod string) *agentv1.TaskSpec {
	return &agentv1.TaskSpec{
		TaskId: "task-1",
		Steps: []*agentv1.Step{{
			Id:     "s1",
			Module: mod,
			Args:   []byte(`{}`),
		}},
	}
}

func TestNetProcessDoesNotExecute(t *testing.T) {
	mod := &countingModule{name: "demo.mod"}
	if got := mod.calls.Load(); got != 0 {
		t.Fatalf("execute count before Dispatch = %d, want 0", got)
	}

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	spec := demoSpec(mod.Name())
	bodyCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		defer server.Close()
		var hdr [4]byte
		_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(server, hdr[:]); err != nil {
			errCh <- err
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		buf := make([]byte, n)
		if _, err := io.ReadFull(server, buf); err != nil {
			errCh <- err
			return
		}
		bodyCh <- buf
	}()

	if err := Dispatch(context.Background(), client, spec); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	var got []byte
	select {
	case got = <-bodyCh:
	case err := <-errCh:
		t.Fatalf("peer read: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("Dispatch did not write a frame")
	}

	want, err := proto.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Dispatch wrote %d bytes, want the TaskSpec encoding (%d bytes)", len(got), len(want))
	}
	if calls := mod.calls.Load(); calls != 0 {
		t.Fatalf("module Execute calls = %d, want 0", calls)
	}
}

func TestMissingExecDoesNotRunLocally(t *testing.T) {
	mod := &countingModule{name: "demo.mod"}
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	if err := server.Close(); err != nil {
		t.Fatalf("close peer: %v", err)
	}

	err := Dispatch(context.Background(), client, demoSpec(mod.Name()))
	if err == nil || err.Error() != "执行进程不可用" {
		t.Fatalf("Dispatch err = %v, want 执行进程不可用", err)
	}
	if calls := mod.calls.Load(); calls != 0 {
		t.Fatalf("module Execute calls = %d, want 0", calls)
	}

	// A dial that never reaches a listener is the same failure: the
	// wrapper used by the network process must not run the module.
	_, err = Forward(mod, func(context.Context) (net.Conn, error) {
		return nil, io.ErrClosedPipe
	}).Execute(context.Background(), []byte(`{}`), nil)
	if err == nil || err.Error() != "执行进程不可用" {
		t.Fatalf("Forward dial err = %v, want 执行进程不可用", err)
	}
	if calls := mod.calls.Load(); calls != 0 {
		t.Fatalf("module Execute calls after failed dial = %d, want 0", calls)
	}
}
