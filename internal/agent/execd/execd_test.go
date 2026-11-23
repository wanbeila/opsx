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
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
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

// injectedListener is a caller-supplied listener. Serve must Accept on
// this value and must not replace it with one whose permissions are wider.
type injectedListener struct {
	net.Listener
	addr     net.Addr
	accepted chan struct{}
	once     sync.Once
}

func (l *injectedListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepted) })
	return l.Listener.Accept()
}

func (l *injectedListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return l.Listener.Addr()
}

type pathAddr struct{ path string }

func (a pathAddr) Network() string { return "unix" }
func (a pathAddr) String() string  { return a.path }

// chanListener yields connections pushed by the test, then blocks until Close.
type chanListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn, 1), closed: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return pathAddr{path: "injected"} }

// serveOne runs Serve on a single piped connection. The denial or result
// is what Serve writes back on that connection. Serve itself keeps
// listening until ctx is cancelled.
func serveOne(t *testing.T, reg *task.Registry, spec *agentv1.TaskSpec) error {
	t.Helper()
	return serveOnePath(t, reg, spec, "")
}

func serveOnePath(t *testing.T, reg *task.Registry, spec *agentv1.TaskSpec, policyPath string) error {
	t.Helper()
	client, server := net.Pipe()
	ln := newChanListener()
	ln.ch <- server
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(ctx, ln, reg, policyPath)
	}()
	defer func() {
		cancel()
		_ = ln.Close()
		_ = client.Close()
		_ = server.Close()
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
			t.Error("Serve did not return after cancel")
		}
	}()
	if err := Dispatch(context.Background(), client, spec); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	return readStepOutcome(client)
}

// readStepOutcome reads Serve's reply. A policy denial comes back as the
// existing ErrPolicyDenied so the caller can use errors.Is.
func readStepOutcome(conn net.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		payload, err := readFrame(ctx, conn)
		if err != nil {
			return err
		}
		if len(payload) == 0 {
			return errors.New("execd: empty result")
		}
		switch payload[0] {
		case frameLog:
			continue
		case frameResult:
			return nil
		case frameError:
			text := string(payload[1:])
			if strings.Contains(text, "policy denied") {
				return fmt.Errorf("%w: %s", task.ErrPolicyDenied, text)
			}
			return errors.New(text)
		default:
			return errors.New("execd: unknown result frame")
		}
	}
}

func TestExecChecksPolicyAgain(t *testing.T) {
	mod := &countingModule{name: "demo.mod"}
	spec := demoSpec(mod.Name())

	denied := task.NewRegistry("manage", []string{"other.mod"}, nil, "")
	denied.Register(mod)
	err := serveOne(t, denied, spec)
	if err == nil || !errors.Is(err, task.ErrPolicyDenied) {
		t.Fatalf("denied err = %v, want policy denied", err)
	}
	if calls := mod.calls.Load(); calls != 0 {
		t.Fatalf("execute count when denied = %d, want 0", calls)
	}

	allowed := task.NewRegistry("manage", []string{"demo.mod"}, nil, "")
	allowed.Register(mod)
	if err := serveOne(t, allowed, spec); err != nil {
		t.Fatalf("allowed err = %v", err)
	}
	if calls := mod.calls.Load(); calls != 1 {
		t.Fatalf("execute count when allowed = %d, want 1", calls)
	}
}

func TestExecSocketPerm(t *testing.T) {
	if runtime.GOOS != "windows" {
		testExecSocketUnixMode(t)
		return
	}
	testExecSocketInjected(t)
}

func testExecSocketInjected(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "listener-marker")
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	before, err := os.Stat(marker)
	if err != nil {
		t.Fatalf("stat marker: %v", err)
	}

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	inner := newChanListener()
	inner.ch <- server
	ln := &injectedListener{
		Listener: inner,
		addr:     pathAddr{path: marker},
		accepted: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(ctx, ln, task.NewRegistry("monitor", nil, nil, ""), "")
	}()

	select {
	case <-ln.accepted:
	case err := <-errCh:
		t.Fatalf("Serve returned before using the injected listener: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not accept on the injected listener")
	}

	after, err := os.Stat(marker)
	if err != nil {
		t.Fatalf("stat marker after Serve: %v", err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("Serve changed listener permissions from %o to %o", before.Mode().Perm(), after.Mode().Perm())
	}
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if string(got) != "x" {
		t.Fatalf("Serve replaced the injected listener path, contents %q", got)
	}
	cancel()
	_ = ln.Close()
}

func testExecSocketUnixMode(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "exec.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	err = Serve(context.Background(), ln, task.NewRegistry("manage", nil, nil, ""), "")
	if err == nil || !strings.Contains(err.Error(), "执行套接字权限过宽") {
		t.Fatalf("Serve err = %v, want 执行套接字权限过宽", err)
	}

	okPath := filepath.Join(dir, "ok.sock")
	okLn, err := net.Listen("unix", okPath)
	if err != nil {
		t.Fatalf("listen 0600: %v", err)
	}
	t.Cleanup(func() { _ = okLn.Close() })
	if err := os.Chmod(okPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err = Serve(ctx, okLn, task.NewRegistry("manage", nil, nil, ""), "")
	if err != nil && strings.Contains(err.Error(), "执行套接字权限过宽") {
		t.Fatalf("0600 socket rejected: %v", err)
	}
}

func TestReadStepResultKeepsPolicyDenial(t *testing.T) {
	denied := task.NewRegistry("manage", []string{"other.mod"}, nil, "")
	text := denied.CheckPolicy("demo.mod", []byte(`{}`)).Error()
	err := readFrameError(t, text)
	if !errors.Is(err, task.ErrPolicyDenied) {
		t.Fatalf("ReadStepResult err = %v, want policy denied", err)
	}

	other := readFrameError(t, "exec failed")
	if errors.Is(other, task.ErrPolicyDenied) {
		t.Fatalf("unrelated error identified as policy denied: %v", other)
	}
	if other == nil || other.Error() != "exec failed" {
		t.Fatalf("unrelated err = %v, want exec failed", other)
	}
}

func readFrameError(t *testing.T, text string) error {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = writeTyped(ctx, server, frameError, []byte(text))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := ReadStepResult(ctx, client, nil)
	return err
}

func TestAbsentPolicyDoesNotDenyHealthWait(t *testing.T) {
	mod := &countingModule{name: "health.wait"}
	reg := task.NewRegistry("monitor", nil, nil, "")
	reg.Register(mod)
	missing := filepath.Join(t.TempDir(), "policy.yaml")
	spec := demoSpec(mod.Name())
	err := serveOnePath(t, reg, spec, LoadedPolicyPath(missing))
	if err != nil {
		t.Fatalf("absent policy denied health.wait: %v", err)
	}
	if calls := mod.calls.Load(); calls != 1 {
		t.Fatalf("health.wait calls = %d, want 1", calls)
	}

	present := filepath.Join(t.TempDir(), "loaded.yaml")
	if err := os.WriteFile(present, []byte("mode: monitor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := LoadedPolicyPath(present)
	if loaded != present {
		t.Fatalf("loaded path = %q, want the file that was present", loaded)
	}
	if err := os.Remove(present); err != nil {
		t.Fatal(err)
	}
	removed := &countingModule{name: "health.wait"}
	regRemoved := task.NewRegistry("monitor", nil, nil, "")
	regRemoved.Register(removed)
	err = serveOnePath(t, regRemoved, spec, loaded)
	if err == nil || !errors.Is(err, task.ErrPolicyDenied) {
		t.Fatalf("removed loaded policy err = %v, want policy denied", err)
	}
	if calls := removed.calls.Load(); calls != 0 {
		t.Fatalf("calls after a loaded file disappeared = %d, want 0", calls)
	}
}
