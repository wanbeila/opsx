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
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// testJournalSec is a fixed journald wall clock (2023-11-14T22:13:20Z)
// in seconds; all fake timestamps derive from it so usec→ms expectations
// cannot drift from the input.
const testJournalSec int64 = 1700000000

// fakeTailLogsStream implements agentv1.AgentService_TailLogsServer,
// recording every sent line. The embedded grpc.ServerStream is never
// exercised: TailLogs only uses Send and Context.
type fakeTailLogsStream struct {
	grpc.ServerStream
	ctx context.Context

	mu    sync.Mutex
	lines []*agentv1.LogLine
}

func (s *fakeTailLogsStream) Context() context.Context { return s.ctx }

func (s *fakeTailLogsStream) Send(line *agentv1.LogLine) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
	return nil
}

func (s *fakeTailLogsStream) snapshot() []*agentv1.LogLine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*agentv1.LogLine(nil), s.lines...)
}

// TestTailLogsJournald feeds fake journalctl JSON output and checks the
// timestamp conversion (usec→ms), MESSAGE decoding (string and byte
// array), PRIORITY→stream mapping and the journalctl argument list.
func TestTailLogsJournald(t *testing.T) {
	baseUsec := testJournalSec * 1000000
	out := strings.Join([]string{
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"hello","PRIORITY":"6"}`, baseUsec),
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"boom","PRIORITY":"3"}`, baseUsec+1000000),
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":[104,105],"PRIORITY":"4"}`, baseUsec+2000000),
		`{"MESSAGE":"no-timestamp-no-priority"}`,
		`not-json`,
	}, "\n") + "\n"

	var gotArgs []string
	orig := journalctlFn
	journalctlFn = func(_ context.Context, args ...string) (io.ReadCloser, error) {
		gotArgs = slices.Clone(args)
		return io.NopCloser(strings.NewReader(out)), nil
	}
	t.Cleanup(func() { journalctlFn = orig })

	stream := &fakeTailLogsStream{ctx: context.Background()}
	req := &agentv1.LogRequest{Source: "journald", Unit: "opsx-demo", TailLines: 50}
	if err := TailLogs(req, stream); err != nil {
		t.Fatalf("TailLogs: %v", err)
	}
	if want := []string{"-u", "opsx-demo", "-n", "50", "-o", "json"}; !slices.Equal(gotArgs, want) {
		t.Errorf("journalctl args = %q, want %q", gotArgs, want)
	}

	lines := stream.snapshot()
	if len(lines) != 4 {
		t.Fatalf("sent %d lines, want 4 (the non-JSON line must be skipped): %+v", len(lines), lines)
	}
	want := []struct {
		ts      int64
		stream  string
		message string
	}{
		{testJournalSec * 1000, "stdout", "hello"},
		{(testJournalSec + 1) * 1000, "stderr", "boom"},
		{(testJournalSec + 2) * 1000, "stdout", "hi"},
		{0, "stdout", "no-timestamp-no-priority"},
	}
	for i, w := range want {
		got := lines[i]
		if got.GetTimestamp() != w.ts || got.GetStream() != w.stream || got.GetMessage() != w.message {
			t.Errorf("line[%d] = {ts:%d stream:%q message:%q}, want {ts:%d stream:%q message:%q}",
				i, got.GetTimestamp(), got.GetStream(), got.GetMessage(), w.ts, w.stream, w.message)
		}
	}

	// TailLines unset falls back to the default of 100.
	stream = &fakeTailLogsStream{ctx: context.Background()}
	if err := TailLogs(&agentv1.LogRequest{Source: "journald", Unit: "opsx-demo"}, stream); err != nil {
		t.Fatalf("TailLogs (default tail): %v", err)
	}
	if want := []string{"-u", "opsx-demo", "-n", "100", "-o", "json"}; !slices.Equal(gotArgs, want) {
		t.Errorf("journalctl args (default tail) = %q, want %q", gotArgs, want)
	}
}

// TestTailLogsContainer feeds fake docker logs output and checks that
// plain lines become stdout LogLines and that follow adds -f before
// the container name.
func TestTailLogsContainer(t *testing.T) {
	var gotArgs []string
	orig := dockerLogsFn
	dockerLogsFn = func(_ context.Context, args ...string) (io.ReadCloser, error) {
		gotArgs = slices.Clone(args)
		return io.NopCloser(strings.NewReader("first\nsecond\n")), nil
	}
	t.Cleanup(func() { dockerLogsFn = orig })

	stream := &fakeTailLogsStream{ctx: context.Background()}
	req := &agentv1.LogRequest{Source: "container", Container: "web", TailLines: 20}
	before := time.Now().UnixMilli()
	if err := TailLogs(req, stream); err != nil {
		t.Fatalf("TailLogs: %v", err)
	}
	after := time.Now().UnixMilli()
	if want := []string{"logs", "--tail", "20", "web"}; !slices.Equal(gotArgs, want) {
		t.Errorf("docker args = %q, want %q", gotArgs, want)
	}
	lines := stream.snapshot()
	if len(lines) != 2 {
		t.Fatalf("sent %d lines, want 2", len(lines))
	}
	for i, msg := range []string{"first", "second"} {
		got := lines[i]
		if got.GetStream() != "stdout" || got.GetMessage() != msg {
			t.Errorf("line[%d] = {stream:%q message:%q}, want {stdout %q}", i, got.GetStream(), got.GetMessage(), msg)
		}
		if got.GetTimestamp() < before || got.GetTimestamp() > after {
			t.Errorf("line[%d].timestamp = %d, want within [%d, %d]", i, got.GetTimestamp(), before, after)
		}
	}

	// follow=true inserts -f before the container name.
	stream = &fakeTailLogsStream{ctx: context.Background()}
	req.Follow = true
	if err := TailLogs(req, stream); err != nil {
		t.Fatalf("TailLogs (follow): %v", err)
	}
	if want := []string{"logs", "--tail", "20", "-f", "web"}; !slices.Equal(gotArgs, want) {
		t.Errorf("docker args (follow) = %q, want %q", gotArgs, want)
	}
}

// TestTailLogsRejectsNonOpsxUnit checks the InvalidArgument guards:
// journald units without the opsx- prefix, unknown sources and invalid
// container names.
func TestTailLogsRejectsNonOpsxUnit(t *testing.T) {
	cases := []struct {
		name string
		req  *agentv1.LogRequest
	}{
		{"foreign unit", &agentv1.LogRequest{Source: "journald", Unit: "nginx.service"}},
		{"empty unit", &agentv1.LogRequest{Source: "journald"}},
		{"unknown source", &agentv1.LogRequest{Source: "file", Unit: "opsx-demo"}},
		{"empty source", &agentv1.LogRequest{Unit: "opsx-demo"}},
		{"missing container", &agentv1.LogRequest{Source: "container"}},
		{"flag-like container", &agentv1.LogRequest{Source: "container", Container: "--help"}},
		{"nil request", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := TailLogs(tc.req, &fakeTailLogsStream{ctx: context.Background()})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("TailLogs error = %v (code %s), want InvalidArgument", err, status.Code(err))
			}
		})
	}
}

// TestTailLogsNoFollow verifies that with follow=false the history is
// sent and TailLogs returns nil on its own (no -f, no waiting).
func TestTailLogsNoFollow(t *testing.T) {
	out := fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"one"}`, testJournalSec*1000000) + "\n" +
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"two"}`, (testJournalSec+1)*1000000) + "\n"
	var gotArgs []string
	orig := journalctlFn
	journalctlFn = func(_ context.Context, args ...string) (io.ReadCloser, error) {
		gotArgs = slices.Clone(args)
		return io.NopCloser(strings.NewReader(out)), nil
	}
	t.Cleanup(func() { journalctlFn = orig })

	stream := &fakeTailLogsStream{ctx: context.Background()}
	req := &agentv1.LogRequest{Source: "journald", Unit: "opsx-demo", Follow: false}
	done := make(chan error, 1)
	go func() { done <- TailLogs(req, stream) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TailLogs: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TailLogs did not return after the history was exhausted")
	}
	if slices.Contains(gotArgs, "-f") {
		t.Errorf("journalctl args %q must not contain -f when follow=false", gotArgs)
	}
	lines := stream.snapshot()
	if len(lines) != 2 || lines[0].GetMessage() != "one" || lines[1].GetMessage() != "two" {
		t.Errorf("sent lines = %+v, want messages one and two", lines)
	}
}

// TestTailLogsCancelKillsProcess runs a real child process (helper
// process pattern) through startLogCmd and verifies that cancelling
// the stream context kills it and makes TailLogs return promptly.
func TestTailLogsCancelKillsProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	orig := dockerLogsFn
	dockerLogsFn = func(ctx context.Context, _ ...string) (io.ReadCloser, error) {
		return startLogCmd(ctx, exe, "-test.run=TestTailLogsHelperProcess", "--", "sleep")
	}
	t.Cleanup(func() { dockerLogsFn = orig })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &fakeTailLogsStream{ctx: ctx}
	req := &agentv1.LogRequest{Source: "container", Container: "web", Follow: true}

	done := make(chan error, 1)
	go func() { done <- TailLogs(req, stream) }()

	// Wait for the helper's first line so the child is known to run.
	deadline := time.Now().Add(5 * time.Second)
	for len(stream.snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("helper process did not produce output within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("TailLogs error = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TailLogs did not return within 5s after cancel (child process not killed?)")
	}
}

// TestTailLogsTruncatesLongLine checks that lines longer than 64KiB
// are truncated (both newline-terminated and final unterminated ones)
// while subsequent lines stay intact.
func TestTailLogsTruncatesLongLine(t *testing.T) {
	long := strings.Repeat("a", 100*1024)
	out := long + "\nshort\n" + strings.Repeat("b", 70*1024) // last line has no newline
	orig := dockerLogsFn
	dockerLogsFn = func(_ context.Context, _ ...string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(out)), nil
	}
	t.Cleanup(func() { dockerLogsFn = orig })

	stream := &fakeTailLogsStream{ctx: context.Background()}
	req := &agentv1.LogRequest{Source: "container", Container: "web"}
	if err := TailLogs(req, stream); err != nil {
		t.Fatalf("TailLogs: %v", err)
	}
	lines := stream.snapshot()
	if len(lines) != 3 {
		t.Fatalf("sent %d lines, want 3", len(lines))
	}
	if msg := lines[0].GetMessage(); len(msg) != maxLogLineBytes || strings.Trim(msg, "a") != "" {
		t.Errorf("line[0] length = %d, want %d bytes of 'a'", len(msg), maxLogLineBytes)
	}
	if lines[1].GetMessage() != "short" {
		t.Errorf("line[1] = %q, want \"short\"", lines[1].GetMessage())
	}
	if msg := lines[2].GetMessage(); len(msg) != maxLogLineBytes || strings.Trim(msg, "b") != "" {
		t.Errorf("line[2] length = %d, want %d bytes of 'b'", len(msg), maxLogLineBytes)
	}
}

// TestTailLogsHelperProcess is not a real test: the cancel test
// re-executes the test binary with -test.run=TestTailLogsHelperProcess
// and GO_WANT_HELPER_PROCESS=1 to get a portable long-running child.
// Both the env gate and the "--" marker are required so a normal test
// run (which inherits the env while the cancel test executes) never
// enters the helper branch.
func TestTailLogsHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	args := os.Args
	sep := -1
	for i, arg := range args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		return
	}
	args = args[sep+1:]
	if args[0] != "sleep" {
		fmt.Fprintf(os.Stderr, "helper: unknown mode %q\n", args[0])
		os.Exit(2)
	}
	fmt.Println("helper-started")
	time.Sleep(30 * time.Second)
	os.Exit(0)
}
