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

package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// helperCommand builds a command that re-executes this test binary as
// TestHelperProcess (classic helper-process pattern), so exec.command
// tests run on both Windows and Linux without external commands.
func helperCommand(t *testing.T, mode string, extra ...string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return append([]string{exe, "-test.run=TestHelperProcess", "--", mode}, extra...)
}

// execCommandArgs marshals exec.command args, always enabling helper
// mode in the child environment. Extra keys (workdir, env) override.
func execCommandArgs(t *testing.T, command []string, extra map[string]any) json.RawMessage {
	t.Helper()
	a := map[string]any{
		"command": command,
		"env":     map[string]string{"GO_WANT_HELPER_PROCESS": "1"},
	}
	for k, v := range extra {
		a[k] = v
	}
	return mustArgs(t, a)
}

func TestExecCommandStreamsOutput(t *testing.T) {
	m := NewExecCommand()
	if m.Name() != "exec.command" {
		t.Errorf("Name = %q, want exec.command", m.Name())
	}
	if m.DefaultTimeout() != 5*time.Minute {
		t.Errorf("DefaultTimeout = %v, want 5m", m.DefaultTimeout())
	}

	var mu sync.Mutex
	var lines []string
	emit := func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	}
	raw, err := m.Execute(context.Background(), execCommandArgs(t, helperCommand(t, "echo"), nil), emit)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var res struct {
		ExitCode int `json:"exit_code"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit_code = %d, want 0", res.ExitCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 3 {
		t.Fatalf("emitted %d lines %q, want 3", len(lines), lines)
	}
	for _, want := range []string{"line-one", "line-two", "err-line"} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing emitted line %q (got %q)", want, lines)
		}
	}
}

func TestExecCommandNonZeroFails(t *testing.T) {
	_, err := NewExecCommand().Execute(context.Background(), execCommandArgs(t, helperCommand(t, "exit", "3"), nil), nil)
	if err == nil {
		t.Fatal("expected error for non-zero exit")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("error %v does not wrap *exec.ExitError", err)
	}
	if exitErr.ExitCode() != 3 {
		t.Errorf("exit code = %d, want 3", exitErr.ExitCode())
	}
}

func TestExecCommandCancelKills(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	args := execCommandArgs(t, helperCommand(t, "sleep"), nil)

	done := make(chan error, 1)
	go func() {
		_, err := NewExecCommand().Execute(ctx, args, nil)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond) // let the helper start sleeping
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Execute error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Execute did not return within 1s after cancel")
	}
}

func TestExecCommandWorkdirAndEnv(t *testing.T) {
	dir := t.TempDir()
	args := execCommandArgs(t, helperCommand(t, "workdir-env"), map[string]any{
		"workdir": dir,
		"env": map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"OPSX_TEST_VAR":          "hello-opsx",
		},
	})
	var lines []string
	if _, err := NewExecCommand().Execute(context.Background(), args, func(line string) {
		lines = append(lines, line)
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(lines) != 2 {
		t.Fatalf("emitted %d lines %q, want 2", len(lines), lines)
	}
	wantDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval workdir: %v", err)
	}
	gotDir, err := filepath.EvalSymlinks(lines[0])
	if err != nil {
		t.Fatalf("eval reported workdir %q: %v", lines[0], err)
	}
	same := gotDir == wantDir
	if runtime.GOOS == "windows" {
		same = strings.EqualFold(gotDir, wantDir)
	}
	if !same {
		t.Errorf("workdir = %q, want %q", gotDir, wantDir)
	}
	if lines[1] != "hello-opsx" {
		t.Errorf("env var = %q, want hello-opsx", lines[1])
	}
}

func TestExecCommandRequiresCommand(t *testing.T) {
	if _, err := NewExecCommand().Execute(context.Background(), mustArgs(t, map[string]any{}), nil); err == nil {
		t.Fatal("empty command should fail")
	}
}

// TestHelperProcess is not a real test: the exec.command tests
// re-execute the test binary with -test.run=TestHelperProcess and
// GO_WANT_HELPER_PROCESS=1 to get a portable child process.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	args := os.Args
	for i, arg := range args {
		if arg == "--" {
			args = args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "helper: missing mode")
		os.Exit(2)
	}
	switch args[0] {
	case "echo":
		fmt.Println("line-one")
		fmt.Println("line-two")
		fmt.Fprintln(os.Stderr, "err-line")
	case "exit":
		code := 1
		if len(args) > 1 {
			code, _ = strconv.Atoi(args[1])
		}
		os.Exit(code)
	case "sleep":
		time.Sleep(30 * time.Second)
	case "workdir-env":
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println(wd)
		fmt.Println(os.Getenv("OPSX_TEST_VAR"))
	default:
		fmt.Fprintf(os.Stderr, "helper: unknown mode %q\n", args[0])
		os.Exit(2)
	}
	os.Exit(0)
}
