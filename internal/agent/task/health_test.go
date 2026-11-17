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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthWaitHTTPSuccess(t *testing.T) {
	m := NewHealthWait()
	if m.Name() != "health.wait" {
		t.Errorf("Name = %q, want health.wait", m.Name())
	}
	if m.DefaultTimeout() != 3*time.Minute {
		t.Errorf("DefaultTimeout = %v, want 3m", m.DefaultTimeout())
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	args := mustArgs(t, map[string]any{
		"type": "http", "url": srv.URL, "period": "10ms", "timeout": "5s",
	})
	var lines []string
	res, err := m.Execute(context.Background(), args, func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var out struct {
		Type     string `json:"type"`
		Attempts int    `json:"attempts"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if out.Type != "http" || out.Attempts != 1 {
		t.Errorf("result = %+v, want type http with 1 attempt", out)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "ready") {
		t.Errorf("emit lines = %v, want one ready line", lines)
	}
}

func TestHealthWaitHTTPTimeout(t *testing.T) {
	// A server that never becomes ready (always 503).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	args := mustArgs(t, map[string]any{
		"type": "http", "url": srv.URL,
		"period": "50ms", "timeout": "500ms", "failures": 100,
	})
	var failures int
	start := time.Now()
	_, err := NewHealthWait().Execute(context.Background(), args, func(line string) {
		if strings.Contains(line, "failed") {
			failures++
		}
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Execute succeeded, want timeout failure")
	}
	if !strings.Contains(err.Error(), "not ready within") {
		t.Errorf("error = %v, want total-timeout message", err)
	}
	if elapsed < 400*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("elapsed = %v, want ≈500ms", elapsed)
	}
	if failures < 2 {
		t.Errorf("failure emits = %d, want one per failed attempt (>=2)", failures)
	}
}

func TestHealthWaitHTTPRetriesUntilReady(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	args := mustArgs(t, map[string]any{
		"type": "http", "url": srv.URL, "period": "10ms", "timeout": "5s",
	})
	var failures int
	res, err := NewHealthWait().Execute(context.Background(), args, func(line string) {
		if strings.Contains(line, "failed") {
			failures++
		}
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var out struct {
		Type     string `json:"type"`
		Attempts int    `json:"attempts"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if out.Attempts != 3 {
		t.Errorf("attempts = %d, want 3", out.Attempts)
	}
	if failures != 2 {
		t.Errorf("failure emits = %d, want 2", failures)
	}
}

func TestHealthWaitTCP(t *testing.T) {
	t.Run("ready listener", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()

		args := mustArgs(t, map[string]any{
			"type": "tcp", "addr": ln.Addr().String(), "period": "10ms", "timeout": "5s",
		})
		res, err := NewHealthWait().Execute(context.Background(), args, nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var out struct {
			Type     string `json:"type"`
			Attempts int    `json:"attempts"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if out.Type != "tcp" || out.Attempts != 1 {
			t.Errorf("result = %+v, want type tcp with 1 attempt", out)
		}
	})

	t.Run("closed port fails", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		ln.Close()

		args := mustArgs(t, map[string]any{
			"type": "tcp", "addr": addr, "period": "10ms", "timeout": "2s", "failures": 1,
		})
		if _, err := NewHealthWait().Execute(context.Background(), args, nil); err == nil {
			t.Fatal("Execute succeeded against a closed port, want failure")
		}
	})
}

func TestHealthWaitExec(t *testing.T) {
	helper := []string{os.Args[0], "-test.run=TestHealthWaitExecHelper", "--"}

	t.Run("exit zero passes", func(t *testing.T) {
		// period doubles as the per-probe budget; leave room for process
		// startup, which can take a while on Windows.
		args := mustArgs(t, map[string]any{
			"type": "exec", "command": append(helper, "ok"), "period": "2s", "timeout": "30s",
		})
		res, err := NewHealthWait().Execute(context.Background(), args, nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var out struct {
			Type     string `json:"type"`
			Attempts int    `json:"attempts"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if out.Type != "exec" || out.Attempts != 1 {
			t.Errorf("result = %+v, want type exec with 1 attempt", out)
		}
	})

	t.Run("non-zero hits failures threshold", func(t *testing.T) {
		args := mustArgs(t, map[string]any{
			"type": "exec", "command": append(helper, "fail"),
			"period": "2s", "timeout": "30s", "failures": 2,
		})
		var failures int
		_, err := NewHealthWait().Execute(context.Background(), args, func(line string) {
			if strings.Contains(line, "failed") {
				failures++
			}
		})
		if err == nil {
			t.Fatal("Execute succeeded, want failures-threshold error")
		}
		if !strings.Contains(err.Error(), "consecutive failures") {
			t.Errorf("error = %v, want consecutive-failures message", err)
		}
		if failures != 2 {
			t.Errorf("failure emits = %d, want 2", failures)
		}
	})
}

// TestHealthWaitExecHelper is re-executed as a child process by
// TestHealthWaitExec: with "-- ok" it exits 0, with "-- fail" it exits
// 1. During a normal test run (no "--" in os.Args) it is a no-op.
func TestHealthWaitExecHelper(t *testing.T) {
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			if os.Args[i+1] == "fail" {
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
}

func TestHealthWaitSystemd(t *testing.T) {
	orig := systemdProbeFn
	defer func() { systemdProbeFn = orig }()
	var calls int32
	systemdProbeFn = func(unit string) error {
		if unit != "opsx-x.service" {
			return fmt.Errorf("unexpected unit %q", unit)
		}
		if atomic.AddInt32(&calls, 1) <= 2 {
			return errors.New("inactive")
		}
		return nil
	}

	args := mustArgs(t, map[string]any{
		"type": "systemd", "unit": "opsx-x.service",
		"period": "10ms", "timeout": "5s", "failures": 5,
	})
	res, err := NewHealthWait().Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var out struct {
		Type     string `json:"type"`
		Attempts int    `json:"attempts"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if out.Type != "systemd" || out.Attempts != 3 {
		t.Errorf("result = %+v, want type systemd with 3 attempts", out)
	}
}

func TestHealthWaitAllowedInMonitorMode(t *testing.T) {
	args := mustArgs(t, map[string]any{"type": "http", "url": "http://127.0.0.1:9"})

	r := NewRegistry("monitor", nil, nil, "")
	if err := r.CheckPolicy("health.wait", args); err != nil {
		t.Fatalf("monitor mode denied health.wait: %v", err)
	}
	for _, name := range []string{"exec.command", "file.write", "file.extract", "systemd.start"} {
		if err := r.CheckPolicy(name, args); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("monitor CheckPolicy(%s) = %v, want ErrPolicyDenied", name, err)
		}
	}

	// Modes other than monitor/manage still deny even health.wait.
	for _, mode := range []string{"", "observe"} {
		r := NewRegistry(mode, nil, nil, "")
		if err := r.CheckPolicy("health.wait", args); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("mode %q CheckPolicy(health.wait) = %v, want ErrPolicyDenied", mode, err)
		}
	}

	// The allowlist still applies to health.wait in monitor mode.
	r = NewRegistry("monitor", []string{"file.write"}, nil, "")
	if err := r.CheckPolicy("health.wait", args); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("allowlist-excluded health.wait = %v, want ErrPolicyDenied", err)
	}
}

func TestHealthWaitInvalidArgs(t *testing.T) {
	cases := []struct {
		name string
		args json.RawMessage
	}{
		{"malformed json", json.RawMessage(`{`)},
		{"missing type", mustArgs(t, map[string]any{})},
		{"unknown type", mustArgs(t, map[string]any{"type": "grpc"})},
		{"http without url", mustArgs(t, map[string]any{"type": "http"})},
		{"tcp without addr", mustArgs(t, map[string]any{"type": "tcp"})},
		{"exec without command", mustArgs(t, map[string]any{"type": "exec"})},
		{"systemd without unit", mustArgs(t, map[string]any{"type": "systemd"})},
		{"bad period", mustArgs(t, map[string]any{"type": "http", "url": "http://x", "period": "bogus"})},
		{"negative timeout", mustArgs(t, map[string]any{"type": "http", "url": "http://x", "timeout": "-1s"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHealthWait().Execute(context.Background(), tc.args, nil); err == nil {
				t.Error("Execute succeeded, want args validation error")
			}
		})
	}
}
