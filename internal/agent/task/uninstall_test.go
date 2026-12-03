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
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAgentUninstallModuleSchedulesDetachedCleanup(t *testing.T) {
	var (
		gotBin   string
		gotPurge bool
		gotDelay time.Duration
		lines    []string
	)
	mod := NewAgentUninstallModule(func(_ context.Context, binPath string, purge bool, delay time.Duration) error {
		gotBin = binPath
		gotPurge = purge
		gotDelay = delay
		return nil
	})
	require.Equal(t, "agent.uninstall", mod.Name())
	require.Positive(t, mod.DefaultTimeout())

	res, err := mod.Execute(context.Background(), json.RawMessage(`{"purge":true,"delay_seconds":3}`), func(line string) {
		lines = append(lines, line)
	})
	require.NoError(t, err)
	require.Equal(t, "/opt/opsx/bin/opsx-agent", gotBin)
	require.True(t, gotPurge)
	require.Equal(t, 3*time.Second, gotDelay)
	require.Contains(t, string(res), `"scheduled":true`)
	require.Contains(t, string(res), `"delay_seconds":3`)
	require.Contains(t, string(res), `"purge":true`)
	require.NotEmpty(t, lines)
}

func TestAgentUninstallModuleClampsDelayAndRejectsInvalidJSON(t *testing.T) {
	var gotDelay time.Duration
	var gotBin string
	mod := NewAgentUninstallModule(func(_ context.Context, binPath string, _ bool, delay time.Duration) error {
		gotBin = binPath
		gotDelay = delay
		return nil
	})

	// Empty JSON defaults delay to 2s and uses default bin path.
	res, err := mod.Execute(context.Background(), json.RawMessage(`{}`), nil)
	require.NoError(t, err)
	require.Equal(t, 2*time.Second, gotDelay)
	require.Equal(t, "/opt/opsx/bin/opsx-agent", gotBin)
	require.Contains(t, string(res), `"delay_seconds":2`)
	require.Contains(t, string(res), `"purge":false`)

	// Over-limit delay clamps to 30s.
	_, err = mod.Execute(context.Background(), json.RawMessage(`{"delay_seconds":999}`), nil)
	require.NoError(t, err)
	require.Equal(t, 30*time.Second, gotDelay)

	// Negative delay clamps to 1s.
	_, err = mod.Execute(context.Background(), json.RawMessage(`{"delay_seconds":-5}`), nil)
	require.NoError(t, err)
	require.Equal(t, 1*time.Second, gotDelay)

	// Zero delay explicitly supplied clamps to 1s.
	_, err = mod.Execute(context.Background(), json.RawMessage(`{"delay_seconds":0}`), nil)
	require.NoError(t, err)
	require.Equal(t, 1*time.Second, gotDelay)

	// Custom bin_path overrides default.
	_, err = mod.Execute(context.Background(), json.RawMessage(`{"bin_path":"/usr/local/bin/opsx-agent"}`), nil)
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/opsx-agent", gotBin)

	// Invalid JSON returns an error.
	_, err = mod.Execute(context.Background(), json.RawMessage(`not-json`), nil)
	require.Error(t, err)
}

func TestAgentUninstallModulePropagatesSchedulerError(t *testing.T) {
	wantErr := errors.New("boom")
	mod := NewAgentUninstallModule(func(_ context.Context, _ string, _ bool, _ time.Duration) error {
		return wantErr
	})
	_, err := mod.Execute(context.Background(), json.RawMessage(`{}`), nil)
	require.ErrorIs(t, err, wantErr)
}

func TestBuildUninstallCommandArgs(t *testing.T) {
	require.Equal(t, []string{"/opt/opsx/bin/opsx-agent", "uninstall"}, buildUninstallCommandArgs("/opt/opsx/bin/opsx-agent", false))
	require.Equal(t, []string{"/opt/opsx/bin/opsx-agent", "uninstall", "--purge-data", "--yes"}, buildUninstallCommandArgs("/opt/opsx/bin/opsx-agent", true))
}

func TestAgentUninstallModuleRejectsInvalidBinPath(t *testing.T) {
	called := false
	mod := NewAgentUninstallModule(func(_ context.Context, _ string, _ bool, _ time.Duration) error {
		called = true
		return nil
	})

	badPaths := []string{
		"opsx-agent",
		"./opsx-agent",
		"sh",
		"/bin/bash",
		"/data/payload",
		"/opt/opsx/../bin/opsx-agent",
		"/opt/opsx/bin/./opsx-agent",
		"/opt/opsx/bin//opsx-agent",
		"   ",
		"/opt/opsx/bin/opsx-agent --help",
		"/opt/opsx/bin/opsx-agent\n",
		`C:\opt\opsx\bin\opsx-agent`,
	}
	for _, p := range badPaths {
		args, err := json.Marshal(map[string]string{"bin_path": p})
		require.NoError(t, err)
		_, err = mod.Execute(context.Background(), args, nil)
		require.Error(t, err, "expected bin_path %q to be rejected", p)
		require.False(t, called, "scheduler must not be called for invalid bin_path %q", p)
	}
}

func TestDefaultScheduleUninstallSystemdRunArgsAndFailure(t *testing.T) {
	prevLook := lookPathFn
	prevSystemd := systemdRunFn
	prevDetached := startDetachedShFn
	t.Cleanup(func() {
		lookPathFn = prevLook
		systemdRunFn = prevSystemd
		startDetachedShFn = prevDetached
	})

	lookPathFn = func(file string) (string, error) {
		require.Equal(t, "systemd-run", file)
		return "/usr/bin/systemd-run", nil
	}
	var calls [][]string
	systemdRunFn = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return nil, nil
	}
	detachedCalled := false
	startDetachedShFn = func(_ []string) error {
		detachedCalled = true
		return nil
	}

	require.NoError(t, defaultScheduleUninstall(context.Background(), "/opt/opsx/bin/opsx-agent", true, 3*time.Second))
	require.NoError(t, defaultScheduleUninstall(context.Background(), "/opt/opsx/bin/opsx-agent", false, 2*time.Second))
	require.False(t, detachedCalled)
	require.Len(t, calls, 2)

	first := calls[0]
	require.Contains(t, first, "--collect")
	require.Contains(t, first, "--on-active=3s")
	require.Equal(t, []string{"/opt/opsx/bin/opsx-agent", "uninstall", "--purge-data", "--yes"}, first[len(first)-4:])
	require.True(t, strings.HasPrefix(first[1], "--unit=opsx-agent-self-uninstall-"))
	require.NotEqual(t, first[1], calls[1][1], "unit suffix must be unique per invocation")

	// When systemd-run is present and fails, return the error without falling back to sh cgroup.
	systemdRunFn = func(_ context.Context, _ ...string) ([]byte, error) {
		return []byte("Failed to start transient service unit"), errors.New("exit status 1")
	}
	err := defaultScheduleUninstall(context.Background(), "/opt/opsx/bin/opsx-agent", true, 2*time.Second)
	require.Error(t, err)
	require.Contains(t, err.Error(), "systemd-run")
	require.False(t, detachedCalled)
}

func TestDefaultScheduleUninstallFallbackOnlyOnErrNotFound(t *testing.T) {
	prevLook := lookPathFn
	prevSystemd := systemdRunFn
	prevDetached := startDetachedShFn
	t.Cleanup(func() {
		lookPathFn = prevLook
		systemdRunFn = prevSystemd
		startDetachedShFn = prevDetached
	})

	systemdRunFn = func(_ context.Context, _ ...string) ([]byte, error) {
		t.Fatal("systemd-run should not be invoked when LookPath fails")
		return nil, nil
	}

	var gotShArgs []string
	startDetachedShFn = func(shArgs []string) error {
		gotShArgs = append([]string(nil), shArgs...)
		return nil
	}
	lookPathFn = func(string) (string, error) {
		return "", &exec.Error{Name: "systemd-run", Err: exec.ErrNotFound}
	}

	require.NoError(t, defaultScheduleUninstall(context.Background(), "/opt/opsx/bin/opsx-agent", true, 4*time.Second))
	require.Equal(t, []string{
		"-c",
		`delay=$1; bin=$2; shift 2; sleep "$delay" && exec "$bin" "$@"`,
		"_",
		"4",
		"/opt/opsx/bin/opsx-agent",
		"uninstall",
		"--purge-data",
		"--yes",
	}, gotShArgs)

	// Non-ErrNotFound LookPath error must NOT silently fall back.
	gotShArgs = nil
	lookPathFn = func(string) (string, error) {
		return "", os.ErrPermission
	}
	err := defaultScheduleUninstall(context.Background(), "/opt/opsx/bin/opsx-agent", false, 2*time.Second)
	require.ErrorIs(t, err, os.ErrPermission)
	require.Nil(t, gotShArgs)
}
