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
	"slices"
	"strings"
	"testing"
	"time"
)

// composeRecorder records variadic docker invocations and succeeds.
type composeRecorder struct{ calls [][]string }

func (r *composeRecorder) fn(_ context.Context, args ...string) error {
	r.calls = append(r.calls, append([]string(nil), args...))
	return nil
}

// stubComposeCmd installs a recording mock for composeCmdFn.
func stubComposeCmd(t *testing.T, rec *composeRecorder) {
	t.Helper()
	orig := composeCmdFn
	composeCmdFn = rec.fn
	t.Cleanup(func() { composeCmdFn = orig })
}

// composeResult decodes a compose.up/down result.
func composeResult(t *testing.T, raw json.RawMessage) (project string, up, down bool) {
	t.Helper()
	var res struct {
		Project string `json:"project"`
		Up      bool   `json:"up"`
		Down    bool   `json:"down"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal compose result: %v", err)
	}
	return res.Project, res.Up, res.Down
}

func TestComposeModuleMetadata(t *testing.T) {
	cases := []struct {
		m    Module
		name string
	}{
		{NewComposeUp(), "compose.up"},
		{NewComposeDown(), "compose.down"},
	}
	for _, tc := range cases {
		if tc.m.Name() != tc.name {
			t.Errorf("Name = %q, want %q", tc.m.Name(), tc.name)
		}
		if tc.m.DefaultTimeout() != 10*time.Minute {
			t.Errorf("%s DefaultTimeout = %v, want 10m", tc.name, tc.m.DefaultTimeout())
		}
	}
}

func TestComposeUp(t *testing.T) {
	stubBaselineLinux(t)
	var rec composeRecorder
	stubComposeCmd(t, &rec)
	const file = "/opt/opsx/apps/redis/current/docker-compose.yml"
	args := mustArgs(t, map[string]string{"project": "redis", "file": file})

	var lines []string
	raw, err := NewComposeUp().Execute(context.Background(), args, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := []string{"compose", "-p", "redis", "-f", file, "up", "-d"}
	if len(rec.calls) != 1 || !slices.Equal(rec.calls[0], want) {
		t.Errorf("docker calls = %v, want [%v]", rec.calls, want)
	}
	if project, up, down := composeResult(t, raw); project != "redis" || !up || down {
		t.Errorf("result = (%q, up=%v, down=%v), want (redis, true, false)", project, up, down)
	}
	if len(lines) == 0 || !strings.Contains(lines[0], "docker compose") || !strings.Contains(lines[0], "up -d") {
		t.Errorf("emitted %q, want a line describing docker compose ... up -d", lines)
	}

	t.Run("command failure fails the step", func(t *testing.T) {
		composeCmdFn = func(_ context.Context, _ ...string) error {
			return errors.New("exit status 1")
		}
		if _, err := NewComposeUp().Execute(context.Background(), args, nil); err == nil {
			t.Fatal("docker failure should fail the step")
		}
	})

	t.Run("missing project rejected before docker", func(t *testing.T) {
		var calls int
		composeCmdFn = func(_ context.Context, _ ...string) error {
			calls++
			return nil
		}
		bad := mustArgs(t, map[string]string{"file": file})
		if _, err := NewComposeUp().Execute(context.Background(), bad, nil); err == nil {
			t.Fatal("missing project should fail")
		}
		if calls != 0 {
			t.Errorf("docker calls = %d, want 0", calls)
		}
	})

	t.Run("missing file rejected before docker", func(t *testing.T) {
		var calls int
		composeCmdFn = func(_ context.Context, _ ...string) error {
			calls++
			return nil
		}
		bad := mustArgs(t, map[string]string{"project": "redis"})
		if _, err := NewComposeUp().Execute(context.Background(), bad, nil); err == nil {
			t.Fatal("missing file should fail")
		}
		if calls != 0 {
			t.Errorf("docker calls = %d, want 0", calls)
		}
	})

	t.Run("file starting with '-' rejected", func(t *testing.T) {
		var calls int
		composeCmdFn = func(_ context.Context, _ ...string) error {
			calls++
			return nil
		}
		bad := mustArgs(t, map[string]string{"project": "redis", "file": "-evil.yml"})
		if _, err := NewComposeUp().Execute(context.Background(), bad, nil); err == nil {
			t.Fatal("file starting with '-' should fail")
		}
		if calls != 0 {
			t.Errorf("docker calls = %d, want 0", calls)
		}
	})

	t.Run("malformed args rejected", func(t *testing.T) {
		if _, err := NewComposeUp().Execute(context.Background(), json.RawMessage(`{`), nil); err == nil {
			t.Fatal("malformed args should fail")
		}
	})

	t.Run("canceled context stops before docker", func(t *testing.T) {
		var calls int
		composeCmdFn = func(_ context.Context, _ ...string) error {
			calls++
			return nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := NewComposeUp().Execute(ctx, args, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("Execute = %v, want context.Canceled", err)
		}
		if calls != 0 {
			t.Errorf("docker calls = %d, want 0", calls)
		}
	})
}

func TestComposeDown(t *testing.T) {
	stubBaselineLinux(t)
	var rec composeRecorder
	stubComposeCmd(t, &rec)
	const file = "/opt/opsx/apps/redis/current/docker-compose.yml"
	args := mustArgs(t, map[string]string{"project": "redis", "file": file})

	raw, err := NewComposeDown().Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := []string{"compose", "-p", "redis", "-f", file, "down"}
	if len(rec.calls) != 1 || !slices.Equal(rec.calls[0], want) {
		t.Errorf("docker calls = %v, want [%v]", rec.calls, want)
	}
	if project, up, down := composeResult(t, raw); project != "redis" || up || !down {
		t.Errorf("result = (%q, up=%v, down=%v), want (redis, false, true)", project, up, down)
	}

	t.Run("command failure fails the step", func(t *testing.T) {
		composeCmdFn = func(_ context.Context, _ ...string) error {
			return errors.New("exit status 1")
		}
		if _, err := NewComposeDown().Execute(context.Background(), args, nil); err == nil {
			t.Fatal("docker failure should fail the step")
		}
	})
}

// TestComposeProjectValidation verifies that project names outside
// alphanumerics, '-' and '_' (or starting with a non-alphanumeric) are
// rejected by both modules before any docker invocation.
func TestComposeProjectValidation(t *testing.T) {
	stubBaselineLinux(t)
	var rec composeRecorder
	stubComposeCmd(t, &rec)
	const file = "/opt/opsx/apps/redis/current/docker-compose.yml"

	badNames := []string{
		"",
		"with space",
		"a\tb",
		"a;b",
		"a$b",
		"a&b",
		"a|b",
		"proj/ect",
		`proj\ect`,
		"..",
		"../evil",
		"-flag",
		"_lead",
		"redis#1",
		"实例",
	}
	for _, project := range badNames {
		args := mustArgs(t, map[string]string{"project": project, "file": file})
		for _, m := range []Module{NewComposeUp(), NewComposeDown()} {
			if _, err := m.Execute(context.Background(), args, nil); err == nil {
				t.Errorf("%s(project=%q) = nil, want error", m.Name(), project)
			}
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("docker calls = %v, want none for invalid project names", rec.calls)
	}

	// Sanity: plain alphanumeric names with '-' and '_' still run.
	for _, project := range []string{"redis", "my-app_2", "Redis-1", "a"} {
		args := mustArgs(t, map[string]string{"project": project, "file": file})
		if _, err := NewComposeUp().Execute(context.Background(), args, nil); err != nil {
			t.Errorf("compose.up(project=%q) = %v, want nil", project, err)
		}
	}
}

func TestComposeUnsupportedPlatform(t *testing.T) {
	orig := baselineGOOS
	baselineGOOS = "windows"
	t.Cleanup(func() { baselineGOOS = orig })
	var rec composeRecorder
	stubComposeCmd(t, &rec)
	args := mustArgs(t, map[string]string{"project": "redis", "file": "/opt/opsx/apps/redis/current/docker-compose.yml"})
	for _, m := range []Module{NewComposeUp(), NewComposeDown()} {
		if _, err := m.Execute(context.Background(), args, nil); !errors.Is(err, ErrUnsupportedPlatform) {
			t.Errorf("%s Execute = %v, want ErrUnsupportedPlatform", m.Name(), err)
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("docker calls = %v, want none on unsupported platform", rec.calls)
	}
}
