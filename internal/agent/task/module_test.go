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
	"path/filepath"
	"testing"
	"time"
)

// stubModule is a no-op module used to exercise Register/Get.
type stubModule struct{ name string }

func (s stubModule) Name() string                  { return s.name }
func (s stubModule) DefaultTimeout() time.Duration { return time.Second }
func (s stubModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}

func mustArgs(t *testing.T, v any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	return data
}

func TestRegistryPolicyGate(t *testing.T) {
	dir := t.TempDir()
	writeArgs := mustArgs(t, map[string]string{"path": filepath.Join(dir, "a.txt"), "content": "x"})
	unitArgs := mustArgs(t, map[string]string{"unit": "opsx-foo.service"})
	badUnitArgs := mustArgs(t, map[string]string{"unit": "nginx.service"})

	t.Run("monitor denies mutating modules", func(t *testing.T) {
		r := NewRegistry("monitor", nil, []string{dir}, "opsx-")
		for _, name := range []string{"file.write", "file.extract", "exec.command", "systemd.start"} {
			if err := r.CheckPolicy(name, writeArgs); !errors.Is(err, ErrPolicyDenied) {
				t.Errorf("CheckPolicy(%s) = %v, want ErrPolicyDenied", name, err)
			}
		}
	})

	t.Run("manage with empty allowlist permits all modules", func(t *testing.T) {
		r := NewRegistry("manage", nil, []string{dir}, "opsx-")
		if err := r.CheckPolicy("file.write", writeArgs); err != nil {
			t.Errorf("file.write: %v", err)
		}
		if err := r.CheckPolicy("exec.command", nil); err != nil {
			t.Errorf("exec.command: %v", err)
		}
		if err := r.CheckPolicy("systemd.start", unitArgs); err != nil {
			t.Errorf("systemd.start: %v", err)
		}
	})

	t.Run("allowlist filters modules", func(t *testing.T) {
		r := NewRegistry("manage", []string{"file.write"}, []string{dir}, "opsx-")
		if err := r.CheckPolicy("file.write", writeArgs); err != nil {
			t.Errorf("file.write should be allowed: %v", err)
		}
		if err := r.CheckPolicy("exec.command", nil); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("exec.command = %v, want ErrPolicyDenied", err)
		}
	})

	t.Run("systemd unit prefix enforced", func(t *testing.T) {
		r := NewRegistry("manage", nil, []string{dir}, "opsx-")
		if err := r.CheckPolicy("systemd.stop", badUnitArgs); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("nginx.service = %v, want ErrPolicyDenied", err)
		}
		if err := r.CheckPolicy("systemd.restart", unitArgs); err != nil {
			t.Errorf("opsx-foo.service: %v", err)
		}
		noPrefix := NewRegistry("manage", nil, []string{dir}, "")
		if err := noPrefix.CheckPolicy("systemd.start", unitArgs); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("empty unit prefix = %v, want ErrPolicyDenied", err)
		}
	})

	t.Run("malformed or missing file args fail closed", func(t *testing.T) {
		r := NewRegistry("manage", nil, []string{dir}, "opsx-")
		if err := r.CheckPolicy("file.write", json.RawMessage(`{`)); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("bad JSON = %v, want ErrPolicyDenied", err)
		}
		if err := r.CheckPolicy("file.write", json.RawMessage(`{}`)); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("missing path = %v, want ErrPolicyDenied", err)
		}
	})

	t.Run("deployment module paths gated by writable prefixes", func(t *testing.T) {
		r := NewRegistry("manage", nil, []string{dir}, "opsx-")
		loadArgs := mustArgs(t, map[string]string{"path": filepath.Join(dir, "images", "x.tar")})
		switchArgs := mustArgs(t, map[string]string{
			"release": filepath.Join(dir, "releases", "1.0.0-1"),
			"current": filepath.Join(dir, "current"),
		})
		composeArgs := mustArgs(t, map[string]string{
			"project": "redis",
			"file":    filepath.Join(dir, "current", "docker-compose.yml"),
		})
		for _, tc := range []struct {
			name string
			args json.RawMessage
		}{
			{"docker.load", loadArgs},
			{"release.switch", switchArgs},
			{"compose.up", composeArgs},
			{"compose.down", composeArgs},
		} {
			if err := r.CheckPolicy(tc.name, tc.args); err != nil {
				t.Errorf("%s inside writable: %v", tc.name, err)
			}
		}

		outside := filepath.Join(t.TempDir(), "x")
		for _, tc := range []struct {
			name string
			args json.RawMessage
		}{
			{"docker.load", mustArgs(t, map[string]string{"path": outside})},
			{"release.switch", mustArgs(t, map[string]string{"release": filepath.Join(dir, "r"), "current": outside})},
			{"release.switch", mustArgs(t, map[string]string{"release": outside, "current": filepath.Join(dir, "current")})},
			{"compose.up", mustArgs(t, map[string]string{"project": "redis", "file": outside})},
			{"compose.down", mustArgs(t, map[string]string{"project": "redis", "file": outside})},
		} {
			if err := r.CheckPolicy(tc.name, tc.args); !errors.Is(err, ErrPolicyDenied) {
				t.Errorf("%s outside writable = %v, want ErrPolicyDenied", tc.name, err)
			}
		}

		for _, tc := range []struct {
			name string
			args json.RawMessage
		}{
			{"docker.load", json.RawMessage(`{}`)},
			{"release.switch", mustArgs(t, map[string]string{"release": filepath.Join(dir, "r")})},
			{"compose.up", json.RawMessage(`{"project":"redis"}`)},
			{"compose.down", json.RawMessage(`{`)},
		} {
			if err := r.CheckPolicy(tc.name, tc.args); !errors.Is(err, ErrPolicyDenied) {
				t.Errorf("%s missing/malformed args = %v, want ErrPolicyDenied", tc.name, err)
			}
		}

		monitor := NewRegistry("monitor", nil, []string{dir}, "opsx-")
		for _, name := range []string{"docker.load", "release.switch", "compose.up", "compose.down"} {
			if err := monitor.CheckPolicy(name, loadArgs); !errors.Is(err, ErrPolicyDenied) {
				t.Errorf("monitor %s = %v, want ErrPolicyDenied", name, err)
			}
		}
	})

	t.Run("register and get", func(t *testing.T) {
		r := NewRegistry("manage", nil, nil, "")
		r.Register(stubModule{name: "exec.command"})
		m, err := r.Get("exec.command")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if m.Name() != "exec.command" {
			t.Errorf("Name = %q", m.Name())
		}
		if _, err := r.Get("nope"); !errors.Is(err, ErrUnknownModule) {
			t.Errorf("Get(nope) = %v, want ErrUnknownModule", err)
		}
	})
}

func TestDriftCheckPolicyDenied(t *testing.T) {
	dir := t.TempDir()
	r := NewRegistry("manage", nil, []string{dir}, "opsx-")
	const anySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	driftArgs := func(paths ...string) json.RawMessage {
		files := make([]map[string]string, 0, len(paths))
		for _, p := range paths {
			files = append(files, map[string]string{"path": p, "sha256": anySHA})
		}
		return mustArgs(t, map[string]any{"files": files})
	}

	inside := filepath.Join(dir, "apps", "x", "current", "shared", "env")
	if err := r.CheckPolicy("drift.check", driftArgs(inside)); err != nil {
		t.Errorf("path inside writable dir denied: %v", err)
	}
	if err := r.CheckPolicy("drift.check", driftArgs(inside, filepath.Join(dir, "b.env"))); err != nil {
		t.Errorf("multiple paths inside writable dir denied: %v", err)
	}

	// Read-only does not mean unrestricted: every path must stay under
	// a writable prefix, including ".." escapes and boundary lookalikes.
	outside := []string{
		filepath.Join(t.TempDir(), "elsewhere.env"),
		filepath.Join(dir, "..", "evil.env"),
		filepath.Join(dir, "sub", "..", "..", "evil.env"),
		dir + "-evil" + string(filepath.Separator) + "x.env",
	}
	for _, p := range outside {
		if err := r.CheckPolicy("drift.check", driftArgs(p)); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("path %q = %v, want ErrPolicyDenied", p, err)
		}
	}
	if err := r.CheckPolicy("drift.check", driftArgs(inside, outside[0])); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("one outside path among valid ones = %v, want ErrPolicyDenied", err)
	}

	// Malformed args, empty file lists and empty paths fail closed.
	for _, args := range []json.RawMessage{
		json.RawMessage(`{`),
		json.RawMessage(`{}`),
		json.RawMessage(`{"files":[]}`),
		driftArgs(""),
	} {
		if err := r.CheckPolicy("drift.check", args); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("args %s = %v, want ErrPolicyDenied", args, err)
		}
	}

	monitor := NewRegistry("monitor", nil, []string{dir}, "opsx-")
	if err := monitor.CheckPolicy("drift.check", driftArgs(inside)); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("monitor drift.check = %v, want ErrPolicyDenied", err)
	}
}

func TestBackupRunStaysInWritable(t *testing.T) {
	dir := t.TempDir()
	r := NewRegistry("manage", nil, []string{dir}, "opsx-")
	outside, err := json.Marshal(map[string]any{"dest": "/etc/cron.d/x", "paths": []string{"/etc/shadow"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckPolicy("backup.run", outside); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("outside = %v, want ErrPolicyDenied", err)
	}
	inside := filepath.Join(dir, "a.bak")
	ok, err := json.Marshal(map[string]any{"dest": inside, "paths": []string{filepath.Join(dir, "data")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckPolicy("backup.run", ok); err != nil {
		t.Fatalf("inside = %v", err)
	}
}
