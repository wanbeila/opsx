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
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// stubInstallUnitDir redirects systemdUnitDir into a temp dir.
func stubInstallUnitDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := systemdUnitDir
	systemdUnitDir = dir
	t.Cleanup(func() { systemdUnitDir = orig })
	return dir
}

// stubSystemctl installs a recording mock for systemctlFn.
func stubSystemctl(t *testing.T, rec *cmdRecorder) {
	t.Helper()
	orig := systemctlFn
	systemctlFn = rec.fn
	t.Cleanup(func() { systemctlFn = orig })
}

// installResult decodes a systemd.install result.
func installResult(t *testing.T, raw json.RawMessage) (name string, installed bool) {
	t.Helper()
	var res struct {
		Name      string `json:"name"`
		Installed bool   `json:"installed"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal install result: %v", err)
	}
	return res.Name, res.Installed
}

func TestSystemdInstallModuleMetadata(t *testing.T) {
	m := NewSystemdInstall()
	if m.Name() != "systemd.install" {
		t.Errorf("Name = %q, want systemd.install", m.Name())
	}
	if m.DefaultTimeout() != 2*time.Minute {
		t.Errorf("DefaultTimeout = %v, want 2m", m.DefaultTimeout())
	}
}

// TestSystemdInstallPrefixEnforced verifies that units without the
// opsx- prefix are rejected both by the module itself and by the
// Registry policy gate.
func TestSystemdInstallPrefixEnforced(t *testing.T) {
	stubBaselineLinux(t)
	unitDir := stubInstallUnitDir(t)
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "nginx.service")
	seedFile(t, src, "[Unit]\nDescription=nginx\n")
	var rec cmdRecorder
	stubSystemctl(t, &rec)

	// Module level: rejected before any write or systemctl call.
	for _, name := range []string{"nginx.service", "docker.service", "", "opsx-"} {
		args := mustArgs(t, map[string]string{"src": src, "name": name})
		if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); err == nil {
			t.Errorf("Execute(name=%q) = nil, want error", name)
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("systemctl calls = %v, want none for invalid names", rec.calls)
	}
	if entries, err := os.ReadDir(unitDir); err != nil || len(entries) != 0 {
		t.Errorf("unit dir entries = %v (err %v), want empty", entries, err)
	}

	// CheckPolicy level: the configured prefix gates the name field.
	r := NewRegistry("manage", nil, []string{srcDir}, "opsx-")
	r.Register(NewSystemdInstall())
	denied := mustArgs(t, map[string]string{"src": src, "name": "nginx.service"})
	if err := r.CheckPolicy("systemd.install", denied); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("CheckPolicy(nginx.service) = %v, want ErrPolicyDenied", err)
	}
	allowed := mustArgs(t, map[string]string{"src": src, "name": "opsx-docker.service"})
	if err := r.CheckPolicy("systemd.install", allowed); err != nil {
		t.Errorf("CheckPolicy(opsx-docker.service) = %v, want nil", err)
	}
	noPrefix := NewRegistry("manage", nil, []string{srcDir}, "")
	if err := noPrefix.CheckPolicy("systemd.install", allowed); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("empty unit prefix = %v, want ErrPolicyDenied", err)
	}
}

// TestSystemdInstallPathTraversal verifies that names containing path
// separators or ".." can never escape the unit directory.
func TestSystemdInstallPathTraversal(t *testing.T) {
	stubBaselineLinux(t)
	unitDir := stubInstallUnitDir(t)
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "unit.service")
	seedFile(t, src, "[Unit]\nDescription=x\n")
	var rec cmdRecorder
	stubSystemctl(t, &rec)

	badNames := []string{
		"opsx-../evil.service",
		"opsx-x/../../evil.service",
		"opsx-x.service/..",
		"../opsx-x.service",
		`opsx-x\evil.service`,
		"/etc/cron.d/opsx-x",
		"opsx-x.service ",
	}
	for _, name := range badNames {
		args := mustArgs(t, map[string]string{"src": src, "name": name})
		if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); err == nil {
			t.Errorf("Execute(name=%q) = nil, want error", name)
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("systemctl calls = %v, want none for traversal names", rec.calls)
	}
	if entries, err := os.ReadDir(unitDir); err != nil || len(entries) != 0 {
		t.Errorf("unit dir entries = %v (err %v), want empty", entries, err)
	}

	// Sanity: a plain prefixed name still installs.
	args := mustArgs(t, map[string]string{"src": src, "name": "opsx-x.service"})
	if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); err != nil {
		t.Errorf("Execute(opsx-x.service) = %v, want nil", err)
	}
}

// TestSystemdInstallIdempotent verifies that an unchanged unit file is
// not rewritten (same inode, same content) while daemon-reload and
// enable still run on every execution; changed content is rewritten.
func TestSystemdInstallIdempotent(t *testing.T) {
	stubBaselineLinux(t)
	unitDir := stubInstallUnitDir(t)
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "opsx-docker.service")
	const content = "[Unit]\nDescription=docker\n"
	seedFile(t, src, content)
	var rec cmdRecorder
	stubSystemctl(t, &rec)

	m := NewSystemdInstall()
	args := mustArgs(t, map[string]string{"src": src, "name": "opsx-docker.service"})
	target := filepath.Join(unitDir, "opsx-docker.service")

	raw, err := m.Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("first Execute: %v", err)
	}
	if name, installed := installResult(t, raw); name != "opsx-docker.service" || !installed {
		t.Errorf("first result = (%q, %v), want (opsx-docker.service, true)", name, installed)
	}
	if got := fileContent(t, target); got != content {
		t.Errorf("installed content = %q, want %q", got, content)
	}
	firstInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}

	raw, err = m.Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("second Execute: %v", err)
	}
	if name, installed := installResult(t, raw); name != "opsx-docker.service" || installed {
		t.Errorf("second result = (%q, %v), want (opsx-docker.service, false)", name, installed)
	}
	secondInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target after second run: %v", err)
	}
	// WriteFileAtomic replaces the file via rename, so an unchanged
	// inode proves the write was skipped.
	if !os.SameFile(firstInfo, secondInfo) {
		t.Error("unit file was rewritten on the second run, want skip")
	}
	if got := fileContent(t, target); got != content {
		t.Errorf("content after second run = %q, want %q", got, content)
	}

	// daemon-reload and enable run on every execution.
	wantCalls := [][]string{
		{"daemon-reload"},
		{"enable", "opsx-docker.service"},
		{"daemon-reload"},
		{"enable", "opsx-docker.service"},
	}
	if len(rec.calls) != len(wantCalls) {
		t.Fatalf("systemctl calls = %v, want %v", rec.calls, wantCalls)
	}
	for i, want := range wantCalls {
		if !slices.Equal(rec.calls[i], want) {
			t.Errorf("call %d = %q, want %q", i, rec.calls[i], want)
		}
	}

	// Changed content is written again.
	const updated = content + "[Service]\nExecStart=/usr/bin/dockerd\n"
	seedFile(t, src, updated)
	raw, err = m.Execute(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("third Execute: %v", err)
	}
	if _, installed := installResult(t, raw); !installed {
		t.Error("third result installed = false, want true after content change")
	}
	if got := fileContent(t, target); got != updated {
		t.Errorf("content after third run = %q, want %q", got, updated)
	}
	thirdInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target after third run: %v", err)
	}
	if os.SameFile(secondInfo, thirdInfo) {
		t.Error("unit file was not rewritten after content change")
	}
}

// TestSystemdInstallSequence verifies the execution order: the unit
// file is written before daemon-reload, enable follows daemon-reload,
// and command failures abort the step.
func TestSystemdInstallSequence(t *testing.T) {
	stubBaselineLinux(t)
	unitDir := stubInstallUnitDir(t)
	srcDir := t.TempDir()
	src := filepath.Join(srcDir, "opsx-docker.service")
	const content = "[Unit]\nDescription=docker\n"
	seedFile(t, src, content)
	target := filepath.Join(unitDir, "opsx-docker.service")
	args := mustArgs(t, map[string]string{"src": src, "name": "opsx-docker.service"})

	var events []string
	orig := systemctlFn
	systemctlFn = func(_ context.Context, cmdArgs ...string) ([]byte, error) {
		events = append(events, strings.Join(cmdArgs, " "))
		if cmdArgs[0] == "daemon-reload" {
			data, err := os.ReadFile(target)
			if err != nil || string(data) != content {
				t.Errorf("unit file not in place before daemon-reload: %v", err)
			}
		}
		return []byte("mock systemctl output\n"), nil
	}
	t.Cleanup(func() { systemctlFn = orig })

	var lines []string
	raw, err := NewSystemdInstall().Execute(context.Background(), args, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if want := []string{"daemon-reload", "enable opsx-docker.service"}; !slices.Equal(events, want) {
		t.Errorf("systemctl sequence = %q, want %q", events, want)
	}
	if name, installed := installResult(t, raw); name != "opsx-docker.service" || !installed {
		t.Errorf("result = (%q, %v), want (opsx-docker.service, true)", name, installed)
	}
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "installed ") {
		t.Errorf("emitted %q, want first line to report the install", lines)
	}

	t.Run("daemon-reload failure stops before enable", func(t *testing.T) {
		var calls [][]string
		systemctlFn = func(_ context.Context, cmdArgs ...string) ([]byte, error) {
			calls = append(calls, append([]string(nil), cmdArgs...))
			return []byte("boom\n"), errors.New("exit status 1")
		}
		if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); err == nil {
			t.Fatal("daemon-reload failure should fail the step")
		}
		if len(calls) != 1 || !slices.Equal(calls[0], []string{"daemon-reload"}) {
			t.Errorf("calls = %v, want only daemon-reload", calls)
		}
	})

	t.Run("enable failure fails the step", func(t *testing.T) {
		var calls [][]string
		systemctlFn = func(_ context.Context, cmdArgs ...string) ([]byte, error) {
			calls = append(calls, append([]string(nil), cmdArgs...))
			if cmdArgs[0] == "enable" {
				return nil, errors.New("exit status 1")
			}
			return nil, nil
		}
		if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); err == nil {
			t.Fatal("enable failure should fail the step")
		}
		if len(calls) != 2 {
			t.Errorf("calls = %v, want daemon-reload then enable", calls)
		}
	})

	t.Run("missing src fails before systemctl", func(t *testing.T) {
		var calls int
		systemctlFn = func(_ context.Context, _ ...string) ([]byte, error) {
			calls++
			return nil, nil
		}
		missing := mustArgs(t, map[string]string{"src": filepath.Join(srcDir, "nope.service"), "name": "opsx-x.service"})
		if _, err := NewSystemdInstall().Execute(context.Background(), missing, nil); err == nil {
			t.Fatal("missing src should fail")
		}
		if calls != 0 {
			t.Errorf("systemctl calls = %d, want 0", calls)
		}
	})
}

// TestSystemdInstallSrcPolicy verifies the CheckPolicy gate on src:
// only sources under a writable prefix pass, ".." escapes and missing
// or malformed args fail closed.
func TestSystemdInstallSrcPolicy(t *testing.T) {
	dir := t.TempDir()
	r := NewRegistry("manage", nil, []string{dir}, "opsx-")
	r.Register(NewSystemdInstall())

	inside := mustArgs(t, map[string]string{
		"src":  filepath.Join(dir, "units", "opsx-docker.service"),
		"name": "opsx-docker.service",
	})
	if err := r.CheckPolicy("systemd.install", inside); err != nil {
		t.Errorf("CheckPolicy(src inside writable) = %v, want nil", err)
	}

	outside := []string{
		"/etc/systemd/system/opsx-evil.service",
		dir + "/../opsx-evil.service",
		dir + "/units/../../opsx-evil.service",
	}
	for _, src := range outside {
		args := mustArgs(t, map[string]string{"src": src, "name": "opsx-evil.service"})
		if err := r.CheckPolicy("systemd.install", args); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("CheckPolicy(src=%q) = %v, want ErrPolicyDenied", src, err)
		}
	}

	if err := r.CheckPolicy("systemd.install", json.RawMessage(`{}`)); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("missing src = %v, want ErrPolicyDenied", err)
	}
	if err := r.CheckPolicy("systemd.install", json.RawMessage(`{`)); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("malformed args = %v, want ErrPolicyDenied", err)
	}
	monitor := NewRegistry("monitor", nil, []string{dir}, "opsx-")
	if err := monitor.CheckPolicy("systemd.install", inside); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("monitor mode = %v, want ErrPolicyDenied", err)
	}
}

func TestSystemdInstallUnsupportedPlatform(t *testing.T) {
	orig := baselineGOOS
	baselineGOOS = "windows"
	t.Cleanup(func() { baselineGOOS = orig })
	args := mustArgs(t, map[string]string{"src": "x.service", "name": "opsx-x.service"})
	if _, err := NewSystemdInstall().Execute(context.Background(), args, nil); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("Execute = %v, want ErrUnsupportedPlatform", err)
	}
}