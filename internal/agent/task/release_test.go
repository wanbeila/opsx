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
	"runtime"
	"strings"
	"testing"
	"time"
)

// stubSwitchFn installs a mock for the release.switch symlink swap.
func stubSwitchFn(t *testing.T, fn func(release, current string) error) {
	t.Helper()
	orig := switchFn
	switchFn = fn
	t.Cleanup(func() { switchFn = orig })
}

// requireSymlinks skips the test when the host cannot create symlinks
// (e.g. Windows without the symlink privilege).
func requireSymlinks(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(dir, "probe")); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
}

// skipSymlinkReplaceOnWindows skips assertions that rename over an
// existing symlink: Windows MoveFileEx cannot replace reparse points,
// and release.switch only runs on Linux in production.
func skipSymlinkReplaceOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("os.Rename cannot replace an existing symlink on Windows; release.switch is Linux-only")
	}
}

// seedRelease creates base/releases/<version> with a marker file whose
// content is the version, and returns the release directory.
func seedRelease(t *testing.T, base, version string) string {
	t.Helper()
	dir := filepath.Join(base, "releases", version)
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir release %s: %v", dir, err)
	}
	seedFile(t, filepath.Join(dir, "bin", "app"), version)
	return dir
}

// linkTarget asserts link is a symlink and returns its target.
func linkTarget(t *testing.T, link string) string {
	t.Helper()
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("lstat %s: %v", link, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is not a symlink (mode %v)", link, info.Mode())
	}
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("readlink %s: %v", link, err)
	}
	return target
}

// releaseResult decodes a release.switch result.
func releaseResult(t *testing.T, raw json.RawMessage) (current, release string) {
	t.Helper()
	var res struct {
		Current string `json:"current"`
		Release string `json:"release"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal release result: %v", err)
	}
	return res.Current, res.Release
}

func TestReleaseSwitchModuleMetadata(t *testing.T) {
	m := NewReleaseSwitch()
	if m.Name() != "release.switch" {
		t.Errorf("Name = %q, want release.switch", m.Name())
	}
	if m.DefaultTimeout() != 30*time.Second {
		t.Errorf("DefaultTimeout = %v, want 30s", m.DefaultTimeout())
	}
}

// TestReleaseSwitchAtomic exercises the real symlink swap in a temp
// dir: current must be a symlink pointing at the release, readable
// through the link, and a second switch must atomically replace it.
func TestReleaseSwitchAtomic(t *testing.T) {
	stubBaselineLinux(t)
	requireSymlinks(t)
	base := t.TempDir()
	rel1 := seedRelease(t, base, "1.0.0-1")
	rel2 := seedRelease(t, base, "1.0.0-2")
	current := filepath.Join(base, "current")
	m := NewReleaseSwitch()

	raw, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
		"release": rel1, "current": current,
	}), nil)
	if err != nil {
		t.Fatalf("first Execute: %v", err)
	}
	if gotCurrent, gotRelease := releaseResult(t, raw); gotCurrent != current || gotRelease != rel1 {
		t.Errorf("result = (%q, %q), want (%q, %q)", gotCurrent, gotRelease, current, rel1)
	}
	if target := linkTarget(t, current); target != rel1 {
		t.Errorf("current -> %q, want %q", target, rel1)
	}
	if got := fileContent(t, filepath.Join(current, "bin", "app")); got != "1.0.0-1" {
		t.Errorf("app via current = %q, want 1.0.0-1", got)
	}
	if _, err := os.Lstat(current + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("current.tmp left behind (err %v), want removed", err)
	}

	t.Run("atomic replace", func(t *testing.T) {
		skipSymlinkReplaceOnWindows(t)
		raw, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
			"release": rel2, "current": current,
		}), nil)
		if err != nil {
			t.Fatalf("second Execute: %v", err)
		}
		if gotCurrent, gotRelease := releaseResult(t, raw); gotCurrent != current || gotRelease != rel2 {
			t.Errorf("result = (%q, %q), want (%q, %q)", gotCurrent, gotRelease, current, rel2)
		}
		if target := linkTarget(t, current); target != rel2 {
			t.Errorf("current -> %q after replace, want %q", target, rel2)
		}
		if got := fileContent(t, filepath.Join(current, "bin", "app")); got != "1.0.0-2" {
			t.Errorf("app via current = %q, want 1.0.0-2", got)
		}
		// The old release directory is untouched by the switch.
		if got := fileContent(t, filepath.Join(rel1, "bin", "app")); got != "1.0.0-1" {
			t.Errorf("old release app = %q, want 1.0.0-1", got)
		}
		if _, err := os.Lstat(current + ".tmp"); !os.IsNotExist(err) {
			t.Errorf("current.tmp left behind (err %v), want removed", err)
		}
	})
}

// TestReleaseSwitchPreservesShared verifies that switching versions
// never touches the instance shared directory.
func TestReleaseSwitchPreservesShared(t *testing.T) {
	stubBaselineLinux(t)
	requireSymlinks(t)
	base := t.TempDir()
	rel1 := seedRelease(t, base, "1.0.0-1")
	rel2 := seedRelease(t, base, "1.0.0-2")
	shared := filepath.Join(base, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatalf("mkdir shared: %v", err)
	}
	seedFile(t, filepath.Join(shared, "config.json"), `{"port":8080}`)
	seedFile(t, filepath.Join(shared, "data.db"), "persistent")
	current := filepath.Join(base, "current")
	m := NewReleaseSwitch()

	checkShared := func() {
		t.Helper()
		if got := fileContent(t, filepath.Join(shared, "config.json")); got != `{"port":8080}` {
			t.Errorf("shared config = %q, want unchanged", got)
		}
		if got := fileContent(t, filepath.Join(shared, "data.db")); got != "persistent" {
			t.Errorf("shared data = %q, want unchanged", got)
		}
	}

	if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
		"release": rel1, "current": current,
	}), nil); err != nil {
		t.Fatalf("switch to rel1: %v", err)
	}
	checkShared()

	t.Run("second version", func(t *testing.T) {
		skipSymlinkReplaceOnWindows(t)
		if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
			"release": rel2, "current": current,
		}), nil); err != nil {
			t.Fatalf("switch to rel2: %v", err)
		}
		if target := linkTarget(t, current); target != rel2 {
			t.Errorf("current -> %q, want %q", target, rel2)
		}
		checkShared()
	})
}

// TestReleaseSwitchMissingRelease verifies that a missing (or
// non-directory) release is rejected before any symlink is touched.
func TestReleaseSwitchMissingRelease(t *testing.T) {
	stubBaselineLinux(t)
	base := t.TempDir()
	current := filepath.Join(base, "current")
	var calls int
	stubSwitchFn(t, func(release, current string) error {
		calls++
		return nil
	})
	m := NewReleaseSwitch()

	missing := filepath.Join(base, "releases", "9.9.9-9")
	if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
		"release": missing, "current": current,
	}), nil); err == nil {
		t.Fatal("missing release should fail")
	}

	// A regular file is not a valid release either.
	notDir := filepath.Join(base, "releases", "file")
	if err := os.MkdirAll(filepath.Dir(notDir), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	seedFile(t, notDir, "x")
	if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{
		"release": notDir, "current": current,
	}), nil); err == nil {
		t.Fatal("non-directory release should fail")
	}

	// Missing fields and malformed args fail closed.
	for _, args := range []json.RawMessage{
		mustArgs(t, map[string]string{}),
		mustArgs(t, map[string]string{"release": missing}),
		mustArgs(t, map[string]string{"current": current}),
		json.RawMessage(`{`),
	} {
		if _, err := m.Execute(context.Background(), args, nil); err == nil {
			t.Errorf("Execute(%s) = nil, want error", args)
		}
	}

	if calls != 0 {
		t.Errorf("switchFn calls = %d, want 0 for invalid args", calls)
	}
	if _, err := os.Lstat(current); !os.IsNotExist(err) {
		t.Errorf("current created despite failure (err %v)", err)
	}
}

// TestReleaseSwitchCallsSwitchFn verifies the module orchestration with
// a mock: exact (release, current) arguments, result JSON, progress
// line, and error propagation without touching current on failure.
func TestReleaseSwitchCallsSwitchFn(t *testing.T) {
	stubBaselineLinux(t)
	base := t.TempDir()
	rel := seedRelease(t, base, "1.0.0-1")
	current := filepath.Join(base, "current")
	m := NewReleaseSwitch()
	args := mustArgs(t, map[string]string{"release": rel, "current": current})

	t.Run("success", func(t *testing.T) {
		type call struct{ release, current string }
		var calls []call
		stubSwitchFn(t, func(release, current string) error {
			calls = append(calls, call{release, current})
			return nil
		})
		var lines []string
		raw, err := m.Execute(context.Background(), args, func(line string) {
			lines = append(lines, line)
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		want := []call{{rel, current}}
		if len(calls) != 1 || calls[0] != want[0] {
			t.Errorf("switchFn calls = %v, want %v", calls, want)
		}
		if gotCurrent, gotRelease := releaseResult(t, raw); gotCurrent != current || gotRelease != rel {
			t.Errorf("result = (%q, %q), want (%q, %q)", gotCurrent, gotRelease, current, rel)
		}
		if len(lines) != 1 || !strings.Contains(lines[0], rel) {
			t.Errorf("emitted %q, want one line mentioning the release", lines)
		}
	})

	t.Run("failure", func(t *testing.T) {
		boom := errors.New("boom")
		stubSwitchFn(t, func(release, current string) error { return boom })
		if _, err := m.Execute(context.Background(), args, nil); !errors.Is(err, boom) {
			t.Errorf("Execute = %v, want wrapped boom", err)
		}
		if _, err := os.Lstat(current); !os.IsNotExist(err) {
			t.Errorf("current created despite switch failure (err %v)", err)
		}
	})
}

// TestReleaseSwitchStaleTmp verifies that a leftover current.tmp from
// a crashed previous run does not block the switch.
func TestReleaseSwitchStaleTmp(t *testing.T) {
	stubBaselineLinux(t)
	requireSymlinks(t)
	base := t.TempDir()
	rel1 := seedRelease(t, base, "1.0.0-1")
	rel2 := seedRelease(t, base, "1.0.0-2")
	current := filepath.Join(base, "current")
	if err := os.Symlink(rel1, current+".tmp"); err != nil {
		t.Fatalf("seed stale tmp: %v", err)
	}

	raw, err := NewReleaseSwitch().Execute(context.Background(), mustArgs(t, map[string]string{
		"release": rel2, "current": current,
	}), nil)
	if err != nil {
		t.Fatalf("Execute with stale tmp: %v", err)
	}
	if _, gotRelease := releaseResult(t, raw); gotRelease != rel2 {
		t.Errorf("result release = %q, want %q", gotRelease, rel2)
	}
	if target := linkTarget(t, current); target != rel2 {
		t.Errorf("current -> %q, want %q", target, rel2)
	}
	if _, err := os.Lstat(current + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("stale current.tmp still present (err %v)", err)
	}
}

func TestReleaseSwitchUnsupportedPlatform(t *testing.T) {
	orig := baselineGOOS
	baselineGOOS = "windows"
	t.Cleanup(func() { baselineGOOS = orig })
	args := mustArgs(t, map[string]string{"release": "/opt/opsx/apps/x/releases/1.0.0-1", "current": "/opt/opsx/apps/x/current"})
	if _, err := NewReleaseSwitch().Execute(context.Background(), args, nil); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("Execute = %v, want ErrUnsupportedPlatform", err)
	}
}
