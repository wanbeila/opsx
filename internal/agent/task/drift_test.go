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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// driftTestResult mirrors the drift.check result JSON without depending
// on the module's internal types.
type driftTestResult struct {
	Mismatches []struct {
		Path      string `json:"path"`
		Expected  string `json:"expected"`
		Actual    string `json:"actual"`
		Content   string `json:"content"`
		Truncated bool   `json:"truncated"`
	} `json:"mismatches"`
	Checked int `json:"checked"`
}

func driftSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeDriftFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func runDriftCheck(t *testing.T, args json.RawMessage, emit func(string)) driftTestResult {
	t.Helper()
	raw, err := NewDriftCheck().Execute(context.Background(), args, emit)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var res driftTestResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	return res
}

func TestDriftCheckTotalBudget(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.env")
	b := filepath.Join(dir, "b.env")
	writeDriftFile(t, a, "AAAAAAAAAA")
	writeDriftFile(t, b, "BBBBBBBBBB")
	args := mustArgs(t, map[string]any{
		"max_total": 8,
		"files": []map[string]string{
			{"path": a, "sha256": driftSHA("nope-a")},
			{"path": b, "sha256": driftSHA("nope-b")},
		},
	})
	res := runDriftCheck(t, args, nil)
	if len(res.Mismatches) != 2 {
		t.Fatalf("mismatches = %d, want 2", len(res.Mismatches))
	}
	bodies := 0
	for _, m := range res.Mismatches {
		bodies += len(m.Content)
		if m.Content == "" && !m.Truncated {
			t.Errorf("path %s dropped content without truncated", m.Path)
		}
	}
	if bodies > 8 {
		t.Errorf("returned content %d bytes, budget 8", bodies)
	}
}

func TestDriftCheckModuleMetadata(t *testing.T) {
	m := NewDriftCheck()
	if m.Name() != "drift.check" {
		t.Errorf("Name = %q, want drift.check", m.Name())
	}
	if m.DefaultTimeout() != 2*time.Minute {
		t.Errorf("DefaultTimeout = %v, want 2m", m.DefaultTimeout())
	}
}

func TestDriftCheckMatch(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.env")
	b := filepath.Join(dir, "b.env")
	writeDriftFile(t, a, "KEY=value-a\n")
	writeDriftFile(t, b, "KEY=value-b\n")

	var lines []string
	args := mustArgs(t, map[string]any{
		"files": []map[string]string{
			{"path": a, "sha256": driftSHA("KEY=value-a\n")},
			{"path": b, "sha256": driftSHA("KEY=value-b\n")},
		},
	})
	raw, err := NewDriftCheck().Execute(context.Background(), args, func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var res driftTestResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if res.Checked != 2 {
		t.Errorf("checked = %d, want 2", res.Checked)
	}
	if len(res.Mismatches) != 0 {
		t.Errorf("mismatches = %+v, want none", res.Mismatches)
	}
	if !strings.Contains(string(raw), `"mismatches":[]`) {
		t.Errorf("mismatches should marshal as [], got %s", raw)
	}
	if len(lines) != 2 {
		t.Fatalf("emitted %d lines, want 2: %v", len(lines), lines)
	}
	for i, line := range lines {
		path := []string{a, b}[i]
		if !strings.Contains(line, path) || !strings.Contains(line, "match") {
			t.Errorf("emit line %q should carry path %q and match", line, path)
		}
		if strings.Contains(line, "value-a") || strings.Contains(line, "value-b") {
			t.Errorf("emit line %q leaks file content", line)
		}
	}
}

func TestDriftCheckMismatch(t *testing.T) {
	dir := t.TempDir()
	edited := filepath.Join(dir, "edited.env")
	matched := filepath.Join(dir, "matched.env")
	writeDriftFile(t, edited, "SECRET-CONFIG-VALUE hand-edited\n")
	writeDriftFile(t, matched, "unchanged\n")

	var lines []string
	args := mustArgs(t, map[string]any{
		"files": []map[string]string{
			{"path": matched, "sha256": driftSHA("unchanged\n")},
			{"path": edited, "sha256": driftSHA("rendered\n")},
			{"path": filepath.Join(dir, "gone.env"), "sha256": driftSHA("missing\n")},
		},
	})
	res := runDriftCheck(t, args, func(line string) { lines = append(lines, line) })
	if res.Checked != 3 {
		t.Errorf("checked = %d, want 3", res.Checked)
	}
	if len(res.Mismatches) != 2 {
		t.Fatalf("mismatches = %+v, want 2", res.Mismatches)
	}
	m := res.Mismatches[0]
	if m.Path != edited {
		t.Errorf("mismatch path = %q, want %q", m.Path, edited)
	}
	if m.Expected != driftSHA("rendered\n") {
		t.Errorf("expected = %q, want hash of rendered content", m.Expected)
	}
	if m.Actual != driftSHA("SECRET-CONFIG-VALUE hand-edited\n") {
		t.Errorf("actual = %q, want hash of on-disk content", m.Actual)
	}
	if m.Content != "SECRET-CONFIG-VALUE hand-edited\n" {
		t.Errorf("content = %q, want the on-disk content", m.Content)
	}
	if m.Truncated {
		t.Error("small file should not be truncated")
	}
	// Progress lines carry path + outcome only, never file content.
	if len(lines) != 3 {
		t.Fatalf("emitted %d lines, want 3: %v", len(lines), lines)
	}
	for _, line := range lines {
		if strings.Contains(line, "SECRET-CONFIG-VALUE") || strings.Contains(line, "hand-edited") {
			t.Errorf("emit line %q leaks file content", line)
		}
		if !strings.Contains(line, "match") && !strings.Contains(line, "mismatch") {
			t.Errorf("emit line %q lacks match/mismatch outcome", line)
		}
	}
}

func TestDriftCheckMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "absent.env")
	args := mustArgs(t, map[string]any{
		"files": []map[string]string{{"path": path, "sha256": driftSHA("expected\n")}},
	})
	res := runDriftCheck(t, args, nil)
	if res.Checked != 1 || len(res.Mismatches) != 1 {
		t.Fatalf("result = %+v, want checked 1 and one mismatch", res)
	}
	m := res.Mismatches[0]
	if m.Path != path || m.Expected != driftSHA("expected\n") {
		t.Errorf("mismatch = %+v, want path/expected preserved", m)
	}
	if m.Actual != "" || m.Content != "" || m.Truncated {
		t.Errorf("missing file mismatch = %+v, want empty actual/content and truncated=false", m)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("drift.check must not create the missing file (stat err = %v)", err)
	}
}

func TestDriftCheckTruncates(t *testing.T) {
	dir := t.TempDir()

	t.Run("explicit max_bytes", func(t *testing.T) {
		path := filepath.Join(dir, "small.env")
		writeDriftFile(t, path, "0123456789abcdef")
		args := mustArgs(t, map[string]any{
			"files":     []map[string]string{{"path": path, "sha256": driftSHA("other")}},
			"max_bytes": 8,
		})
		res := runDriftCheck(t, args, nil)
		m := res.Mismatches[0]
		if m.Content != "01234567" || !m.Truncated {
			t.Errorf("content = %q truncated = %v, want first 8 bytes and truncated=true", m.Content, m.Truncated)
		}
	})

	t.Run("exact limit not truncated", func(t *testing.T) {
		path := filepath.Join(dir, "exact.env")
		writeDriftFile(t, path, "01234567")
		args := mustArgs(t, map[string]any{
			"files":     []map[string]string{{"path": path, "sha256": driftSHA("other")}},
			"max_bytes": 8,
		})
		res := runDriftCheck(t, args, nil)
		m := res.Mismatches[0]
		if m.Content != "01234567" || m.Truncated {
			t.Errorf("content = %q truncated = %v, want full content and truncated=false", m.Content, m.Truncated)
		}
	})

	t.Run("default max_bytes is 256KB", func(t *testing.T) {
		path := filepath.Join(dir, "big.env")
		writeDriftFile(t, path, strings.Repeat("a", 262144+100))
		args := mustArgs(t, map[string]any{
			"files": []map[string]string{{"path": path, "sha256": driftSHA("other")}},
		})
		res := runDriftCheck(t, args, nil)
		m := res.Mismatches[0]
		if len(m.Content) != 262144 || !m.Truncated {
			t.Errorf("content len = %d truncated = %v, want 262144 and truncated=true", len(m.Content), m.Truncated)
		}
	})
}

func TestDriftCheckReadOnly(t *testing.T) {
	dir := t.TempDir()
	matched := filepath.Join(dir, "matched.env")
	edited := filepath.Join(dir, "edited.env")
	writeDriftFile(t, matched, "unchanged\n")
	writeDriftFile(t, edited, "hand-edited\n")

	// Backdate mtimes so any accidental write (even of identical
	// content) is detectable regardless of timestamp resolution.
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, p := range []string{matched, edited} {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatalf("chtimes %s: %v", p, err)
		}
	}
	before := map[string]struct {
		content string
		mtime   time.Time
	}{}
	for _, p := range []string{matched, edited} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		before[p] = struct {
			content string
			mtime   time.Time
		}{string(data), fi.ModTime()}
	}
	entriesBefore, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	args := mustArgs(t, map[string]any{
		"files": []map[string]string{
			{"path": matched, "sha256": driftSHA("unchanged\n")},
			{"path": edited, "sha256": driftSHA("rendered\n")},
			{"path": filepath.Join(dir, "absent.env"), "sha256": driftSHA("x")},
		},
	})
	if _, err := NewDriftCheck().Execute(context.Background(), args, nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	for _, p := range []string{matched, edited} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != before[p].content {
			t.Errorf("%s content changed: %q -> %q", p, before[p].content, data)
		}
		if !fi.ModTime().Equal(before[p].mtime) {
			t.Errorf("%s mtime changed: %v -> %v", p, before[p].mtime, fi.ModTime())
		}
	}
	entriesAfter, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesAfter) != len(entriesBefore) {
		t.Errorf("directory entries changed: %d -> %d (drift.check must not create files)", len(entriesBefore), len(entriesAfter))
	}
}

func TestDriftCheckReadErrorFails(t *testing.T) {
	dir := t.TempDir()
	// A directory cannot be read as a file on any platform; the module
	// must fail closed instead of reporting a mismatch.
	notAFile := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(notAFile, 0o755); err != nil {
		t.Fatal(err)
	}
	args := mustArgs(t, map[string]any{
		"files": []map[string]string{{"path": notAFile, "sha256": driftSHA("x")}},
	})
	raw, err := NewDriftCheck().Execute(context.Background(), args, nil)
	if err == nil {
		t.Fatalf("read error should fail the module, got result %s", raw)
	}
	if raw != nil {
		t.Errorf("result should be nil on error, got %s", raw)
	}
}

func TestDriftCheckInvalidArgs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.env")
	writeDriftFile(t, path, "x")
	for _, args := range []json.RawMessage{
		json.RawMessage(`{`),
		json.RawMessage(`{}`),
		json.RawMessage(`{"files":[]}`),
		mustArgs(t, map[string]any{"files": []map[string]string{{"path": path}}}),
		mustArgs(t, map[string]any{"files": []map[string]string{{"sha256": driftSHA("x")}}}),
	} {
		if _, err := NewDriftCheck().Execute(context.Background(), args, nil); err == nil {
			t.Errorf("args %s should be rejected", args)
		}
	}
}

func TestDriftCheckCancelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.env")
	writeDriftFile(t, path, "x")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	args := mustArgs(t, map[string]any{
		"files": []map[string]string{{"path": path, "sha256": driftSHA("x")}},
	})
	if _, err := NewDriftCheck().Execute(ctx, args, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Execute with cancelled ctx = %v, want context.Canceled", err)
	}
}
