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
	"strings"
	"testing"
	"time"
)

// stubDownloader records the last Fetch call and returns a canned error.
type stubDownloader struct {
	calls int
	sha   string
	size  int64
	dest  string
	err   error
}

func (s *stubDownloader) Fetch(_ context.Context, sha string, size int64, dest string) error {
	s.calls++
	s.sha, s.size, s.dest = sha, size, dest
	return s.err
}

func TestArtifactFetchModule(t *testing.T) {
	dl := &stubDownloader{}
	m := NewArtifactFetch(dl)
	if m.Name() != "artifact.fetch" {
		t.Errorf("Name = %q, want artifact.fetch", m.Name())
	}
	if m.DefaultTimeout() != 30*time.Minute {
		t.Errorf("DefaultTimeout = %s, want 30m", m.DefaultTimeout())
	}

	sha := strings.Repeat("ab", 32)
	args := mustArgs(t, map[string]any{"sha256": sha, "size": 123, "dest": "/tmp/artifact.bin"})
	var lines []string
	res, err := m.Execute(context.Background(), args, func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if dl.calls != 1 || dl.sha != sha || dl.size != 123 || dl.dest != "/tmp/artifact.bin" {
		t.Errorf("Fetch called with (%q, %d, %q), calls=%d", dl.sha, dl.size, dl.dest, dl.calls)
	}
	var out struct {
		SHA256 string `json:"sha256"`
		Dest   string `json:"dest"`
		Size   int64  `json:"size"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatalf("parse result: %v", err)
	}
	if out.SHA256 != sha || out.Dest != "/tmp/artifact.bin" || out.Size != 123 {
		t.Errorf("result = %+v", out)
	}
	if len(lines) == 0 {
		t.Error("expected a progress line")
	}
}

func TestArtifactFetchArgsValidation(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	cases := []struct {
		name string
		args json.RawMessage
	}{
		{"bad JSON", json.RawMessage(`{`)},
		{"missing sha256", mustArgs(t, map[string]any{"size": 1, "dest": "/tmp/x"})},
		{"missing dest", mustArgs(t, map[string]any{"sha256": sha, "size": 1})},
		{"zero size", mustArgs(t, map[string]any{"sha256": sha, "size": 0, "dest": "/tmp/x"})},
		{"negative size", mustArgs(t, map[string]any{"sha256": sha, "size": -1, "dest": "/tmp/x"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dl := &stubDownloader{}
			if _, err := NewArtifactFetch(dl).Execute(context.Background(), tc.args, nil); err == nil {
				t.Error("Execute accepted invalid args")
			}
			if dl.calls != 0 {
				t.Errorf("Fetch called %d times, want 0", dl.calls)
			}
		})
	}
}

func TestArtifactFetchDownloaderError(t *testing.T) {
	dl := &stubDownloader{err: errors.New("boom")}
	args := mustArgs(t, map[string]any{"sha256": strings.Repeat("ab", 32), "size": 1, "dest": "/tmp/x"})
	_, err := NewArtifactFetch(dl).Execute(context.Background(), args, nil)
	if !errors.Is(err, dl.err) {
		t.Errorf("Execute error = %v, want wrapped boom", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dl2 := &stubDownloader{}
	if _, err := NewArtifactFetch(dl2).Execute(ctx, args, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled Execute error = %v, want context.Canceled", err)
	}
	if dl2.calls != 0 {
		t.Errorf("Fetch called %d times on cancelled ctx, want 0", dl2.calls)
	}
}

func TestArtifactFetchPolicyDest(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("ab", 32)
	fetchArgs := func(dest string) json.RawMessage {
		return mustArgs(t, map[string]any{"sha256": sha, "size": 1, "dest": dest})
	}

	r := NewRegistry("manage", nil, []string{dir}, "opsx-")
	if err := r.CheckPolicy("artifact.fetch", fetchArgs(filepath.Join(dir, "sub", "artifact.bin"))); err != nil {
		t.Errorf("dest inside writable: %v", err)
	}
	for _, dest := range []string{
		filepath.Join(dir, "..", "evil.bin"),
		filepath.Join(dir, "sub", "..", "..", "evil.bin"),
		"/etc/cron.d/evil",
	} {
		if err := r.CheckPolicy("artifact.fetch", fetchArgs(dest)); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("dest %q = %v, want ErrPolicyDenied", dest, err)
		}
	}
	if err := r.CheckPolicy("artifact.fetch", json.RawMessage(`{}`)); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("missing dest = %v, want ErrPolicyDenied", err)
	}
	if err := r.CheckPolicy("artifact.fetch", json.RawMessage(`{`)); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("bad JSON = %v, want ErrPolicyDenied", err)
	}

	monitor := NewRegistry("monitor", nil, []string{dir}, "opsx-")
	if err := monitor.CheckPolicy("artifact.fetch", fetchArgs(filepath.Join(dir, "x"))); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("monitor mode = %v, want ErrPolicyDenied", err)
	}

	allowlist := NewRegistry("manage", []string{"file.write"}, []string{dir}, "opsx-")
	if err := allowlist.CheckPolicy("artifact.fetch", fetchArgs(filepath.Join(dir, "x"))); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("allowlist without artifact.fetch = %v, want ErrPolicyDenied", err)
	}
}
