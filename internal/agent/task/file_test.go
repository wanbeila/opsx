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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileWriteRespectsWritablePaths(t *testing.T) {
	dir := t.TempDir()
	r := NewRegistry("manage", nil, []string{dir}, "opsx-")

	inside := filepath.Join(dir, "sub", "a.txt")
	if err := r.CheckPolicy("file.write", mustArgs(t, map[string]string{"path": inside})); err != nil {
		t.Fatalf("path inside writable dir denied: %v", err)
	}

	outside := []string{
		filepath.Join(dir, "..", "evil.txt"),
		filepath.Join(dir, "sub", "..", "..", "evil.txt"),
		filepath.Join(t.TempDir(), "elsewhere.txt"),
		dir + "-evil" + string(filepath.Separator) + "x.txt", // prefix must match on a path boundary
	}
	for _, p := range outside {
		if err := r.CheckPolicy("file.write", mustArgs(t, map[string]string{"path": p})); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("path %q = %v, want ErrPolicyDenied", p, err)
		}
	}

	// file.extract is gated on dest, not src.
	extractArgs := func(dest string) json.RawMessage {
		return mustArgs(t, map[string]string{"src": filepath.Join(dir, "a.tar.gz"), "dest": dest})
	}
	if err := r.CheckPolicy("file.extract", extractArgs(filepath.Join(dir, "out"))); err != nil {
		t.Errorf("extract inside writable dir denied: %v", err)
	}
	if err := r.CheckPolicy("file.extract", extractArgs(filepath.Join(dir, "..", "out"))); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("extract escaping writable dir = %v, want ErrPolicyDenied", err)
	}
}

func TestFileWriteAndExtract(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	t.Run("write content, mode and sha256", func(t *testing.T) {
		var lines []string
		emit := func(line string) { lines = append(lines, line) }

		path := filepath.Join(dir, "hello.txt")
		args := mustArgs(t, map[string]string{"path": path, "content": "hello opsx", "mode": "0600"})
		raw, err := NewFileWrite().Execute(ctx, args, emit)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Path != path {
			t.Errorf("result path = %q, want %q", res.Path, path)
		}
		sum := sha256.Sum256([]byte("hello opsx"))
		if res.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("result sha256 = %q, want %q", res.SHA256, hex.EncodeToString(sum[:]))
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "hello opsx" {
			t.Fatalf("file content = %q, err = %v", data, err)
		}
		if runtime.GOOS != "windows" { // Windows does not track POSIX permission bits
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Errorf("perm = %o, want 0600", perm)
			}
		}
		if len(lines) == 0 {
			t.Error("expected at least one emitted line")
		}

		// Default mode is 0644 when omitted.
		defPath := filepath.Join(dir, "default.txt")
		if _, err := NewFileWrite().Execute(ctx, mustArgs(t, map[string]string{"path": defPath, "content": "d"}), nil); err != nil {
			t.Fatalf("Execute default mode: %v", err)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(defPath)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o644 {
				t.Errorf("default perm = %o, want 0644", perm)
			}
		}
	})

	t.Run("extract round trip", func(t *testing.T) {
		src := filepath.Join(dir, "bundle.tar.gz")
		writeTarGz(t, src, []tarEntry{
			{name: "sub/", flag: tar.TypeDir},
			{name: "sub/a.txt", body: "A", flag: tar.TypeReg},
			{name: "b.txt", body: "B", flag: tar.TypeReg},
		})
		dest := filepath.Join(dir, "out")
		raw, err := NewFileExtract().Execute(ctx, mustArgs(t, map[string]string{"src": src, "dest": dest}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Dest  string `json:"dest"`
			Files int    `json:"files"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Dest != dest || res.Files != 2 {
			t.Errorf("result = %+v, want dest %q files 2", res, dest)
		}
		for name, want := range map[string]string{"sub/a.txt": "A", "b.txt": "B"} {
			data, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
			if err != nil || string(data) != want {
				t.Errorf("%s = %q, err = %v; want %q", name, data, err, want)
			}
		}
	})

	t.Run("malicious entries rejected", func(t *testing.T) {
		cases := [][]tarEntry{
			{{name: "../evil.txt", body: "x", flag: tar.TypeReg}},
			{{name: "sub/../../evil.txt", body: "x", flag: tar.TypeReg}},
			{{name: "/evil.txt", body: "x", flag: tar.TypeReg}},
			{{name: "link", flag: tar.TypeSymlink, link: "../../etc/passwd"}},
		}
		for i, entries := range cases {
			src := filepath.Join(dir, "evil.tar.gz")
			writeTarGz(t, src, entries)
			dest := filepath.Join(dir, "evil-out")
			_, err := NewFileExtract().Execute(ctx, mustArgs(t, map[string]string{"src": src, "dest": dest}), nil)
			if err == nil {
				t.Fatalf("case %d: malicious entry %q accepted", i, entries[0].name)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "evil.txt")); statErr == nil {
				t.Fatalf("case %d: escaped file was created", i)
			}
		}
	})
}

type tarEntry struct {
	name string
	body string
	flag byte
	link string
}

func writeTarGz(t *testing.T, path string, entries []tarEntry) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: e.flag, Linkname: e.link}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %q: %v", e.name, err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatalf("write body %q: %v", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
