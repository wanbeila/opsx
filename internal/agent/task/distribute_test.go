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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDistributeCleansPath(t *testing.T) {
	root := t.TempDir()
	opt := filepath.Join(root, "opt")
	if err := os.MkdirAll(opt, 0o755); err != nil {
		t.Fatal(err)
	}
	// The submitted path sits under opt until ".." is cleaned. A prefix
	// check on the raw string would allow it; Clean must run first.
	submitted := opt + "/../../outside"
	if !strings.HasPrefix(filepath.ToSlash(submitted), filepath.ToSlash(opt)) {
		t.Fatalf("fixture %q does not start with writable %q", submitted, opt)
	}
	cleaned := filepath.Clean(submitted)
	if withinPrefix(cleaned, filepath.Clean(opt)) {
		t.Fatalf("fixture cleaned %q is still inside %q", cleaned, opt)
	}
	if filepath.Base(cleaned) != "outside" {
		t.Fatalf("cleaned base = %q, want outside", filepath.Base(cleaned))
	}

	content := []byte("do-not-write")
	sum := sha256.Sum256(content)
	_, err := NewFileDistribute([]string{opt}).Execute(context.Background(), mustArgs(t, map[string]any{
		"path":    submitted,
		"sha256":  hex.EncodeToString(sum[:]),
		"content": content,
	}), nil)
	if err == nil || err.Error() != "路径不在允许写入的目录内" {
		t.Fatalf("Execute err = %v, want 路径不在允许写入的目录内", err)
	}
	if _, statErr := os.Stat(cleaned); !os.IsNotExist(statErr) {
		t.Fatalf("outside %q stat = %v, want not exist", cleaned, statErr)
	}
}

func TestDistributeWritesInside(t *testing.T) {
	root := t.TempDir()
	opt := filepath.Join(root, "opt")
	if err := os.MkdirAll(opt, 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("distributed-bytes")
	sum := sha256.Sum256(content)
	path := filepath.Join(opt, "sub", "payload.bin")
	mod := NewFileDistribute([]string{opt})
	if mod.Name() != "file.distribute" {
		t.Fatalf("Name = %q, want file.distribute", mod.Name())
	}
	raw, err := mod.Execute(context.Background(), mustArgs(t, map[string]any{
		"path":    path,
		"sha256":  hex.EncodeToString(sum[:]),
		"content": content,
	}), nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("expected a JSON result")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dest: %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("file content = %q, want %q", got, content)
	}
}

func TestDistributeDropsBadHash(t *testing.T) {
	root := t.TempDir()
	opt := filepath.Join(root, "opt")
	if err := os.MkdirAll(opt, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opt, "payload.bin")
	_, err := NewFileDistribute([]string{opt}).Execute(context.Background(), mustArgs(t, map[string]any{
		"path":    path,
		"sha256":  hex.EncodeToString(bytesOf("not-the-content")),
		"content": []byte("actual-content"),
	}), nil)
	if err == nil {
		t.Fatal("expected sha256 mismatch")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("dest %q stat = %v, want not exist", path, statErr)
	}
	entries, readErr := os.ReadDir(opt)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("writable dir still has files after bad hash: %v", entries)
	}
}

func TestDistributeRejectsEmptyWritable(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "opt", "payload.bin")
	_, err := NewFileDistribute(nil).Execute(context.Background(), mustArgs(t, map[string]any{
		"path":    path,
		"sha256":  hex.EncodeToString(bytesOf("x")),
		"content": []byte("x"),
	}), nil)
	if err == nil || err.Error() != "路径不在允许写入的目录内" {
		t.Fatalf("Execute err = %v, want 路径不在允许写入的目录内", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("dest %q stat = %v, want not exist", path, statErr)
	}
}

func TestDistributePolicyRequiresWritablePath(t *testing.T) {
	root := t.TempDir()
	opt := filepath.Join(root, "opt")
	inside := filepath.Join(opt, "a.txt")
	escaped := opt + "/../../outside"

	allowed := NewRegistry("manage", nil, []string{opt}, "opsx-")
	if err := allowed.CheckPolicy("file.distribute", mustArgs(t, map[string]string{"path": inside})); err != nil {
		t.Fatalf("path inside writable dir denied: %v", err)
	}
	if err := allowed.CheckPolicy("file.distribute", mustArgs(t, map[string]string{"path": escaped})); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("escaped path = %v, want ErrPolicyDenied", err)
	}

	empty := NewRegistry("manage", nil, nil, "opsx-")
	if err := empty.CheckPolicy("file.distribute", mustArgs(t, map[string]string{"path": inside})); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("empty writable = %v, want ErrPolicyDenied", err)
	}
}

func bytesOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}
