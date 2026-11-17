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

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomicReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")

	// Write initial content.
	if err := WriteFileAtomic(path, []byte("hello"), 0644); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Overwrite with new content.
	if err := WriteFileAtomic(path, []byte("world"), 0644); err != nil {
		t.Fatalf("second write: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "world" {
		t.Fatalf("got %q, want %q", data, "world")
	}
}

func TestWriteFileAtomicKeepsOriginalOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")

	// Write initial content.
	original := []byte("original")
	if err := WriteFileAtomic(path, original, 0644); err != nil {
		t.Fatalf("initial write: %v", err)
	}

	// Inject a failing rename function.
	oldRename := renameFn
	renameFn = func(_, _ string) error {
		return errors.New("simulated rename failure")
	}
	defer func() { renameFn = oldRename }()

	// Attempt to overwrite — should fail.
	err := WriteFileAtomic(path, []byte("new content"), 0644)
	if err == nil {
		t.Fatal("expected error from WriteFileAtomic, got nil")
	}

	// Original content must be preserved.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read original: %v", err)
	}
	if string(data) != "original" {
		t.Fatalf("original corrupted: got %q, want %q", data, "original")
	}

	// No temp files should be left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "test.txt" {
			t.Fatalf("unexpected leftover file: %s", e.Name())
		}
	}
}
