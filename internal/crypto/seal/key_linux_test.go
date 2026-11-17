// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package seal

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCreatedKeyFileIs0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")

	if _, err := LoadOrCreateKey(path, true); err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}

	mode := info.Mode().Perm()
	if mode != 0600 {
		t.Fatalf("file mode = %o, want 0600", mode)
	}

	// Also verify via syscall that owner can read/write.
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		t.Fatalf("syscall stat: %v", err)
	}
	if stat.Mode&0777 != 0600 {
		t.Fatalf("syscall mode = %o, want 0600", stat.Mode&0777)
	}
}
