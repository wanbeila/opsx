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

package seal

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFileSourceUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	want := bytes.Repeat([]byte{0xAB}, 32)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	got, err := FileSource(path).Unwrap(context.Background())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Unwrap = %x, want the 32 bytes from the file", got)
	}
}

func TestEnvSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	fileKey := bytes.Repeat([]byte{0x11}, 32)
	if err := os.WriteFile(path, fileKey, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	const envName = "OPSX_MASTER_KEY_SOURCE_TEST"
	envKey := []byte("from-the-environment")
	t.Setenv(envName, string(envKey))

	got, err := EnvSource(envName).Unwrap(context.Background())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, envKey) {
		t.Fatalf("Unwrap = %q, want the environment value", got)
	}
	if bytes.Equal(got, fileKey) {
		t.Fatal("explicit env source returned the file key")
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatalf("key file should still be unused and readable: %v", err)
	}
}
