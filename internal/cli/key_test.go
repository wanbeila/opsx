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

package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

func TestKeySplitAndCombine(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "master.key")
	var key seal.Key
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key[:])
	if err := os.WriteFile(keyFile, []byte(encoded), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	shares := []string{
		filepath.Join(dir, "share-a"),
		filepath.Join(dir, "share-b"),
		filepath.Join(dir, "share-c"),
	}
	stdout, stderr := runKey(t, append([]string{
		"key", "split", "--threshold", "2", "--master-key-file", keyFile,
	}, shares...))
	if strings.ContainsAny(stdout, "0123456789") {
		t.Fatalf("stdout printed a share count: %q", stdout)
	}
	if strings.Contains(stdout, encoded) || strings.Contains(stderr, encoded) {
		t.Fatal("master key appeared on the console")
	}
	for _, path := range shares {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if bytes.Contains([]byte(stdout), body) || bytes.Contains([]byte(stderr), body) {
			t.Fatalf("share %s was printed", path)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %o, want 0600", path, info.Mode().Perm())
			}
		}
	}

	restored := filepath.Join(dir, "restored.key")
	combineOut, combineErr := runKey(t, []string{"key", "combine", "--output", restored, shares[0], shares[2]})
	if strings.Contains(combineOut, encoded) || strings.Contains(combineErr, encoded) {
		t.Fatal("combined key appeared on the console")
	}
	got, err := os.ReadFile(restored)
	if err != nil {
		t.Fatalf("read restored: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(got))
	if err != nil {
		t.Fatalf("decode restored: %v", err)
	}
	if !bytes.Equal(decoded, key[:]) {
		t.Fatal("combined key does not match")
	}
	info, err := os.Stat(restored)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("restored mode = %o, want 0600", info.Mode().Perm())
	}

	cmd := NewServerCommand()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"key", "combine", "--output", filepath.Join(dir, "short.key"), shares[1]})
	err = cmd.Execute()
	if err == nil || err.Error() != "主密钥分片不足" {
		t.Fatalf("one share error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "short.key")); !os.IsNotExist(statErr) {
		t.Fatal("short combine wrote a key file")
	}
}

func runKey(t *testing.T, args []string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := NewServerCommand()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("opsx %s: %v\nstderr: %s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), stderr.String()
}
