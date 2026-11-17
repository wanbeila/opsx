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
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateKeyCreatesWhenAllowed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")

	// First call creates the key.
	k1, err := LoadOrCreateKey(path, true)
	if err != nil {
		t.Fatalf("LoadOrCreateKey (create): %v", err)
	}

	// Second call loads the same key.
	k2, err := LoadOrCreateKey(path, true)
	if err != nil {
		t.Fatalf("LoadOrCreateKey (load): %v", err)
	}

	if k1 != k2 {
		t.Fatal("second load returned a different key")
	}
}

func TestLoadOrCreateKeyRefusesWhenNotAllowed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")

	// Ensure env var is not set.
	t.Setenv("OPSX_MASTER_KEY", "")

	_, err := LoadOrCreateKey(path, false)
	if !errors.Is(err, ErrNoMasterKey) {
		t.Fatalf("expected ErrNoMasterKey, got %v", err)
	}
}

func TestLoadKeyFromEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")

	// Generate a key and encode it.
	var expected Key
	if _, err := io.ReadFull(rand.Reader, expected[:]); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(expected[:])

	// Set env var — should take priority over file.
	t.Setenv("OPSX_MASTER_KEY", encoded)

	got, err := LoadOrCreateKey(path, false)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}

	if got != expected {
		t.Fatal("key from env does not match expected")
	}
}

func TestLoadKeyRejectsShortKey(t *testing.T) {
	// 16 bytes instead of 32.
	short := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, short); err != nil {
		t.Fatalf("generate: %v", err)
	}
	encoded := base64.StdEncoding.EncodeToString(short)

	t.Setenv("OPSX_MASTER_KEY", encoded)

	dir := t.TempDir()
	path := filepath.Join(dir, "master.key")

	_, err := LoadOrCreateKey(path, false)
	if err == nil {
		t.Fatal("expected error for short key, got nil")
	}
}
