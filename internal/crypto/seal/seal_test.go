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
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func randomKey(t *testing.T) Key {
	t.Helper()
	var k Key
	if _, err := io.ReadFull(rand.Reader, k[:]); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := randomKey(t)
	plaintext := []byte("hello, envelope encryption")
	aad := []byte("context-v1")

	blob, err := Seal(k, plaintext, aad)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	got, err := Open(k, blob, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}
}

func TestOpenRejectsTamperedBlob(t *testing.T) {
	k := randomKey(t)
	blob, err := Seal(k, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Flip the last byte.
	blob[len(blob)-1] ^= 0xff

	_, err = Open(k, blob, []byte("aad"))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestOpenRejectsWrongAAD(t *testing.T) {
	k := randomKey(t)
	blob, err := Seal(k, []byte("secret"), []byte("correct-aad"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = Open(k, blob, []byte("wrong-aad"))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	k1 := randomKey(t)
	k2 := randomKey(t)
	blob, err := Seal(k1, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = Open(k2, blob, []byte("aad"))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestSealIsRandomized(t *testing.T) {
	k := randomKey(t)
	plaintext := []byte("same plaintext")
	aad := []byte("aad")

	blob1, err := Seal(k, plaintext, aad)
	if err != nil {
		t.Fatalf("Seal 1: %v", err)
	}

	blob2, err := Seal(k, plaintext, aad)
	if err != nil {
		t.Fatalf("Seal 2: %v", err)
	}

	if bytes.Equal(blob1, blob2) {
		t.Fatal("two Seal calls with the same plaintext produced identical blobs")
	}
}
