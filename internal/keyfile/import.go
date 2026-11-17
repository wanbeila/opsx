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

package keyfile

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"golang.org/x/crypto/argon2"
)

// ErrWrongPassphrase is returned when the backup cannot be decrypted
// with the supplied passphrase, either because the passphrase is wrong
// or because the ciphertext has been tampered with.
var ErrWrongPassphrase = errors.New("keyfile: wrong passphrase")

// gcmTagSize is the AES-GCM authentication tag size in bytes.
const gcmTagSize = 16

// Import parses a backup produced by Export, derives the AES-256 key
// from passphrase via Argon2id with the stored salt, and decrypts the
// master key. A wrong passphrase (or tampered ciphertext) yields
// ErrWrongPassphrase; a malformed backup yields a descriptive error.
func Import(data []byte, passphrase string) (seal.Key, error) {
	var key seal.Key

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 4 {
		return key, fmt.Errorf("keyfile: invalid backup: expected 4 lines, got %d", len(lines))
	}
	if lines[0] != header {
		return key, fmt.Errorf("keyfile: invalid backup: unsupported header %q", lines[0])
	}

	salt, err := hex.DecodeString(lines[1])
	if err != nil {
		return key, fmt.Errorf("keyfile: invalid backup: bad salt hex: %w", err)
	}
	if len(salt) != saltLen {
		return key, fmt.Errorf("keyfile: invalid backup: salt must be %d bytes, got %d", saltLen, len(salt))
	}

	nonce, err := hex.DecodeString(lines[2])
	if err != nil {
		return key, fmt.Errorf("keyfile: invalid backup: bad nonce hex: %w", err)
	}
	if len(nonce) != nonceLen {
		return key, fmt.Errorf("keyfile: invalid backup: nonce must be %d bytes, got %d", nonceLen, len(nonce))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil {
		return key, fmt.Errorf("keyfile: invalid backup: bad ciphertext base64: %w", err)
	}
	if len(ciphertext) < gcmTagSize {
		return key, fmt.Errorf("keyfile: invalid backup: ciphertext too short (%d bytes)", len(ciphertext))
	}

	dk := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	block, err := aes.NewCipher(dk)
	if err != nil {
		return key, fmt.Errorf("keyfile: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return key, fmt.Errorf("keyfile: new gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return key, ErrWrongPassphrase
	}
	if len(plaintext) != len(key) {
		return key, fmt.Errorf("keyfile: invalid backup: decrypted key must be %d bytes, got %d", len(key), len(plaintext))
	}
	copy(key[:], plaintext)
	return key, nil
}
