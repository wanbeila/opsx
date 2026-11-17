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

// Package keyfile implements passphrase-protected export and import of
// the master key for offline custody.
//
// Backup format (4 lines, trailing newline):
//
//	opsx-key-backup-v1
//	<salt_hex>           // 16 random bytes, hex encoded
//	<nonce_hex>          // 12 random bytes, hex encoded
//	<ciphertext_base64>  // AES-256-GCM of the 32-byte key, standard base64
//
// The passphrase is stretched with Argon2id (time=3, memory=64 MiB,
// threads=4, keyLen=32) into the AES-256 key, matching the parameters
// used for password hashing in internal/auth.
package keyfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"golang.org/x/crypto/argon2"
)

const (
	header = "opsx-key-backup-v1"

	saltLen  = 16
	nonceLen = 12

	argon2Time    = 3
	argon2Memory  = 64 * 1024 // KiB (64 MiB)
	argon2Threads = 4
	argon2KeyLen  = 32
)

// Export encrypts key under passphrase with AES-256-GCM, using a key
// derived from passphrase via Argon2id with a fresh random salt, and
// returns the 4-line backup format described in the package comment.
func Export(key seal.Key, passphrase string) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("keyfile: generate salt: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("keyfile: generate nonce: %w", err)
	}

	dk := argon2.IDKey([]byte(passphrase), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, fmt.Errorf("keyfile: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keyfile: new gcm: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, key[:], nil)

	out := header + "\n" +
		hex.EncodeToString(salt) + "\n" +
		hex.EncodeToString(nonce) + "\n" +
		base64.StdEncoding.EncodeToString(ciphertext) + "\n"
	return []byte(out), nil
}
