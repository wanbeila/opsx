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

// Package seal implements envelope encryption with AES-256-GCM.
//
// Blob format (version 0x01):
//
//	0x01 | nonceK (12 bytes) | wrappedDEK (48 bytes) | nonceD (12 bytes) | ciphertext+tag (≥16 bytes)
//
// The data key (DEK) is encrypted with the master key (KEK) using GCM,
// and the plaintext is encrypted with the DEK using GCM. Both layers
// use the caller-supplied AAD.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	versionByte = 0x01
	nonceSize   = 12
	keySize     = 32
	gcmTagSize  = 16 // AES-GCM authentication tag size
	// Header: version(1) + nonceK(12) + wrappedDEK(48) + nonceD(12) = 73
	headerSize = 1 + nonceSize + keySize + gcmTagSize + nonceSize
)

// ErrDecrypt is returned when decryption fails due to tampering,
// wrong key, or mismatched AAD.
var ErrDecrypt = errors.New("seal: decrypt failed")

// Seal encrypts plaintext under key k with additional authenticated data aad.
//
// It generates a random 32-byte data encryption key (DEK), encrypts the
// plaintext with the DEK using AES-256-GCM, then encrypts the DEK with
// the master key k using AES-256-GCM. Both GCM layers use aad.
func Seal(k Key, plaintext, aad []byte) ([]byte, error) {
	// Generate a random data encryption key.
	var dek [keySize]byte
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return nil, fmt.Errorf("seal: generate dek: %w", err)
	}

	// Encrypt the plaintext with the DEK.
	ciphertext, nonceD, err := gcmEncrypt(dek[:], plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("seal: encrypt data: %w", err)
	}

	// Encrypt the DEK with the master key.
	wrappedDEK, nonceK, err := gcmEncrypt(k[:], dek[:], aad)
	if err != nil {
		return nil, fmt.Errorf("seal: wrap dek: %w", err)
	}

	// Assemble the blob: version | nonceK | wrappedDEK | nonceD | ciphertext
	blob := make([]byte, 0, 1+nonceSize+len(wrappedDEK)+nonceSize+len(ciphertext))
	blob = append(blob, versionByte)
	blob = append(blob, nonceK...)
	blob = append(blob, wrappedDEK...)
	blob = append(blob, nonceD...)
	blob = append(blob, ciphertext...)

	return blob, nil
}

// Open decrypts blob using key k with additional authenticated data aad.
//
// It returns ErrDecrypt if the blob format is invalid, the key is wrong,
// the AAD does not match, or the data has been tampered with.
func Open(k Key, blob, aad []byte) ([]byte, error) {
	// Minimum size: version(1) + nonceK(12) + wrappedDEK(48) + nonceD(12) + tag(16) = 89
	minSize := 1 + nonceSize + (keySize + gcmTagSize) + nonceSize + gcmTagSize
	if len(blob) < minSize {
		return nil, ErrDecrypt
	}

	if blob[0] != versionByte {
		return nil, ErrDecrypt
	}

	off := 1
	nonceK := blob[off : off+nonceSize]
	off += nonceSize

	wrappedDEK := blob[off : off+keySize+gcmTagSize] // DEK(32) + GCM tag(16) = 48
	off += keySize + gcmTagSize

	nonceD := blob[off : off+nonceSize]
	off += nonceSize

	ciphertext := blob[off:]

	// Decrypt the DEK with the master key.
	dek, err := gcmDecrypt(k[:], wrappedDEK, nonceK, aad)
	if err != nil {
		return nil, ErrDecrypt
	}

	// Decrypt the plaintext with the DEK.
	plaintext, err := gcmDecrypt(dek, ciphertext, nonceD, aad)
	if err != nil {
		return nil, ErrDecrypt
	}

	return plaintext, nil
}

// gcmEncrypt encrypts plaintext with key using AES-256-GCM.
// Returns ciphertext (with appended GCM tag) and the random nonce.
func gcmEncrypt(key, plaintext, aad []byte) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}

	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// gcmDecrypt decrypts ciphertext (with appended GCM tag) using key and nonce.
func gcmDecrypt(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nonce, ciphertext, aad)
}
