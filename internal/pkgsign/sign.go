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

// Package pkgsign implements ed25519 signing and verification for opsx
// installation packages. The signature covers the SHA-256 digest of the
// whole .opsx archive, a superset of the spec-required coverage of
// package.yaml/artifacts.lock/scripts/ (templates are protected too).
package pkgsign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

var (
	// ErrBadSignature is returned when the signature file is malformed or
	// the signature does not verify against the archive.
	ErrBadSignature = errors.New("bad package signature")
	// ErrKeyMismatch is returned when the signature file's key_id does not
	// match the provided public key.
	ErrKeyMismatch = errors.New("signature key mismatch")
)

// Trust is the trust level of an imported package. M2 simplifies the
// spec's official/customer distinction to two levels; key ownership is
// managed uniformly through the trusted keys table.
type Trust string

const (
	// TrustSigned marks a package verified against a trusted key.
	TrustSigned Trust = "signed"
	// TrustUnsigned marks a package imported without a signature.
	TrustUnsigned Trust = "unsigned"
)

// KeyID returns the identifier of a public key: hex(sha256(pub)[:8]).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// signatureFile is the JSON format of a package .sig file:
// {"v":1,"key_id":"<hex16>","sig":"<base64>"}.
type signatureFile struct {
	V     int    `json:"v"`
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// Sign signs the SHA-256 digest of archive with priv and returns the
// serialized JSON signature file.
func Sign(archive []byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pkgsign: invalid private key size %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(archive)
	sig := ed25519.Sign(priv, sum[:])
	return json.Marshal(signatureFile{
		V:     1,
		KeyID: KeyID(pub),
		Sig:   base64.StdEncoding.EncodeToString(sig),
	})
}

// Verify checks sigFile against archive using pub. It returns
// ErrKeyMismatch when the file's key_id differs from KeyID(pub), and
// ErrBadSignature for malformed files or failed signature verification.
func Verify(archive, sigFile []byte, pub ed25519.PublicKey) error {
	var f signatureFile
	if err := json.Unmarshal(sigFile, &f); err != nil {
		return fmt.Errorf("pkgsign: parse signature file: %w: %v", ErrBadSignature, err)
	}
	if f.V != 1 {
		return fmt.Errorf("pkgsign: unsupported signature version %d: %w", f.V, ErrBadSignature)
	}
	if f.KeyID != KeyID(pub) {
		return fmt.Errorf("pkgsign: signature key %q does not match public key: %w", f.KeyID, ErrKeyMismatch)
	}
	sig, err := base64.StdEncoding.DecodeString(f.Sig)
	if err != nil {
		return fmt.Errorf("pkgsign: decode signature: %w: %v", ErrBadSignature, err)
	}
	sum := sha256.Sum256(archive)
	if !ed25519.Verify(pub, sum[:], sig) {
		return ErrBadSignature
	}
	return nil
}
