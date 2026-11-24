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

package pkgsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

// GenerateKeyPair returns a new ed25519 signing key pair.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pkgsign: generate key pair: %w", err)
	}
	return pub, priv, nil
}

// EncodePublicPEM encodes pub as a PKIX "PUBLIC KEY" PEM block.
func EncodePublicPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pkgsign: invalid public key size %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("pkgsign: marshal public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// EncodePrivatePEM encodes priv as a PKCS#8 "PRIVATE KEY" PEM block.
func EncodePrivatePEM(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pkgsign: invalid private key size %d", len(priv))
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("pkgsign: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivatePEM decodes a PKCS#8 "PRIVATE KEY" PEM block and returns
// the ed25519 private key. Any other key type is rejected.
func ParsePrivatePEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("pkgsign: invalid private key PEM")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("pkgsign: unexpected PEM type %q", block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pkgsign: parse private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("pkgsign: private key type %T is not ed25519", key)
	}
	return priv, nil
}

func signingKeyAAD(keyID string) []byte {
	return []byte("opsx:signing-key:" + keyID)
}

// SealPrivateKey encrypts priv under the master key. keyID is bound as
// additional authenticated data, so opening with a different id fails.
func SealPrivateKey(master seal.Key, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pkgsign: invalid private key size %d", len(priv))
	}
	sealed, err := seal.Seal(master, priv, signingKeyAAD(keyID))
	if err != nil {
		return nil, fmt.Errorf("pkgsign: seal signing key: %w", err)
	}
	return sealed, nil
}

// OpenPrivateKey decrypts a blob produced by SealPrivateKey. A wrong
// master key or keyID returns seal.ErrDecrypt.
func OpenPrivateKey(master seal.Key, keyID string, sealed []byte) (ed25519.PrivateKey, error) {
	raw, err := seal.Open(master, sealed, signingKeyAAD(keyID))
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("pkgsign: sealed signing key has size %d", len(raw))
	}
	out := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(out, raw)
	return out, nil
}
