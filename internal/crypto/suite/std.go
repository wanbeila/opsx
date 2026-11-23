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

package suite

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
)

// stdSuite is the Go standard library: SHA-256, Ed25519, and TLS 1.3.
type stdSuite struct{}

func (stdSuite) Name() string { return nameStd }

// ServerTLS returns a TLS 1.3 server config that presents cert.
// A certificate with no chain and no private key is left unset so
// callers can reuse the config as a TLS 1.3 client base. Client
// authentication policy stays with the caller, which owns the CA pool.
func (stdSuite) ServerTLS(cert tls.Certificate) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if len(cert.Certificate) > 0 || cert.PrivateKey != nil {
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// Hash returns the SHA-256 digest of data.
func (stdSuite) Hash(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// Sign returns an Ed25519 signature over data as given.
func (stdSuite) Sign(key ed25519.PrivateKey, data []byte) []byte {
	return ed25519.Sign(key, data)
}
