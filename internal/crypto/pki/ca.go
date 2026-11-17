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

// Package pki implements the built-in CA and certificate operations for opsx.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Role represents the role of a node in the opsx system.
type Role string

const (
	// RoleAgent is the role for agent nodes.
	RoleAgent Role = "agent"
	// RoleRelay is the role for relay nodes.
	RoleRelay Role = "relay"
)

const (
	// NodeCertTTL is the default validity period for node certificates.
	NodeCertTTL = 30 * 24 * time.Hour
	// ClockSkewAllowance is the backdate applied to NotBefore to tolerate clock skew.
	ClockSkewAllowance = time.Hour
)

var (
	// ErrUnsupportedKey is returned when a CSR uses an unsupported key type.
	ErrUnsupportedKey = errors.New("unsupported key type")
	// ErrNotNodeCert is returned when a certificate is not a valid node certificate.
	ErrNotNodeCert = errors.New("not a node certificate")
)

// CA represents the opsx site CA.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewCA creates a new self-signed CA with ECDSA P-256.
// The CA certificate is valid for 10 years.
func NewCA(now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}

	serialNumber, err := randomSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "opsx site CA",
		},
		NotBefore:             now.Add(-ClockSkewAllowance),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	return &CA{
		Cert: cert,
		Key:  key,
	}, nil
}

// CertPEM returns the CA certificate in PEM format.
func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ca.Cert.Raw,
	})
}

// KeyPEM returns the CA private key in PEM format.
func (ca *CA) KeyPEM() ([]byte, error) {
	return MarshalKeyPEM(ca.Key)
}

// ParseCA parses a CA from PEM-encoded certificate and key.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}

	return &CA{
		Cert: cert,
		Key:  key,
	}, nil
}

// ParseCertPEM parses a PEM-encoded certificate.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Fingerprint returns the SHA-256 fingerprint of a certificate.
// Format: "sha256:" + hex(sha256(cert.Raw))
func Fingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(hash[:])
}

// randomSerialNumber generates a random 128-bit serial number.
func randomSerialNumber() (*big.Int, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, serialNumberLimit)
}
