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

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// NewNodeKey generates a new ECDSA P-256 private key for a node.
func NewNodeKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// NewCSR creates a new CSR (in DER format) for the given key.
func NewCSR(key *ecdsa.PrivateKey) ([]byte, error) {
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "placeholder",
		},
	}
	return x509.CreateCertificateRequest(rand.Reader, template, key)
}

// MarshalKeyPEM encodes an ECDSA private key to PEM format.
func MarshalKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal EC private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}), nil
}

// ParseKeyPEM parses a PEM-encoded ECDSA private key.
func ParseKeyPEM(b []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if block.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// SignNode signs a node certificate using the CA.
// The CSR must be in DER format and signed with an ECDSA P-256 key.
// The certificate's CN is set to nodeID and OU to role.
func (ca *CA) SignNode(csrDER []byte, nodeID string, role Role, ttl time.Duration, now time.Time) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}

	// Verify CSR signature
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid CSR signature: %w", err)
	}

	// Check key type - must be ECDSA P-256
	pubKey, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrUnsupportedKey
	}
	if pubKey.Curve != elliptic.P256() {
		return nil, ErrUnsupportedKey
	}

	serialNumber, err := randomSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:         nodeID,
			OrganizationalUnit: []string{string(role)},
		},
		NotBefore:             now.Add(-ClockSkewAllowance),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("create node certificate: %w", err)
	}

	return x509.ParseCertificate(certDER)
}

// NodeFromCert extracts the nodeID and role from a node certificate.
// Returns ErrNotNodeCert if the certificate is not a valid node certificate.
func NodeFromCert(cert *x509.Certificate) (nodeID string, role Role, err error) {
	if cert.Subject.CommonName == "" {
		return "", "", ErrNotNodeCert
	}

	if len(cert.Subject.OrganizationalUnit) == 0 {
		return "", "", ErrNotNodeCert
	}

	r := Role(cert.Subject.OrganizationalUnit[0])
	if r != RoleAgent && r != RoleRelay {
		return "", "", ErrNotNodeCert
	}

	return cert.Subject.CommonName, r, nil
}
