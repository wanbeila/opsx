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
	"fmt"
	"net"
	"time"
)

// IssueServer issues a server certificate for the given hosts.
// Each host is parsed as an IP address; if it fails, it's treated as a DNS name.
// Returns PEM-encoded certificate and key.
func (ca *CA) IssueServer(hosts []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate server key: %w", err)
	}

	serialNumber, err := randomSerialNumber()
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial number: %w", err)
	}

	var dnsNames []string
	var ipAddresses []net.IP

	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "opsx server",
		},
		NotBefore:             now.Add(-ClockSkewAllowance),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddresses,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("create server certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	keyPEM, err = MarshalKeyPEM(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal server key: %w", err)
	}

	return certPEM, keyPEM, nil
}

// ServerCertNeedsReissue returns true if the server certificate needs to be reissued.
// This happens when the SAN set doesn't match hosts, or when the remaining validity is less than 30 days.
func ServerCertNeedsReissue(cert *x509.Certificate, hosts []string, now time.Time) bool {
	// Check if remaining validity is less than 30 days
	if now.Add(30 * 24 * time.Hour).After(cert.NotAfter) {
		return true
	}

	// Build expected SAN sets
	expectedDNS := make(map[string]bool)
	expectedIPs := make(map[string]bool)
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			expectedIPs[ip.String()] = true
		} else {
			expectedDNS[h] = true
		}
	}

	// Check DNS names
	if len(cert.DNSNames) != len(expectedDNS) {
		return true
	}
	for _, dns := range cert.DNSNames {
		if !expectedDNS[dns] {
			return true
		}
	}

	// Check IP addresses
	if len(cert.IPAddresses) != len(expectedIPs) {
		return true
	}
	for _, ip := range cert.IPAddresses {
		if !expectedIPs[ip.String()] {
			return true
		}
	}

	return false
}

// RenewDue returns true if the certificate should be renewed.
// Renewal is due when now exceeds issued + (ttl/2), where issued = NotBefore + ClockSkewAllowance.
func RenewDue(cert *x509.Certificate, now time.Time) bool {
	issued := cert.NotBefore.Add(ClockSkewAllowance)
	ttl := cert.NotAfter.Sub(issued)
	halfLife := issued.Add(ttl / 2)
	return now.After(halfLife)
}
