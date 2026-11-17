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
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"regexp"
	"testing"
	"time"
)

func TestNewCAIsSelfSignedP256(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	if !ca.Cert.IsCA {
		t.Error("CA certificate should have IsCA=true")
	}

	if ca.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA certificate should have KeyUsageCertSign")
	}

	if ca.Cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Error("CA certificate should have KeyUsageCRLSign")
	}

	pubKey, ok := ca.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("CA public key should be ECDSA")
	}
	if pubKey.Curve != elliptic.P256() {
		t.Error("CA public key should be P-256")
	}

	expectedNotAfter := now.Add(10 * 365 * 24 * time.Hour)
	if !ca.Cert.NotAfter.Equal(expectedNotAfter) {
		t.Errorf("NotAfter mismatch: got %v, want %v", ca.Cert.NotAfter, expectedNotAfter)
	}

	if ca.Cert.Subject.CommonName != "opsx site CA" {
		t.Errorf("CN mismatch: got %q, want %q", ca.Cert.Subject.CommonName, "opsx site CA")
	}
}

func TestFingerprintFormat(t *testing.T) {
	ca, err := NewCA(time.Now())
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	fp := Fingerprint(ca.Cert)
	pattern := `^sha256:[0-9a-f]{64}$`
	matched, err := regexp.MatchString(pattern, fp)
	if err != nil {
		t.Fatalf("regex error: %v", err)
	}
	if !matched {
		t.Errorf("fingerprint %q does not match pattern %s", fp, pattern)
	}
}

func TestCAPEMRoundTrip(t *testing.T) {
	ca, err := NewCA(time.Now())
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	originalFP := Fingerprint(ca.Cert)

	certPEM := ca.CertPEM()
	keyPEM, err := ca.KeyPEM()
	if err != nil {
		t.Fatalf("KeyPEM failed: %v", err)
	}

	ca2, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ParseCA failed: %v", err)
	}

	restoredFP := Fingerprint(ca2.Cert)
	if originalFP != restoredFP {
		t.Errorf("fingerprint mismatch after round-trip: %q vs %q", originalFP, restoredFP)
	}
}

func TestSignNodeSetsIdentityAndTTL(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	key, err := NewNodeKey()
	if err != nil {
		t.Fatalf("NewNodeKey failed: %v", err)
	}

	csrDER, err := NewCSR(key)
	if err != nil {
		t.Fatalf("NewCSR failed: %v", err)
	}

	nodeID := "node-123"
	role := RoleAgent
	ttl := NodeCertTTL

	cert, err := ca.SignNode(csrDER, nodeID, role, ttl, now)
	if err != nil {
		t.Fatalf("SignNode failed: %v", err)
	}

	extractedNodeID, extractedRole, err := NodeFromCert(cert)
	if err != nil {
		t.Fatalf("NodeFromCert failed: %v", err)
	}

	if extractedNodeID != nodeID {
		t.Errorf("nodeID mismatch: got %q, want %q", extractedNodeID, nodeID)
	}

	if extractedRole != role {
		t.Errorf("role mismatch: got %q, want %q", extractedRole, role)
	}

	expectedNotAfter := now.Add(ttl)
	if !cert.NotAfter.Equal(expectedNotAfter) {
		t.Errorf("NotAfter mismatch: got %v, want %v", cert.NotAfter, expectedNotAfter)
	}

	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ExtKeyUsage mismatch: got %v, want [ClientAuth]", cert.ExtKeyUsage)
	}
}

func TestSignNodeIgnoresCSRSubject(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	key, err := NewNodeKey()
	if err != nil {
		t.Fatalf("NewNodeKey failed: %v", err)
	}

	// Create CSR with "evil" CN
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "evil",
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest failed: %v", err)
	}

	nodeID := "node-456"
	cert, err := ca.SignNode(csrDER, nodeID, RoleAgent, NodeCertTTL, now)
	if err != nil {
		t.Fatalf("SignNode failed: %v", err)
	}

	if cert.Subject.CommonName != nodeID {
		t.Errorf("CN should be %q, got %q", nodeID, cert.Subject.CommonName)
	}
}

func TestSignNodeBackdatesNotBefore(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	key, err := NewNodeKey()
	if err != nil {
		t.Fatalf("NewNodeKey failed: %v", err)
	}

	csrDER, err := NewCSR(key)
	if err != nil {
		t.Fatalf("NewCSR failed: %v", err)
	}

	cert, err := ca.SignNode(csrDER, "node-789", RoleAgent, NodeCertTTL, now)
	if err != nil {
		t.Fatalf("SignNode failed: %v", err)
	}

	expectedNotBefore := now.Add(-ClockSkewAllowance)
	if !cert.NotBefore.Equal(expectedNotBefore) {
		t.Errorf("NotBefore mismatch: got %v, want %v", cert.NotBefore, expectedNotBefore)
	}
}

func TestSignNodeRejectsNonP256CSR(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	// Generate RSA key
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}

	// Create CSR with RSA key
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "rsa-node",
		},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, rsaKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest failed: %v", err)
	}

	_, err = ca.SignNode(csrDER, "node-rsa", RoleAgent, NodeCertTTL, now)
	if err != ErrUnsupportedKey {
		t.Errorf("expected ErrUnsupportedKey, got %v", err)
	}
}

func TestNodeFromCertRejectsServerCert(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	certPEM, _, err := ca.IssueServer([]string{"localhost"}, now)
	if err != nil {
		t.Fatalf("IssueServer failed: %v", err)
	}

	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		t.Fatalf("ParseCertPEM failed: %v", err)
	}

	_, _, err = NodeFromCert(cert)
	if err != ErrNotNodeCert {
		t.Errorf("expected ErrNotNodeCert, got %v", err)
	}
}

func TestIssueServerSANs(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	hosts := []string{"localhost", "example.com", "127.0.0.1", "::1"}
	certPEM, _, err := ca.IssueServer(hosts, now)
	if err != nil {
		t.Fatalf("IssueServer failed: %v", err)
	}

	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		t.Fatalf("ParseCertPEM failed: %v", err)
	}

	// Check DNS names
	expectedDNS := map[string]bool{"localhost": true, "example.com": true}
	if len(cert.DNSNames) != len(expectedDNS) {
		t.Errorf("DNSNames count mismatch: got %d, want %d", len(cert.DNSNames), len(expectedDNS))
	}
	for _, dns := range cert.DNSNames {
		if !expectedDNS[dns] {
			t.Errorf("unexpected DNS name: %q", dns)
		}
	}

	// Check IP addresses
	expectedIPs := map[string]bool{"127.0.0.1": true, "::1": true}
	if len(cert.IPAddresses) != len(expectedIPs) {
		t.Errorf("IPAddresses count mismatch: got %d, want %d", len(cert.IPAddresses), len(expectedIPs))
	}
	for _, ip := range cert.IPAddresses {
		if !expectedIPs[ip.String()] {
			t.Errorf("unexpected IP address: %q", ip.String())
		}
	}

	// Check ExtKeyUsage
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("ExtKeyUsage mismatch: got %v, want [ServerAuth]", cert.ExtKeyUsage)
	}
}

func TestServerCertNeedsReissue(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	hosts := []string{"localhost", "example.com"}
	certPEM, _, err := ca.IssueServer(hosts, now)
	if err != nil {
		t.Fatalf("IssueServer failed: %v", err)
	}

	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		t.Fatalf("ParseCertPEM failed: %v", err)
	}

	// Should not need reissue with same hosts
	if ServerCertNeedsReissue(cert, hosts, now) {
		t.Error("should not need reissue with same hosts")
	}

	// Should need reissue with different hosts
	if !ServerCertNeedsReissue(cert, []string{"localhost", "different.com"}, now) {
		t.Error("should need reissue with different hosts")
	}

	// Should need reissue when close to expiry
	expiryTime := cert.NotAfter.Add(-15 * 24 * time.Hour) // 15 days before expiry
	if !ServerCertNeedsReissue(cert, hosts, expiryTime) {
		t.Error("should need reissue when less than 30 days remaining")
	}
}

func TestRenewDue(t *testing.T) {
	now := time.Now()
	ca, err := NewCA(now)
	if err != nil {
		t.Fatalf("NewCA failed: %v", err)
	}

	key, err := NewNodeKey()
	if err != nil {
		t.Fatalf("NewNodeKey failed: %v", err)
	}

	csrDER, err := NewCSR(key)
	if err != nil {
		t.Fatalf("NewCSR failed: %v", err)
	}

	ttl := 30 * 24 * time.Hour // 30 days
	cert, err := ca.SignNode(csrDER, "node-test", RoleAgent, ttl, now)
	if err != nil {
		t.Fatalf("SignNode failed: %v", err)
	}

	// At issuance time, should not be due for renewal
	if RenewDue(cert, now) {
		t.Error("should not be due for renewal at issuance time")
	}

	// At exactly half-life, should not be due (need to be after)
	issued := cert.NotBefore.Add(ClockSkewAllowance)
	halfLife := issued.Add(ttl / 2)
	if RenewDue(cert, halfLife) {
		t.Error("should not be due for renewal at exactly half-life")
	}

	// After half-life, should be due
	afterHalfLife := halfLife.Add(time.Hour)
	if !RenewDue(cert, afterHalfLife) {
		t.Error("should be due for renewal after half-life")
	}

	// Before half-life, should not be due
	beforeHalfLife := halfLife.Add(-time.Hour)
	if RenewDue(cert, beforeHalfLife) {
		t.Error("should not be due for renewal before half-life")
	}
}
