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
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestDefaultSuiteIsStd(t *testing.T) {
	s, err := Open("")
	if err != nil {
		t.Fatalf("Open(%q) error = %v", "", err)
	}
	if s.Name() != "std" {
		t.Fatalf("Open(%q) name = %q, want std", "", s.Name())
	}
	named, err := Open("std")
	if err != nil {
		t.Fatalf("Open(%q) error = %v", "std", err)
	}
	if named.Name() != "std" {
		t.Fatalf("Open(%q) name = %q, want std", "std", named.Name())
	}

	const payload = "opsx-suite"
	sum := sha256.Sum256([]byte(payload))
	if !bytes.Equal(s.Hash([]byte(payload)), sum[:]) {
		t.Fatalf("Hash(%q) = %x, want SHA-256 %x", payload, s.Hash([]byte(payload)), sum[:])
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sig := s.Sign(priv, []byte(payload))
	if !ed25519.Verify(pub, []byte(payload), sig) {
		t.Fatal("Sign did not produce a standard Ed25519 signature over the given bytes")
	}

	cert, leaf := selfSignedServerCert(t)
	cfg, err := s.ServerTLS(cert)
	if err != nil {
		t.Fatalf("ServerTLS: %v", err)
	}
	if err := handshakeStdClient(cfg, leaf); err != nil {
		t.Fatalf("stdlib client handshake: %v", err)
	}
}

func TestGMNotWired(t *testing.T) {
	s, err := Open("gm")
	if s != nil {
		t.Fatal("Open(gm) returned a suite")
	}
	if err == nil || err.Error() != "国密套件尚未接入" {
		t.Fatalf("Open(gm) error = %v, want 国密套件尚未接入", err)
	}
}

func TestUnknownSuite(t *testing.T) {
	s, err := Open("other")
	if s != nil {
		t.Fatal("Open(other) returned a suite")
	}
	if err == nil || err.Error() != "未知加密套件" {
		t.Fatalf("Open(other) error = %v, want 未知加密套件", err)
	}
}

func selfSignedServerCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "opsx-suite"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

func handshakeStdClient(cfg *tls.Config, leaf *x509.Certificate) error {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		return err
	}
	defer ln.Close()

	// Accept does not handshake. Drive it concurrently with the client,
	// and keep the server conn up until the client Dial has returned.
	errc := make(chan error, 1)
	release := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer conn.Close()
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			errc <- errors.New("accepted connection is not a TLS conn")
			return
		}
		if err := tlsConn.Handshake(); err != nil {
			errc <- err
			return
		}
		errc <- nil
		<-release
	}()

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: "localhost",
	})
	close(release)
	if err != nil {
		return err
	}
	defer client.Close()
	state := client.ConnectionState()
	if !state.HandshakeComplete {
		return errors.New("handshake did not complete")
	}
	if len(state.PeerCertificates) == 0 || !state.PeerCertificates[0].Equal(leaf) {
		return errors.New("server did not present the suite certificate")
	}
	return <-errc
}
