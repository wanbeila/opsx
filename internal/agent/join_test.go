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

package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/relay"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newEnrollServer starts a TLS httptest server backed by a fresh store, CA
// and enroll.Service. The server certificate is issued by ca for
// 127.0.0.1 and TLS 1.3 is the minimum version.
func newEnrollServer(t *testing.T) (*httptest.Server, *enroll.Service, *store.Store, *pki.CA) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	svc := &enroll.Service{Store: st, CA: ca}
	srv := newTLSServer(t, svc.Handler(), ca)
	return srv, svc, st, ca
}

// newTLSServer starts an httptest TLS server whose certificate is issued
// by ca for 127.0.0.1, with TLS 1.3 as the minimum version.
func newTLSServer(t *testing.T, handler http.Handler, ca *pki.CA) *httptest.Server {
	t.Helper()
	certPEM, keyPEM, err := ca.IssueServer([]string{"127.0.0.1"}, time.Now())
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// testFeatures builds identity features unique to the given hostname.
func testFeatures(hostname string) identity.Features {
	return identity.Features{
		MachineID:   "machine-" + hostname,
		MACs:        []string{"aa:bb:cc:dd:ee:01"},
		Hostname:    hostname,
		DiskSerials: []string{"disk-" + hostname},
	}
}

// requireNoFiles asserts that dir is absent or contains no entries.
func requireNoFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	require.NoError(t, err)
	require.Empty(t, entries, "expected no files in %s", dir)
}

func TestJoinWritesRelays(t *testing.T) {
	srv, svc, st, ca := newEnrollServer(t)
	ctx := context.Background()
	require.NoError(t, st.UpsertRelayGroup(ctx, store.RelayGroup{Name: "edge", Addresses: []string{"10.0.0.8:7443"}}))
	token, err := svc.IssueToken(ctx, enroll.TokenSpec{Group: "default", Role: "agent", RelayGroup: "edge"})
	require.NoError(t, err)
	configPath := filepath.Join(t.TempDir(), "agent.yaml")
	_, err = Join(ctx, JoinOptions{
		Server: srv.URL, Token: token, CAPin: pki.Fingerprint(ca.Cert),
		ConfigPath: configPath, PKIDir: filepath.Join(t.TempDir(), "pki"),
		Identity: testFeatures("agent-relay"), AgentVersion: "0.1.0",
	})
	require.NoError(t, err)
	cfg, err := LoadConfig(configPath)
	require.NoError(t, err)
	require.Equal(t, []string{"10.0.0.8:7443"}, cfg.Relays)
}

func TestJoinViaRelay(t *testing.T) {
	srv, svc, _, ca := newEnrollServer(t)
	ctx := context.Background()
	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	via := probe.Addr().String()
	probe.Close()
	rctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fwd := &relay.Server{}
	go fwd.Serve(rctx, via, srv.Listener.Addr().String())
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", via, 50*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 2*time.Second, 10*time.Millisecond)

	dir := t.TempDir()
	res, err := Join(ctx, JoinOptions{
		Server: srv.URL, Via: via, Token: token, CAPin: pki.Fingerprint(ca.Cert),
		ConfigPath: filepath.Join(dir, "agent.yaml"), PKIDir: filepath.Join(dir, "pki"),
		Identity: testFeatures("via-1"), AgentVersion: "0.1.0",
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.NodeID)
	require.Greater(t, fwd.ForwardBytes(), int64(0))
}

func TestJoinWritesPKIAndConfig(t *testing.T) {
	srv, svc, st, ca := newEnrollServer(t)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	configPath := filepath.Join(dir, "agent.yaml")
	features := testFeatures("agent-1")

	res, err := Join(ctx, JoinOptions{
		Server:       srv.URL,
		Token:        token,
		CAPin:        pki.Fingerprint(ca.Cert),
		ConfigPath:   configPath,
		PKIDir:       pkiDir,
		Identity:     features,
		AgentVersion: "0.1.0",
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.NodeID)

	// All four PKI files are present.
	for _, name := range []string{KeyFile, CertFile, CAFile, IdentityFile} {
		require.FileExists(t, filepath.Join(pkiDir, name))
	}

	// ca.crt is exactly the pinned CA certificate.
	gotCA, err := os.ReadFile(filepath.Join(pkiDir, CAFile))
	require.NoError(t, err)
	require.Equal(t, ca.CertPEM(), gotCA)

	// node.crt parses, belongs to the returned node and chains to the CA.
	certPEM, err := os.ReadFile(filepath.Join(pkiDir, CertFile))
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(certPEM)
	require.NoError(t, err)
	require.Equal(t, res.NodeID, cert.Subject.CommonName)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)

	// node.key parses and matches the certificate's public key.
	keyPEM, err := os.ReadFile(filepath.Join(pkiDir, KeyFile))
	require.NoError(t, err)
	key, err := pki.ParseKeyPEM(keyPEM)
	require.NoError(t, err)
	require.True(t, key.PublicKey.Equal(cert.PublicKey))

	// On Linux the key file must be 0600.
	if runtime.GOOS == "linux" {
		info, err := os.Stat(filepath.Join(pkiDir, KeyFile))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// The saved config points at the joined server and PKI dir; the other
	// fields fall back to their defaults on load.
	cfg, err := LoadConfig(configPath)
	require.NoError(t, err)
	require.Equal(t, []string{srv.URL}, cfg.Servers)
	require.Equal(t, pkiDir, cfg.PKIDir)
	require.Equal(t, DefaultStateDir, cfg.StateDir)
	require.Equal(t, DefaultPolicyFile, cfg.PolicyFile)

	// identity.json round-trips the submitted features.
	got, err := identity.Load(filepath.Join(pkiDir, IdentityFile))
	require.NoError(t, err)
	require.Equal(t, features, got)

	// The control plane recorded the node as pending with our identity.
	node, err := st.GetNode(ctx, res.NodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusPending, node.Status)
	require.Equal(t, features, node.Identity)
}

func TestJoinRejectsWrongPin(t *testing.T) {
	srv, svc, st, _ := newEnrollServer(t)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	// Pin a different CA than the one the server actually uses.
	otherCA, err := pki.NewCA(time.Now())
	require.NoError(t, err)

	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	configPath := filepath.Join(dir, "agent.yaml")

	_, err = Join(ctx, JoinOptions{
		Server:       srv.URL,
		Token:        token,
		CAPin:        pki.Fingerprint(otherCA.Cert),
		ConfigPath:   configPath,
		PKIDir:       pkiDir,
		Identity:     testFeatures("agent-1"),
		AgentVersion: "0.1.0",
	})
	require.ErrorIs(t, err, ErrCAPinMismatch)

	// Nothing was written and the one-time token was not consumed.
	requireNoFiles(t, pkiDir)
	require.NoFileExists(t, configPath)

	id, _, ok := strings.Cut(token, ".")
	require.True(t, ok)
	tok, err := st.GetJoinToken(ctx, id)
	require.NoError(t, err)
	require.Nil(t, tok.UsedAt)
}

func TestJoinRejectsServerCertFromOtherCA(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	realCA, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	svc := &enroll.Service{Store: st, CA: realCA}

	// MITM simulation: the /ca endpoint serves the real CA (so the pin
	// check passes), but the TLS certificate is issued by another CA.
	evilCA, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	srv := newTLSServer(t, svc.Handler(), evilCA)

	ctx := context.Background()
	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	configPath := filepath.Join(dir, "agent.yaml")

	_, err = Join(ctx, JoinOptions{
		Server:       srv.URL,
		Token:        token,
		CAPin:        pki.Fingerprint(realCA.Cert),
		ConfigPath:   configPath,
		PKIDir:       pkiDir,
		Identity:     testFeatures("agent-1"),
		AgentVersion: "0.1.0",
	})
	require.Error(t, err)
	var unknownAuthority x509.UnknownAuthorityError
	require.True(t, errors.As(err, &unknownAuthority),
		"expected an x509 verification error, got: %v", err)

	// The pinned-CA TLS client must refuse the connection before any
	// material is written.
	requireNoFiles(t, pkiDir)
	require.NoFileExists(t, configPath)
}

func TestLoadConfigDefaultsAndUnknownKey(t *testing.T) {
	dir := t.TempDir()

	t.Run("defaults", func(t *testing.T) {
		path := filepath.Join(dir, "defaults.yaml")
		require.NoError(t, os.WriteFile(path, []byte("servers:\n  - https://opsx.example:8443\n"), 0o600))
		cfg, err := LoadConfig(path)
		require.NoError(t, err)
		require.Equal(t, []string{"https://opsx.example:8443"}, cfg.Servers)
		require.Equal(t, DefaultPKIDir, cfg.PKIDir)
		require.Equal(t, DefaultStateDir, cfg.StateDir)
		require.Equal(t, DefaultPolicyFile, cfg.PolicyFile)
	})

	t.Run("unknown key", func(t *testing.T) {
		path := filepath.Join(dir, "unknown.yaml")
		require.NoError(t, os.WriteFile(path,
			[]byte("servers:\n  - https://opsx.example:8443\nsever: typo\n"), 0o600))
		_, err := LoadConfig(path)
		require.Error(t, err)
	})

	t.Run("empty servers", func(t *testing.T) {
		path := filepath.Join(dir, "empty.yaml")
		require.NoError(t, os.WriteFile(path, []byte("pki_dir: /tmp/pki\n"), 0o600))
		_, err := LoadConfig(path)
		require.Error(t, err)
	})

	t.Run("save round trip", func(t *testing.T) {
		path := filepath.Join(dir, "roundtrip.yaml")
		want := Config{
			Servers:    []string{"https://a.example:8443", "https://b.example:8443"},
			PKIDir:     "/x/pki",
			StateDir:   "/x/state",
			PolicyFile: "/x/policy.yaml",
		}
		require.NoError(t, SaveConfig(path, want))
		got, err := LoadConfig(path)
		require.NoError(t, err)
		require.Equal(t, want, got)
		if runtime.GOOS == "linux" {
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
	})
}
