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

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// testOptions builds fast-timing options rooted in a temporary directory.
// The master key environment override is cleared so tests exercise the
// file-based key path.
func testOptions(t *testing.T) Options {
	t.Helper()
	t.Setenv("OPSX_MASTER_KEY", "")
	dir := t.TempDir()
	return Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
		Timing:        wire.Timing{Interval: 50 * time.Millisecond, Misses: 3},
		DenySweep:     100 * time.Millisecond,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// startTestServer creates and starts a server, registering cleanup.
func startTestServer(t *testing.T, o Options) *Server {
	t.Helper()
	srv, err := New(context.Background(), o)
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { srv.Close() })
	return srv
}

// fetchTestCA retrieves the CA certificate through the enrollment endpoint
// (the one request allowed to skip verification) and parses it.
func fetchTestCA(t *testing.T, srv *Server) *x509.Certificate {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // pinned by fingerprint right after
				MinVersion:         tls.VersionTLS13,
			},
		},
	}
	resp, err := client.Get("https://" + srv.Addr() + "/api/v1/agent/ca")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(body)
	require.NoError(t, err)
	require.Equal(t, srv.CAFingerprint(), pki.Fingerprint(cert))
	return cert
}

// caPool builds a root pool containing only the server's site CA.
func caPool(t *testing.T, srv *Server) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(fetchTestCA(t, srv))
	return pool
}

func TestServerRefusesWhenMasterKeyMissing(t *testing.T) {
	o := testOptions(t)
	ctx := context.Background()

	srv, err := New(ctx, o)
	require.NoError(t, err)
	require.NoError(t, srv.Close())
	require.FileExists(t, o.MasterKeyFile)

	// Simulate a lost master key while the sealed database survives.
	require.NoError(t, os.Remove(o.MasterKeyFile))

	_, err = New(ctx, o)
	require.ErrorIs(t, err, ErrMasterKeyMissing)
	require.ErrorIs(t, err, seal.ErrNoMasterKey)
	require.Contains(t, err.Error(), o.MasterKeyFile)
	require.Contains(t, err.Error(), "请用托管材料恢复主密钥")

	// Startup must not silently regenerate the key.
	_, statErr := os.Stat(o.MasterKeyFile)
	require.True(t, os.IsNotExist(statErr), "master key file must not be recreated")
}

func TestServerReusesCAAcrossRestarts(t *testing.T) {
	o := testOptions(t)
	ctx := context.Background()

	s1, err := New(ctx, o)
	require.NoError(t, err)
	fp1 := s1.CAFingerprint()
	require.True(t, strings.HasPrefix(fp1, "sha256:"))
	require.NoError(t, s1.Close())

	s2, err := New(ctx, o)
	require.NoError(t, err)
	t.Cleanup(func() { s2.Close() })
	require.Equal(t, fp1, s2.CAFingerprint())
}

func TestServerReissuesCertWhenAdvertiseChanges(t *testing.T) {
	o := testOptions(t)
	s1 := startTestServer(t, o)
	require.NoError(t, s1.Close())

	// A new advertised address must trigger reissue with an extended SAN set.
	o.Advertise = []string{"127.0.0.1", "opsx.example.test"}
	s2 := startTestServer(t, o)

	conn, err := tls.Dial("tcp", s2.Addr(), &tls.Config{
		RootCAs:    caPool(t, s2),
		ServerName: "opsx.example.test",
		MinVersion: tls.VersionTLS13,
	})
	require.NoError(t, err, "server certificate must cover the new advertise address")
	defer conn.Close()
	peer := conn.ConnectionState().PeerCertificates[0]
	require.Contains(t, peer.DNSNames, "opsx.example.test")
	var hasLoopback bool
	for _, ip := range peer.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			hasLoopback = true
		}
	}
	require.True(t, hasLoopback, "SAN set must keep 127.0.0.1")
}

func TestServerTLSRejectsTLS12(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	conn, err := tls.Dial("tcp", srv.Addr(), &tls.Config{
		RootCAs:    caPool(t, srv),
		ServerName: "localhost",
		MaxVersion: tls.VersionTLS12,
	})
	if conn != nil {
		conn.Close()
	}
	require.Error(t, err, "TLS 1.2 handshake must be refused")
}
