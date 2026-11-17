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

package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

// newArtifactTLSServer starts an httptest TLS server serving svc.Handler().
// Its certificate is issued by a fresh site CA for 127.0.0.1, and the CA is
// installed as the client-cert trust root with VerifyClientCertIfGiven and
// TLS 1.3 as the minimum version — mirroring the control-plane TLS config.
func newArtifactTLSServer(t *testing.T, svc *Service) (*httptest.Server, *pki.CA) {
	t.Helper()
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	certPEM, keyPEM, err := ca.IssueServer([]string{"127.0.0.1"}, time.Now())
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Cert)

	srv := httptest.NewUnstartedServer(svc.Handler())
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ca
}

// artifactClient builds an HTTP client that trusts ca. When withCert is
// true it presents a freshly signed agent node certificate, so the server
// populates r.TLS.VerifiedChains.
func artifactClient(t *testing.T, ca *pki.CA, withCert bool) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	cfg := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	}
	if withCert {
		key, err := pki.NewNodeKey()
		require.NoError(t, err)
		csr, err := pki.NewCSR(key)
		require.NoError(t, err)
		cert, err := ca.SignNode(csr, "node-test", pki.RoleAgent, pki.NodeCertTTL, time.Now())
		require.NoError(t, err)
		cfg.Certificates = []tls.Certificate{{
			Certificate: [][]byte{cert.Raw},
			PrivateKey:  key,
		}}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

// getArtifact issues a GET for sha against srv and returns the response.
// The caller must close the body.
func getArtifact(t *testing.T, client *http.Client, srv *httptest.Server, sha string) *http.Response {
	t.Helper()
	resp, err := client.Get(srv.URL + downloadPathPrefix + sha)
	require.NoError(t, err)
	return resp
}

func TestArtifactDownloadRequiresClientCert(t *testing.T) {
	svc, _ := newTestService(t)
	_, err := svc.Put(context.Background(), "abc.txt", strings.NewReader("abc"))
	require.NoError(t, err)
	srv, ca := newArtifactTLSServer(t, svc)

	// No client certificate: the handshake succeeds (cert is optional) but
	// the handler must reject the request with 401.
	client := artifactClient(t, ca, false)
	resp := getArtifact(t, client, srv, abcSHA)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestArtifactDownloadFull(t *testing.T) {
	svc, _ := newTestService(t)
	content := bytes.Repeat([]byte("opsx-artifact-download-"), 64)
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	meta, err := svc.Put(context.Background(), "payload.bin", bytes.NewReader(content))
	require.NoError(t, err)
	require.Equal(t, sha, meta.SHA256)
	srv, ca := newArtifactTLSServer(t, svc)

	client := artifactClient(t, ca, true)
	resp := getArtifact(t, client, srv, sha)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	require.Equal(t, "bytes", resp.Header.Get("Accept-Ranges"))

	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, content, got, "downloaded bytes must match the stored content")
}

func TestArtifactRangeResume(t *testing.T) {
	svc, _ := newTestService(t)
	content := bytes.Repeat([]byte("0123456789abcdef"), 128) // 2048 bytes
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	_, err := svc.Put(context.Background(), "resume.bin", bytes.NewReader(content))
	require.NoError(t, err)
	srv, ca := newArtifactTLSServer(t, svc)
	client := artifactClient(t, ca, true)

	// First segment: bytes 0-99.
	req, err := http.NewRequest(http.MethodGet, srv.URL+downloadPathPrefix+sha, nil)
	require.NoError(t, err)
	req.Header.Set("Range", "bytes=0-99")
	first, err := client.Do(req)
	require.NoError(t, err)
	firstBody, err := io.ReadAll(first.Body)
	first.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusPartialContent, first.StatusCode)
	require.Equal(t, content[:100], firstBody)
	require.Equal(t, "bytes 0-99/2048", first.Header.Get("Content-Range"))

	// Resumed segment: bytes 100 to the end.
	req, err = http.NewRequest(http.MethodGet, srv.URL+downloadPathPrefix+sha, nil)
	require.NoError(t, err)
	req.Header.Set("Range", "bytes=100-")
	second, err := client.Do(req)
	require.NoError(t, err)
	secondBody, err := io.ReadAll(second.Body)
	second.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusPartialContent, second.StatusCode)
	require.Equal(t, content[100:], secondBody)
	require.Equal(t, "bytes 100-2047/2048", second.Header.Get("Content-Range"))

	// Joining the two segments must reproduce the original content exactly.
	joined := append(append([]byte{}, firstBody...), secondBody...)
	joinedSum := sha256.Sum256(joined)
	require.Equal(t, sha, hex.EncodeToString(joinedSum[:]),
		"reassembled download must hash to the original artifact sha256")
}

func TestArtifactNotFound404(t *testing.T) {
	svc, _ := newTestService(t)
	srv, ca := newArtifactTLSServer(t, svc)
	client := artifactClient(t, ca, true)

	// A well-formed but unknown digest must yield 404.
	resp := getArtifact(t, client, srv, strings.Repeat("00", 32))
	defer resp.Body.Close()
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestArtifactDownloadBadSHA400(t *testing.T) {
	svc, _ := newTestService(t)
	srv, ca := newArtifactTLSServer(t, svc)
	client := artifactClient(t, ca, true)

	for _, bad := range []string{
		"",                       // empty segment
		"xyz",                    // too short
		strings.Repeat("g", 64),  // non-hex
		strings.Repeat("AB", 32), // uppercase is not canonical
		abcSHA + "/extra",        // trailing path segment
	} {
		resp := getArtifact(t, client, srv, bad)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "sha %q must be rejected", bad)
		resp.Body.Close()
	}
}
