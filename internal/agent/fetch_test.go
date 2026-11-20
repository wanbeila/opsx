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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent/artifact"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

// fetchFixture bundles an mTLS httptest server (client certificates
// required), a Join-style PKI dir and an artifact cache in temp dirs.
type fetchFixture struct {
	srv      *httptest.Server
	pkiDir   string
	cacheDir string
	cache    *artifact.Cache
}

// newFetchFixture starts a TLS server for handler whose certificate is
// issued by a fresh CA for 127.0.0.1 and which requires a client
// certificate signed by the same CA. The PKI dir holds ca.crt plus a
// node.crt/node.key pair signed via pki.SignNode, exactly as Join writes
// them.
func newFetchFixture(t *testing.T, handler http.HandlerFunc) *fetchFixture {
	t.Helper()
	now := time.Now()
	ca, err := pki.NewCA(now)
	require.NoError(t, err)
	certPEM, keyPEM, err := ca.IssueServer([]string{"127.0.0.1"}, now)
	require.NoError(t, err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Cert)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pkiDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, CAFile), ca.CertPEM(), 0o644))
	key, err := pki.NewNodeKey()
	require.NoError(t, err)
	csr, err := pki.NewCSR(key)
	require.NoError(t, err)
	nodeCert, err := ca.SignNode(csr, "node-fetch-test", pki.RoleAgent, pki.NodeCertTTL, now)
	require.NoError(t, err)
	nodePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nodeCert.Raw})
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, CertFile), nodePEM, 0o644))
	nodeKeyPEM, err := pki.MarshalKeyPEM(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(pkiDir, KeyFile), nodeKeyPEM, 0o600))

	cacheDir := filepath.Join(t.TempDir(), "cache")
	return &fetchFixture{
		srv:      srv,
		pkiDir:   pkiDir,
		cacheDir: cacheDir,
		cache:    artifact.NewCache(cacheDir, 0),
	}
}

func (fx *fetchFixture) fetcher() *Fetcher {
	return NewFetcher([]string{fx.srv.URL}, fx.pkiDir, fx.cache)
}

// fetchContent builds a deterministic byte pattern of length n.
func fetchContent(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// requireClientCert checks the mTLS peer certificate inside a handler.
// It reports via t.Errorf (handlers run on server goroutines, where
// require's FailNow is not safe) and rejects the request on failure.
func requireClientCert(t *testing.T, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		t.Error("request carried no client certificate")
		http.Error(w, "no client certificate", http.StatusUnauthorized)
		return false
	}
	if cn := r.TLS.PeerCertificates[0].Subject.CommonName; cn != "node-fetch-test" {
		t.Errorf("client certificate CN = %q, want node-fetch-test", cn)
		http.Error(w, "wrong client certificate", http.StatusUnauthorized)
		return false
	}
	return true
}

func TestFetchDownloadsAndVerifies(t *testing.T) {
	content := fetchContent(64 << 10)
	sha := shaOf(content)
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireClientCert(t, w, r) {
			return
		}
		if r.URL.Path != "/api/v1/artifacts/"+sha {
			t.Errorf("request path = %q, want /api/v1/artifacts/%s", r.URL.Path, sha)
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		requests.Add(1)
		w.Write(content)
	})

	dest := filepath.Join(t.TempDir(), "out", "artifact.bin")
	err := fx.fetcher().Fetch(context.Background(), sha, int64(len(content)), dest)
	require.NoError(t, err)

	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got)

	// The artifact is cached under its sha, with no partial residue.
	path, ok := fx.cache.Get(sha)
	require.True(t, ok, "artifact not cached after fetch")
	cached, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, content, cached)
	_, err = os.Stat(path + ".partial")
	require.True(t, os.IsNotExist(err), "partial temp file left behind")
	require.EqualValues(t, 1, requests.Load())
}

func TestFetchRejectsCorruptArtifact(t *testing.T) {
	content := fetchContent(32 << 10)
	sha := shaOf(content)
	corrupt := append([]byte(nil), content...)
	corrupt[0] ^= 0xFF
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(corrupt)
	})

	dest := filepath.Join(t.TempDir(), "artifact.bin")
	err := fx.fetcher().Fetch(context.Background(), sha, int64(len(content)), dest)
	require.ErrorIs(t, err, artifact.ErrChecksumMismatch)
	require.NoFileExists(t, dest)

	_, ok := fx.cache.Get(sha)
	require.False(t, ok, "corrupt artifact was cached")
	requireNoFiles(t, fx.cacheDir)
}

func TestFetchCacheHit(t *testing.T) {
	content := fetchContent(16 << 10)
	sha := shaOf(content)
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(content)
	})

	f := fx.fetcher()
	dest := filepath.Join(t.TempDir(), "artifact.bin")
	ctx := context.Background()
	require.NoError(t, f.Fetch(ctx, sha, int64(len(content)), dest))
	// Second fetch of the same artifact: served from the cache, even
	// when overwriting the same dest.
	require.NoError(t, f.Fetch(ctx, sha, int64(len(content)), dest))
	require.EqualValues(t, 1, requests.Load(), "cache hit still issued an HTTP request")

	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got)
}

func TestFetchRangeResume(t *testing.T) {
	content := fetchContent(64 << 10)
	sha := shaOf(content)
	half := int64(len(content) / 2)
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if !requireClientCert(t, w, r) {
			return
		}
		requests.Add(1)
		wantRange := fmt.Sprintf("bytes=%d-", half)
		if got := r.Header.Get("Range"); got != wantRange {
			t.Errorf("Range header = %q, want %q", got, wantRange)
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", half, len(content)-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[half:])
	})

	// Simulate an interrupted first download: half the bytes are
	// already in the partial temp file.
	require.NoError(t, os.MkdirAll(fx.cacheDir, 0o755))
	partial := fx.cache.Path(sha) + ".partial"
	require.NoError(t, os.WriteFile(partial, content[:half], 0o644))

	dest := filepath.Join(t.TempDir(), "artifact.bin")
	require.NoError(t, fx.fetcher().Fetch(context.Background(), sha, int64(len(content)), dest))

	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got, "resumed content does not match the original")
	require.EqualValues(t, 1, requests.Load())
	require.NoFileExists(t, partial)
	_, ok := fx.cache.Get(sha)
	require.True(t, ok)
}

func TestFetchRangeIgnoredFallsBackToFullDownload(t *testing.T) {
	content := fetchContent(32 << 10)
	sha := shaOf(content)
	half := int64(len(content) / 2)
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		// Server ignores the Range header and returns the full body.
		w.Write(content)
	})

	require.NoError(t, os.MkdirAll(fx.cacheDir, 0o755))
	partial := fx.cache.Path(sha) + ".partial"
	require.NoError(t, os.WriteFile(partial, content[:half], 0o644))

	dest := filepath.Join(t.TempDir(), "artifact.bin")
	require.NoError(t, fx.fetcher().Fetch(context.Background(), sha, int64(len(content)), dest))
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got)
	require.NoFileExists(t, partial)
}

func TestFetchCacheSizeMismatchRedownloads(t *testing.T) {
	content := fetchContent(8 << 10)
	sha := shaOf(content)
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(content)
	})

	// A stale cache entry under the right sha but with the wrong size
	// must not be served; it is replaced by a fresh download.
	require.NoError(t, os.MkdirAll(fx.cacheDir, 0o755))
	require.NoError(t, os.WriteFile(fx.cache.Path(sha), content[:10], 0o644))

	dest := filepath.Join(t.TempDir(), "artifact.bin")
	require.NoError(t, fx.fetcher().Fetch(context.Background(), sha, int64(len(content)), dest))
	require.EqualValues(t, 1, requests.Load())
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got)
	info, err := os.Stat(fx.cache.Path(sha))
	require.NoError(t, err)
	require.EqualValues(t, len(content), info.Size())
}

func TestFetchFailsOverToNextServer(t *testing.T) {
	content := fetchContent(4 << 10)
	sha := shaOf(content)
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(content)
	})

	f := NewFetcher([]string{"https://127.0.0.1:1", fx.srv.URL}, fx.pkiDir, fx.cache)
	dest := filepath.Join(t.TempDir(), "artifact.bin")
	require.NoError(t, f.Fetch(context.Background(), sha, int64(len(content)), dest))
	require.EqualValues(t, 1, requests.Load())
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, got)
}

func TestFetchRejectsInvalidSHA(t *testing.T) {
	var requests atomic.Int64
	fx := newFetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(fetchContent(16))
	})

	dest := filepath.Join(t.TempDir(), "artifact.bin")
	for _, sha := range []string{"../evil", strings.Repeat("AB", 32), "zz" + strings.Repeat("ab", 31)} {
		err := fx.fetcher().Fetch(context.Background(), sha, 16, dest)
		require.Error(t, err, "sha %q accepted", sha)
	}
	require.EqualValues(t, 0, requests.Load())
	require.NoFileExists(t, dest)
	requireNoFiles(t, fx.cacheDir)
}

func TestFetcherUsesRelayWhenSet(t *testing.T) {
	content := []byte("relay-body")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	control, artifactAddr := adjacentPorts(t)
	var sawTLS bool
	var path string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTLS = r.TLS != nil
		path = r.URL.Path
		w.Write(content)
	})}
	ln, err := net.Listen("tcp", artifactAddr)
	require.NoError(t, err)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	f := NewFetcher([]string{"https://control.example:8443"}, t.TempDir(), artifact.NewCache(t.TempDir(), 0))
	require.NoError(t, f.UseRelay(control))
	dest := filepath.Join(t.TempDir(), "out")
	require.NoError(t, f.Fetch(context.Background(), sha, int64(len(content)), dest))
	require.False(t, sawTLS)
	require.Equal(t, "/api/v1/artifacts/"+sha, path)
}

func TestRelayArtifactRejectsBadHash(t *testing.T) {
	content := []byte("good-bytes")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	control, artifactAddr := adjacentPorts(t)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("bad-bytes!"))
	})}
	ln, err := net.Listen("tcp", artifactAddr)
	require.NoError(t, err)
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	f := NewFetcher([]string{"https://control.example:8443"}, t.TempDir(), artifact.NewCache(t.TempDir(), 0))
	require.NoError(t, f.UseRelay(control))
	dest := filepath.Join(t.TempDir(), "out")
	err = f.Fetch(context.Background(), sha, int64(len(content)), dest)
	require.Error(t, err)
	require.NoFileExists(t, dest)
}

func adjacentPorts(t *testing.T) (control, artifact string) {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if port >= 65535 {
			continue
		}
		next := fmt.Sprintf("127.0.0.1:%d", port+1)
		probe, err := net.Listen("tcp", next)
		if err != nil {
			continue
		}
		probe.Close()
		return fmt.Sprintf("127.0.0.1:%d", port), next
	}
	t.Fatal("no adjacent ports")
	return "", ""
}
