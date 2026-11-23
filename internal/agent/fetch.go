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
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/suaniao-tech/opsx/internal/agent/artifact"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/relay"
)

// DefaultArtifactCacheDir is the default root of the agent-side
// artifact cache.
const DefaultArtifactCacheDir = "/opt/opsx/cache/artifacts"

// Fetcher downloads sha256-addressed artifacts from the control plane
// over mTLS and serves them from a local cache. It implements
// task.Downloader.
//
// A Fetch is safe for concurrent use; fetches of the same sha are
// serialized so only one download runs per artifact.
type Fetcher struct {
	servers []string
	pkiDir  string
	cache   *artifact.Cache

	mu     sync.Mutex
	client *http.Client
	locks  map[string]*sync.Mutex
	relay  string
}

// UseRelay sends later fetches to the artifact port of addr (the relay's
// control listen address) over plain HTTP. The sha256 check is unchanged.
func (f *Fetcher) UseRelay(addr string) error {
	art, err := relay.ArtifactAddr(addr)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.relay = "http://" + art
	f.mu.Unlock()
	return nil
}

// NewFetcher returns a fetcher that tries servers in order, loading the
// client certificate from pkiDir (ca.crt, node.crt, node.key as written
// by Join) and caching artifacts in cache. No disk or network I/O
// happens until the first Fetch.
func NewFetcher(servers []string, pkiDir string, cache *artifact.Cache) *Fetcher {
	return &Fetcher{
		servers: servers,
		pkiDir:  pkiDir,
		cache:   cache,
		locks:   make(map[string]*sync.Mutex),
	}
}

// Fetch places the artifact sha (size bytes) at dest. A cache hit with
// matching size is copied straight to dest; otherwise the artifact is
// downloaded from the first reachable server, resuming from a partial
// temp file with a Range request when one exists, verified against
// sha256, committed to the cache and then copied to dest atomically.
// A checksum mismatch removes all temp residue and returns
// artifact.ErrChecksumMismatch.
func (f *Fetcher) Fetch(ctx context.Context, sha string, size int64, dest string) error {
	if !validFetchSHA(sha) {
		return fmt.Errorf("agent: fetch: invalid sha256 %q", sha)
	}
	if size <= 0 {
		return errors.New("agent: fetch: size must be positive")
	}
	if dest == "" {
		return errors.New("agent: fetch: dest is required")
	}
	lock := f.shaLock(sha)
	lock.Lock()
	defer lock.Unlock()

	// Cache hit with matching size: copy straight to dest.
	if path, ok := f.cache.Get(sha); ok {
		if info, err := os.Stat(path); err == nil && info.Size() == size {
			return copyArtifact(path, dest)
		}
		// Size mismatch: the entry is stale or corrupt. Drop it so the
		// fresh download can be committed under the same name.
		_ = os.Remove(path)
	}

	if err := f.download(ctx, sha, size); err != nil {
		return err
	}
	path, ok := f.cache.Get(sha)
	if !ok {
		return fmt.Errorf("agent: fetch: %s missing from cache after download", sha)
	}
	return copyArtifact(path, dest)
}

// FillCache downloads sha from the control plane into the cache. The
// relay's artifact listener uses it on a cache miss.
func (f *Fetcher) FillCache(ctx context.Context, sha string) error {
	if _, ok := f.cache.Get(sha); ok {
		return nil
	}
	client, err := f.httpClient()
	if err != nil {
		return err
	}
	var lastErr error
	for _, server := range f.servers {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(server, "/")+"/api/v1/artifacts/"+sha, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("agent: fill cache: status %s", resp.Status)
			continue
		}
		_, err = f.cache.Put(sha, resp.Body)
		resp.Body.Close()
		return err
	}
	if lastErr == nil {
		lastErr = errors.New("no servers configured")
	}
	return lastErr
}

// download retrieves the full artifact into a partial temp file next to
// the cache entries, then verifies and commits it. Interrupted downloads
// leave the partial file behind so the next attempt can resume it.
func (f *Fetcher) download(ctx context.Context, sha string, size int64) error {
	partial := f.cache.Path(sha) + ".partial"
	if err := os.MkdirAll(filepath.Dir(partial), 0o755); err != nil {
		return fmt.Errorf("agent: fetch: mkdir cache: %w", err)
	}
	f.mu.Lock()
	relayBase := f.relay
	f.mu.Unlock()
	var client *http.Client
	servers := f.servers
	if relayBase != "" {
		client = &http.Client{}
		servers = []string{relayBase}
	} else {
		var err error
		client, err = f.httpClient()
		if err != nil {
			return err
		}
	}

	offset := partialSize(partial)
	if offset > size {
		_ = os.Remove(partial)
		offset = 0
	}
	if offset == size {
		// A previous run downloaded everything but never committed.
		return f.commit(sha, size, partial)
	}

	var lastErr error
	for _, server := range servers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A previous attempt may have appended bytes; resume from the
		// current partial size.
		offset = partialSize(partial)
		if offset > size {
			_ = os.Remove(partial)
			offset = 0
		}
		if offset < size {
			if err := f.downloadFrom(ctx, client, server, sha, partial, offset, size); err != nil {
				lastErr = err
				continue
			}
		}
		return f.commit(sha, size, partial)
	}
	if lastErr == nil {
		lastErr = errors.New("no servers configured")
	}
	return fmt.Errorf("agent: fetch %s: %w", sha, lastErr)
}

// downloadFrom fetches the artifact suffix starting at offset from one
// server into partial. A 200 response restarts the file; a 206 response
// appends to it. On a mid-stream failure the bytes received so far stay
// in partial for the next attempt.
func (f *Fetcher) downloadFrom(ctx context.Context, client *http.Client, server, sha, partial string, offset, size int64) error {
	url := strings.TrimSuffix(server, "/") + "/api/v1/artifacts/" + sha
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return fmt.Errorf("agent: fetch: build request: %w", err)
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("agent: fetch %s: %w", server, err)
		}
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && offset > 0 && attempt == 0 {
			// The server's content is shorter than our partial file:
			// drop it and start over without a Range header.
			resp.Body.Close()
			_ = os.Remove(partial)
			offset = 0
			continue
		}
		err = receiveArtifact(resp, partial, offset, size)
		resp.Body.Close()
		return err
	}
}

// receiveArtifact streams the response body into partial, bounded by
// the declared size. It returns nil only when exactly the remaining
// bytes were received.
func receiveArtifact(resp *http.Response, partial string, offset, size int64) error {
	var flags int
	switch resp.StatusCode {
	case http.StatusOK:
		// Full content (no Range sent, or the server ignored it):
		// restart the partial file from scratch.
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		offset = 0
	case http.StatusPartialContent:
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	default:
		return fmt.Errorf("agent: fetch: server returned %s", resp.Status)
	}
	remaining := size - offset
	if remaining <= 0 {
		return fmt.Errorf("agent: fetch: partial file already at declared size %d", size)
	}
	out, err := os.OpenFile(partial, flags, 0o644)
	if err != nil {
		return fmt.Errorf("agent: fetch: open partial: %w", err)
	}
	// Read one byte past the remainder so oversized responses are
	// detected instead of silently truncated.
	n, err := io.Copy(out, io.LimitReader(resp.Body, remaining+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	if err != nil {
		return fmt.Errorf("agent: fetch: download: %w", err)
	}
	if syncErr != nil {
		return fmt.Errorf("agent: fetch: sync partial: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("agent: fetch: close partial: %w", closeErr)
	}
	if n > remaining {
		_ = os.Remove(partial)
		return fmt.Errorf("agent: fetch: artifact exceeds declared size %d", size)
	}
	if n < remaining {
		// Keep the partial file: the next attempt resumes from here.
		return fmt.Errorf("agent: fetch: incomplete download (%d of %d bytes)", offset+n, size)
	}
	return nil
}

// commit verifies the fully downloaded partial file against sha and
// size and moves it into the cache. On failure no residue is left
// behind, except a short partial file which stays resumable.
func (f *Fetcher) commit(sha string, size int64, partial string) error {
	in, err := os.Open(partial)
	if err != nil {
		return fmt.Errorf("agent: fetch: open partial: %w", err)
	}
	info, err := in.Stat()
	if err != nil {
		in.Close()
		return fmt.Errorf("agent: fetch: stat partial: %w", err)
	}
	if info.Size() != size {
		in.Close()
		if info.Size() > size {
			_ = os.Remove(partial)
		}
		return fmt.Errorf("agent: fetch: incomplete download (%d of %d bytes)", info.Size(), size)
	}
	// Put streams the content through sha256 and only commits it under
	// sha when the hash matches; on mismatch it cleans up its own temp
	// file and returns artifact.ErrChecksumMismatch.
	_, putErr := f.cache.Put(sha, in)
	// Close before removing: Windows cannot delete an open file.
	in.Close()
	if putErr != nil {
		_ = os.Remove(partial)
		return putErr
	}
	_ = os.Remove(partial)
	return nil
}

// httpClient lazily builds the mTLS client trusting only the pinned CA
// from pkiDir (TLS 1.3, same construction as Join). The node
// certificate is re-read on every handshake so renewals take effect
// without rebuilding the client. No overall timeout is set: the
// caller's context bounds the download.
func (f *Fetcher) httpClient() (*http.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.client != nil {
		return f.client, nil
	}
	caPEM, err := os.ReadFile(filepath.Join(f.pkiDir, CAFile))
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: read %s: %w (请先执行 opsx-agent join)", CAFile, err)
	}
	caCert, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: parse %s: %w", CAFile, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tlsCfg, err := openStdConfig(tls.Certificate{})
	if err != nil {
		return nil, err
	}
	tlsCfg.RootCAs = roots
	tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return loadFetchCert(f.pkiDir)
	}
	f.client = &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	return f.client, nil
}

// loadFetchCert reads the current node certificate and key from dir.
func loadFetchCert(dir string) (*tls.Certificate, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: read %s: %w", CertFile, err)
	}
	cert, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: parse %s: %w", CertFile, err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: read %s: %w", KeyFile, err)
	}
	key, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("agent: fetch: parse %s: %w", KeyFile, err)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("agent: fetch: node key does not match node certificate")
	}
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, nil
}

// shaLock returns the per-sha mutex, creating it on first use.
func (f *Fetcher) shaLock(sha string) *sync.Mutex {
	f.mu.Lock()
	defer f.mu.Unlock()
	lock, ok := f.locks[sha]
	if !ok {
		lock = &sync.Mutex{}
		f.locks[sha] = lock
	}
	return lock
}

// copyArtifact streams src to dest atomically: a temp file in dest's
// directory is written, synced and renamed over dest.
func copyArtifact(src, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("agent: fetch: mkdir dest: %w", err)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("agent: fetch: open cache entry: %w", err)
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tmp-*")
	if err != nil {
		return fmt.Errorf("agent: fetch: create dest temp: %w", err)
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return fmt.Errorf("agent: fetch: copy to dest: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("agent: fetch: sync dest temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("agent: fetch: close dest temp: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("agent: fetch: chmod dest temp: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("agent: fetch: rename to dest: %w", err)
	}
	success = true
	return nil
}

// partialSize returns the size of the partial temp file, or 0 when it
// does not exist.
func partialSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return info.Size()
}

// validFetchSHA reports whether s is a 64-character lowercase hex
// sha256, guarding the URL path and cache file name against traversal.
func validFetchSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}
