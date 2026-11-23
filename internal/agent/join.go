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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/suite"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/fsutil"
	"github.com/suaniao-tech/opsx/internal/identity"
)

// ErrCAPinMismatch is returned when the CA certificate served by the
// control plane does not match the pinned fingerprint.
var ErrCAPinMismatch = errors.New("CA pin mismatch")

const (
	caPath   = "/api/v1/agent/ca"
	joinPath = "/api/v1/agent/join"

	// joinHTTPTimeout bounds each individual HTTP request of the join flow.
	joinHTTPTimeout = 30 * time.Second
	// maxCABody limits the CA endpoint response (a PEM certificate is tiny).
	maxCABody = 64 << 10
	// maxJoinRespBody limits the join endpoint response.
	maxJoinRespBody = 1 << 20
)

// JoinOptions describes a single agent join attempt.
type JoinOptions struct {
	Server       string            // control-plane base URL, e.g. https://host:8443
	Token        string            // one-time join token
	CAPin        string            // expected CA fingerprint ("sha256:...")
	ConfigPath   string            // where to write agent.yaml
	PKIDir       string            // where to write node.key/node.crt/ca.crt/identity.json
	Identity     identity.Features // machine identity features to submit
	AgentVersion string            // agent version reported to the control plane
	Via          string            // optional relay host:port; TLS still uses Server
}

// JoinResult is returned after a successful join.
type JoinResult struct {
	NodeID   string
	Warnings []string
}

// Join enrolls this machine with the control plane:
//
//  1. GET /api/v1/agent/ca with TLS verification disabled — the only
//     request that skips verification;
//  2. compare the served CA's fingerprint with o.CAPin (ErrCAPinMismatch
//     on mismatch);
//  3. pin that CA as the sole root of trust (TLS 1.3 only) for all
//     subsequent requests;
//  4. generate a fresh ECDSA P-256 node key and CSR locally;
//  5. POST /api/v1/agent/join;
//  6. only after every step succeeded, write node.key (0600), node.crt,
//     ca.crt, identity.json and agent.yaml.
//
// On any failure nothing is written to disk.
func Join(ctx context.Context, o JoinOptions) (JoinResult, error) {
	if o.Server == "" || o.Token == "" || o.CAPin == "" || o.ConfigPath == "" || o.PKIDir == "" {
		return JoinResult{}, errors.New("agent: join: server, token, CA pin, config path and PKI dir are required")
	}
	server := strings.TrimSuffix(o.Server, "/")

	// 1. Fetch the CA certificate. This is the only request that skips
	// server verification; trust is established by the pin check below.
	caPEM, err := fetchCA(ctx, server, o.Via)
	if err != nil {
		return JoinResult{}, err
	}
	caCert, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: parse served CA certificate: %w", err)
	}

	// 2. Verify the fingerprint pin before trusting anything.
	if pki.Fingerprint(caCert) != o.CAPin {
		return JoinResult{}, ErrCAPinMismatch
	}

	// 3. All further requests trust only the pinned CA, TLS 1.3 only.
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	tlsCfg, err := openStdConfig(tls.Certificate{})
	if err != nil {
		return JoinResult{}, err
	}
	tlsCfg.RootCAs = roots
	client := &http.Client{
		Timeout:   joinHTTPTimeout,
		Transport: joinTransport(tlsCfg, o.Via),
	}

	// 4. Generate the node key and CSR locally; the key never leaves this
	// machine.
	key, err := pki.NewNodeKey()
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: generate node key: %w", err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: create CSR: %w", err)
	}

	// 5. Submit the join request.
	reqBody, err := json.Marshal(enroll.JoinRequest{
		Token:        o.Token,
		CSR:          csr,
		Identity:     o.Identity,
		AgentVersion: o.AgentVersion,
	})
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: marshal join request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server+joinPath, bytes.NewReader(reqBody))
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: build join request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: join: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJoinRespBody))
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: read join response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return JoinResult{}, fmt.Errorf("agent: join: server returned %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var jr enroll.JoinResponse
	if err := json.Unmarshal(body, &jr); err != nil {
		return JoinResult{}, fmt.Errorf("agent: parse join response: %w", err)
	}
	if jr.NodeID == "" {
		return JoinResult{}, errors.New("agent: join: server returned an empty node ID")
	}
	// Sanity-check the issued certificate before anything touches disk.
	if _, err := pki.ParseCertPEM(jr.Cert); err != nil {
		return JoinResult{}, fmt.Errorf("agent: parse issued node certificate: %w", err)
	}
	keyPEM, err := pki.MarshalKeyPEM(key)
	if err != nil {
		return JoinResult{}, fmt.Errorf("agent: marshal node key: %w", err)
	}

	// 6. Every step succeeded: persist the PKI material, identity and
	// configuration.
	if err := os.MkdirAll(o.PKIDir, 0o700); err != nil {
		return JoinResult{}, fmt.Errorf("agent: create PKI dir: %w", err)
	}
	files := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{KeyFile, keyPEM, 0o600},
		{CertFile, jr.Cert, 0o644},
		{CAFile, caPEM, 0o644},
	}
	for _, f := range files {
		if err := fsutil.WriteFileAtomic(filepath.Join(o.PKIDir, f.name), f.data, f.perm); err != nil {
			return JoinResult{}, fmt.Errorf("agent: write %s: %w", f.name, err)
		}
	}
	if err := identity.Save(filepath.Join(o.PKIDir, IdentityFile), o.Identity); err != nil {
		return JoinResult{}, fmt.Errorf("agent: write identity: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(o.ConfigPath), 0o755); err != nil {
		return JoinResult{}, fmt.Errorf("agent: create config dir: %w", err)
	}
	relays := jr.Relays
	if relays == nil {
		relays = []string{}
	}
	if err := SaveConfig(o.ConfigPath, Config{
		Servers: []string{o.Server},
		PKIDir:  o.PKIDir,
		Relays:  relays,
	}); err != nil {
		return JoinResult{}, err
	}

	return JoinResult{NodeID: jr.NodeID, Warnings: jr.Warnings}, nil
}

// fetchCA retrieves the CA certificate PEM from the control plane. TLS
// verification is intentionally skipped for this one request: the caller
// immediately pins the certificate by fingerprint, which is what
// establishes trust. TLS 1.3 is still required.
func fetchCA(ctx context.Context, server, via string) ([]byte, error) {
	tlsCfg, err := openStdConfig(tls.Certificate{})
	if err != nil {
		return nil, err
	}
	tlsCfg.InsecureSkipVerify = true // one-time CA fetch; pinned right after
	client := &http.Client{
		Timeout:   joinHTTPTimeout,
		Transport: joinTransport(tlsCfg, via),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+caPath, nil)
	if err != nil {
		return nil, fmt.Errorf("agent: build CA request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agent: fetch CA: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCABody))
	if err != nil {
		return nil, fmt.Errorf("agent: read CA response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agent: fetch CA: server returned %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	return body, nil
}

// openStdConfig returns a TLS 1.3 config from the standard suite.
// A zero certificate leaves the server certificate unset so client
// callers can set trust anchors and client certificates themselves.
func openStdConfig(cert tls.Certificate) (*tls.Config, error) {
	cs, err := suite.Open("std")
	if err != nil {
		return nil, err
	}
	return cs.ServerTLS(cert)
}

// joinTransport dials via when it is set and otherwise dials the URL host.
// TLS server name stays the control-plane URL in either case.
func joinTransport(tlsCfg *tls.Config, via string) *http.Transport {
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	if via != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", via)
		}
	}
	return tr
}
