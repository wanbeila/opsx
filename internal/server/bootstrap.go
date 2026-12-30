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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Names of the sealed secrets and settings persisted by the control plane.
// Each secret is sealed with its own name as AAD.
const (
	secretCAKey      = "ca.key"
	secretServerCert = "server.cert"
	secretServerKey  = "server.key"

	settingCACertPEM = "ca_cert_pem"
	settingAdvertise = "advertise"

	// settingInitTokenHash holds hex(sha256(token)) of the pending
	// initialization token. It must stay in sync with internal/api
	// (init.go), which verifies and consumes the token.
	settingInitTokenHash = "init_token_hash"
)

// initTokenBytes is the entropy of the initialization token: 32 random
// bytes, printed as 64 hex characters.
const initTokenBytes = 32

// ErrAlreadyInitialized is returned by CreateInitToken once any admin
// user exists: the initialization token can no longer be issued.
var ErrAlreadyInitialized = errors.New("server: control plane already initialized")

// CreateInitToken generates a fresh one-time initialization token and
// persists only its SHA-256 hash, so the plaintext token never touches
// the database. It refuses with ErrAlreadyInitialized once any user
// exists. Any previously pending token is invalidated: the token is
// regenerated on every startup while uninitialized and on every
// "opsx init-token" invocation, and only the most recent one works.
func CreateInitToken(ctx context.Context, st *store.Store) (string, error) {
	n, err := st.CountUsers(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		return "", ErrAlreadyInitialized
	}
	var raw [initTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("server: generate init token: %w", err)
	}
	token := hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(token))
	if err := st.PutSetting(ctx, settingInitTokenHash, hex.EncodeToString(sum[:])); err != nil {
		return "", err
	}
	return token, nil
}

// ErrMasterKeyMissing is returned when the database already holds sealed
// data but the master key is unavailable. It wraps seal.ErrNoMasterKey;
// the message names the key file and asks for recovery from escrow material.
var ErrMasterKeyMissing = errors.New("master key missing")

// loadMasterKey loads (or, on a fresh database, creates) the master key.
// A sealed secret or backup keyset requires recovery of the original key.
func loadMasterKey(ctx context.Context, st *store.Store, path string) (seal.Key, error) {
	sealed, err := st.HasSealedData(ctx)
	if err != nil {
		return seal.Key{}, err
	}
	key, err := seal.LoadOrCreateKey(path, !sealed)
	if err != nil {
		if errors.Is(err, seal.ErrNoMasterKey) {
			return seal.Key{}, fmt.Errorf("%w: %w: %s，请用托管材料恢复主密钥",
				ErrMasterKeyMissing, err, path)
		}
		return seal.Key{}, err
	}
	return key, nil
}

// loadOrCreateCA reads the sealed CA key and the stored CA certificate.
// Only initialize a missing CA if no sealed archives depend on the
// original master key. A half-present CA is always an error.
func loadOrCreateCA(ctx context.Context, st *store.Store, key seal.Key) (*pki.CA, error) {
	keyBlob, keyErr := st.GetSecret(ctx, secretCAKey)
	certPEM, certErr := st.GetSetting(ctx, settingCACertPEM)
	keyMissing := errors.Is(keyErr, store.ErrNotFound)
	certMissing := errors.Is(certErr, store.ErrNotFound)

	switch {
	case keyMissing && certMissing:
		sealed, err := st.HasSealedArchives(ctx)
		if err != nil {
			return nil, err
		}
		if sealed {
			return nil, errors.New("server: 已有加密归档但缺少 CA，请恢复原控制面台账和对应主密钥")
		}
		ca, err := pki.NewCA(time.Now())
		if err != nil {
			return nil, fmt.Errorf("server: create CA: %w", err)
		}
		keyPEM, err := ca.KeyPEM()
		if err != nil {
			return nil, fmt.Errorf("server: marshal CA key: %w", err)
		}
		blob, err := seal.Seal(key, keyPEM, []byte(secretCAKey))
		if err != nil {
			return nil, fmt.Errorf("server: seal CA key: %w", err)
		}
		if err := st.PutSecret(ctx, secretCAKey, blob); err != nil {
			return nil, err
		}
		if err := st.PutSetting(ctx, settingCACertPEM, string(ca.CertPEM())); err != nil {
			return nil, err
		}
		return ca, nil
	case keyMissing != certMissing:
		return nil, errors.New("server: inconsistent CA state: key and certificate must both be present or both absent")
	case keyErr != nil:
		return nil, keyErr
	case certErr != nil:
		return nil, certErr
	}

	keyPEM, err := seal.Open(key, keyBlob, []byte(secretCAKey))
	if err != nil {
		return nil, fmt.Errorf("server: decrypt CA key: %w", err)
	}
	ca, err := pki.ParseCA([]byte(certPEM), keyPEM)
	if err != nil {
		return nil, fmt.Errorf("server: parse CA: %w", err)
	}
	return ca, nil
}

// loadOrIssueServerCert reads the sealed server certificate and key,
// reissuing them when either is missing, unreadable, or no longer matches
// the advertised hosts / remaining validity requirements.
func loadOrIssueServerCert(ctx context.Context, st *store.Store, key seal.Key, ca *pki.CA, hosts []string) (certPEM, keyPEM []byte, err error) {
	certBlob, certErr := st.GetSecret(ctx, secretServerCert)
	keyBlob, keyErr := st.GetSecret(ctx, secretServerKey)
	if certErr != nil && !errors.Is(certErr, store.ErrNotFound) {
		return nil, nil, certErr
	}
	if keyErr != nil && !errors.Is(keyErr, store.ErrNotFound) {
		return nil, nil, keyErr
	}

	if certErr == nil && keyErr == nil {
		certPEM, err = seal.Open(key, certBlob, []byte(secretServerCert))
		if err != nil {
			return nil, nil, fmt.Errorf("server: decrypt server certificate: %w", err)
		}
		keyPEM, err = seal.Open(key, keyBlob, []byte(secretServerKey))
		if err != nil {
			return nil, nil, fmt.Errorf("server: decrypt server key: %w", err)
		}
		cert, parseErr := pki.ParseCertPEM(certPEM)
		if parseErr == nil && !pki.ServerCertNeedsReissue(cert, hosts, time.Now()) {
			return certPEM, keyPEM, nil
		}
		// Unparseable or stale certificate: fall through and reissue.
	}

	certPEM, keyPEM, err = ca.IssueServer(hosts, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("server: issue server certificate: %w", err)
	}
	certBlob, err = seal.Seal(key, certPEM, []byte(secretServerCert))
	if err != nil {
		return nil, nil, fmt.Errorf("server: seal server certificate: %w", err)
	}
	keyBlob, err = seal.Seal(key, keyPEM, []byte(secretServerKey))
	if err != nil {
		return nil, nil, fmt.Errorf("server: seal server key: %w", err)
	}
	if err := st.PutSecret(ctx, secretServerCert, certBlob); err != nil {
		return nil, nil, err
	}
	if err := st.PutSecret(ctx, secretServerKey, keyBlob); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// serverHosts builds the SAN host set for the server certificate: the
// advertised addresses plus localhost and 127.0.0.1, deduplicated.
func serverHosts(advertise []string) []string {
	seen := make(map[string]bool)
	hosts := make([]string, 0, len(advertise)+2)
	for _, h := range append(append([]string{}, advertise...), "localhost", "127.0.0.1") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	return hosts
}
