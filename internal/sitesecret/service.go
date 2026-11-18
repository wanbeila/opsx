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

// Package sitesecret generates and manages site- and instance-scoped
// secrets (docs/specs/03-package-format.md sections 5-6,
// docs/specs/04-security-model.md section 8).
//
// Secrets are generated once on first install and reused on every
// redeploy or migration — never regenerated. Values are sealed with the
// master key (AES-256-GCM envelope encryption, AAD = storage name) before
// they touch the database; plaintext never persists. Without a master
// key every operation fails closed with seal.ErrNoMasterKey.
//
// Storage names: site-level "site:<siteKey>", instance-level
// "dep:<deploymentID>:<param>". rotate:dual secrets keep the previous
// value after rotation until an explicit ClearPrevious.
package sitesecret

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

var (
	// ErrImmutable is returned when modifying or rotating a secret that
	// was stored with immutable:true.
	ErrImmutable = errors.New("sitesecret: secret is immutable")
	// ErrGenerateMismatch is returned when a package references a site
	// key with a generate kind different from the stored one (spec 03
	// section 20: same siteKey must agree across packages).
	ErrGenerateMismatch = errors.New("sitesecret: generate kind mismatch for shared site key")
	// ErrNotRotatable is returned when rotating a secret that is not
	// rotate:dual or has no generator (user-provided value).
	ErrNotRotatable = errors.New("sitesecret: secret is not rotatable")
	// ErrMissingValue is returned by Ensure when no value exists and the
	// spec declares no generate kind: required secrets must be given a
	// user value or a generator.
	ErrMissingValue = errors.New("sitesecret: secret requires a user value or a generate kind")
	// ErrInvalidScope is returned when a scope identifies neither a site
	// key nor a deployment+param pair.
	ErrInvalidScope = errors.New("sitesecret: invalid scope")
)

// Scope locates a secret. A non-empty SiteKey selects the shared
// site-level secret "site:<SiteKey>" (DeploymentID and Param are then
// irrelevant); otherwise the instance-level "dep:<DeploymentID>:<Param>"
// is used.
type Scope struct {
	SiteKey      string
	DeploymentID string
	Param        string
}

func (sc Scope) name() (string, error) {
	if sc.SiteKey != "" {
		return "site:" + sc.SiteKey, nil
	}
	if sc.DeploymentID == "" || sc.Param == "" {
		return "", fmt.Errorf("%w: need SiteKey or DeploymentID+Param", ErrInvalidScope)
	}
	return "dep:" + sc.DeploymentID + ":" + sc.Param, nil
}

// Meta describes a stored secret without ever exposing its value.
type Meta struct {
	Name        string
	Generate    string
	Immutable   bool
	Dual        bool
	HasPrevious bool
	CreatedAt   time.Time
	RotatedAt   time.Time // zero when never rotated
}

// Service generates, seals and rotates secrets on top of the shared
// store. A single Service instance serializes its read-modify-write
// sequences so concurrent Ensure calls can never race into regenerating
// an existing secret.
type Service struct {
	st  *store.Store
	key seal.Key
	mu  sync.Mutex
}

// NewService builds a service bound to st and the master key. A zero key
// makes every operation fail closed with seal.ErrNoMasterKey.
func NewService(st *store.Store, key seal.Key) *Service {
	return &Service{st: st, key: key}
}

// record is the sealed JSON payload stored under a secret name.
// Timestamps are Unix milliseconds, matching the store convention.
type record struct {
	Value     any    `json:"value"`
	Generate  string `json:"generate"`
	Immutable bool   `json:"immutable"`
	Rotate    string `json:"rotate"`
	Previous  any    `json:"previous,omitempty"`
	CreatedAt int64  `json:"created_at"`
	RotatedAt int64  `json:"rotated_at,omitempty"`
}

// requireKey fails closed when no master key is configured. Note that
// seal.Seal itself would accept a zero key as a valid AES key, so this
// guard — not the seal layer — is what prevents plaintext-equivalent
// storage under a missing master key.
func (s *Service) requireKey() error {
	if s.key == (seal.Key{}) {
		return seal.ErrNoMasterKey
	}
	return nil
}

// load reads and opens the record stored under name. store.ErrNotFound
// passes through unchanged.
func (s *Service) load(ctx context.Context, name string) (*record, error) {
	blob, err := s.st.GetSecret(ctx, name)
	if err != nil {
		return nil, err
	}
	plain, err := seal.Open(s.key, blob, []byte(name))
	if err != nil {
		return nil, fmt.Errorf("sitesecret: open %q: %w", name, err)
	}
	var rec record
	if err := json.Unmarshal(plain, &rec); err != nil {
		return nil, fmt.Errorf("sitesecret: decode %q: %w", name, err)
	}
	return &rec, nil
}

// save seals rec under name (AAD = name) and stores the blob.
func (s *Service) save(ctx context.Context, name string, rec *record) error {
	plain, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("sitesecret: encode %q: %w", name, err)
	}
	blob, err := seal.Seal(s.key, plain, []byte(name))
	if err != nil {
		return fmt.Errorf("sitesecret: seal %q: %w", name, err)
	}
	return s.st.PutSecret(ctx, name, blob)
}

// Ensure returns the secret value for scope, generating and sealing it
// on first use. An existing secret is always reused as-is — redeploy and
// migration never regenerate. When spec.Generate differs from the stored
// generate kind the call fails with ErrGenerateMismatch instead of
// silently replacing the value. Without a stored value and without a
// generate kind it fails with ErrMissingValue.
func (s *Service) Ensure(ctx context.Context, scope Scope, spec pkgformat.ParamSpec) (any, error) {
	if err := s.requireKey(); err != nil {
		return nil, err
	}
	name, err := scope.name()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.load(ctx, name)
	switch {
	case err == nil:
		if spec.Generate != "" && rec.Generate != spec.Generate {
			return nil, fmt.Errorf("%w: %q stored %q, requested %q", ErrGenerateMismatch, name, rec.Generate, spec.Generate)
		}
		return rec.Value, nil
	case errors.Is(err, store.ErrNotFound):
		if spec.Generate == "" {
			return nil, fmt.Errorf("%w: %q", ErrMissingValue, name)
		}
		value, err := generate(spec.Generate, name)
		if err != nil {
			return nil, err
		}
		rec = &record{
			Value:     value,
			Generate:  spec.Generate,
			Immutable: spec.Immutable,
			Rotate:    spec.Rotate,
			CreatedAt: time.Now().UnixMilli(),
		}
		if err := s.save(ctx, name, rec); err != nil {
			return nil, err
		}
		return value, nil
	default:
		return nil, err
	}
}

// Get decrypts the secret for rendering. rotate:dual secrets return
// map{"current": value, "previous": previous} (previous may be nil);
// every other secret returns its value as stored.
func (s *Service) Get(ctx context.Context, scope Scope) (any, error) {
	if err := s.requireKey(); err != nil {
		return nil, err
	}
	name, err := scope.name()
	if err != nil {
		return nil, err
	}
	rec, err := s.load(ctx, name)
	if err != nil {
		return nil, err
	}
	if rec.Rotate == "dual" {
		return map[string]any{"current": rec.Value, "previous": rec.Previous}, nil
	}
	return rec.Value, nil
}

// SetUserValue stores a user-provided secret value (generate kind "").
// An existing immutable secret is rejected with ErrImmutable; otherwise
// the value is overwritten and any rotated previous value is dropped.
func (s *Service) SetUserValue(ctx context.Context, scope Scope, spec pkgformat.ParamSpec, value string) error {
	if err := s.requireKey(); err != nil {
		return err
	}
	name, err := scope.name()
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.load(ctx, name)
	switch {
	case err == nil:
		if rec.Immutable {
			return fmt.Errorf("%w: %q", ErrImmutable, name)
		}
		rec.Value = value
		rec.Generate = ""
		rec.Immutable = spec.Immutable
		rec.Rotate = spec.Rotate
		rec.Previous = nil
		rec.RotatedAt = 0
	case errors.Is(err, store.ErrNotFound):
		rec = &record{
			Value:     value,
			Immutable: spec.Immutable,
			Rotate:    spec.Rotate,
			CreatedAt: time.Now().UnixMilli(),
		}
	default:
		return err
	}
	return s.save(ctx, name, rec)
}

// Rotate generates a fresh value for the rotate:dual site secret,
// demoting the old current value to previous. Immutable secrets, non-dual
// secrets and user-provided values (no generator) are rejected. previous
// survives until ClearPrevious is called explicitly.
func (s *Service) Rotate(ctx context.Context, siteKey string) error {
	if err := s.requireKey(); err != nil {
		return err
	}
	if siteKey == "" {
		return fmt.Errorf("%w: empty site key", ErrInvalidScope)
	}
	name := "site:" + siteKey

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.load(ctx, name)
	if err != nil {
		return err
	}
	if rec.Immutable {
		return fmt.Errorf("%w: %q", ErrImmutable, name)
	}
	if rec.Rotate != "dual" {
		return fmt.Errorf("%w: %q is not rotate:dual", ErrNotRotatable, name)
	}
	if rec.Generate == "" {
		return fmt.Errorf("%w: %q has no generator (user-provided value)", ErrNotRotatable, name)
	}
	value, err := generate(rec.Generate, name)
	if err != nil {
		return err
	}
	rec.Previous = rec.Value
	rec.Value = value
	rec.RotatedAt = time.Now().UnixMilli()
	return s.save(ctx, name, rec)
}

// ClearPrevious drops the previous value of a site secret after all
// consumers have confirmed the rotation. It is idempotent.
func (s *Service) ClearPrevious(ctx context.Context, siteKey string) error {
	if err := s.requireKey(); err != nil {
		return err
	}
	if siteKey == "" {
		return fmt.Errorf("%w: empty site key", ErrInvalidScope)
	}
	name := "site:" + siteKey

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, err := s.load(ctx, name)
	if err != nil {
		return err
	}
	rec.Previous = nil
	return s.save(ctx, name, rec)
}

// ListMeta returns metadata for every site- and instance-level secret,
// sorted by name within each scope. Values are never included.
func (s *Service) ListMeta(ctx context.Context) ([]Meta, error) {
	if err := s.requireKey(); err != nil {
		return nil, err
	}
	var names []string
	for _, prefix := range []string{"site:", "dep:"} {
		ns, err := s.st.ListSecretNames(ctx, prefix)
		if err != nil {
			return nil, err
		}
		names = append(names, ns...)
	}
	metas := make([]Meta, 0, len(names))
	for _, name := range names {
		rec, err := s.load(ctx, name)
		if err != nil {
			return nil, err
		}
		mt := Meta{
			Name:        name,
			Generate:    rec.Generate,
			Immutable:   rec.Immutable,
			Dual:        rec.Rotate == "dual",
			HasPrevious: rec.Previous != nil,
			CreatedAt:   time.UnixMilli(rec.CreatedAt),
		}
		if rec.RotatedAt != 0 {
			mt.RotatedAt = time.UnixMilli(rec.RotatedAt)
		}
		metas = append(metas, mt)
	}
	return metas, nil
}

// generate produces a fresh value for the given kind (spec 03 section 5).
// name is used as the certificate common name for cert-based kinds.
func generate(kind, name string) (any, error) {
	switch kind {
	case "random32":
		return randomBase64URL(32)
	case "random64":
		return randomBase64URL(64)
	case "hex64":
		raw, err := randomBytes(32)
		if err != nil {
			return nil, err
		}
		return hex.EncodeToString(raw), nil
	case "tls-cert":
		priv, cert, err := selfSignedCert(name)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("sitesecret: marshal key: %w", err)
		}
		return map[string]any{
			"cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
			"key":  string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		}, nil
	case "pkcs12":
		priv, cert, err := selfSignedCert(name)
		if err != nil {
			return nil, err
		}
		password, err := randomBase64URL(32)
		if err != nil {
			return nil, err
		}
		pfx, err := pkcs12.Encode(rand.Reader, priv, cert, nil, password)
		if err != nil {
			return nil, fmt.Errorf("sitesecret: encode pkcs12: %w", err)
		}
		return map[string]any{
			"keystore": base64.StdEncoding.EncodeToString(pfx),
			"password": password,
		}, nil
	default:
		return nil, fmt.Errorf("sitesecret: unknown generate kind %q", kind)
	}
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("sitesecret: random bytes: %w", err)
	}
	return buf, nil
}

func randomBase64URL(n int) (string, error) {
	raw, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// selfSignedCert creates an ECDSA P-256 self-signed certificate valid
// for ~10 years, shared by the tls-cert and pkcs12 generators.
func selfSignedCert(name string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sitesecret: generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("sitesecret: serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"opsx"}},
		NotBefore:             now.Add(-time.Hour), // tolerate clock skew
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("sitesecret: create certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("sitesecret: parse certificate: %w", err)
	}
	return priv, cert, nil
}
