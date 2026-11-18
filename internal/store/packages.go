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

package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgsign"
)

// PackageRecord is an imported installation package. Manifest and Lock
// hold the original package.yaml and artifacts.lock bytes. Templates is
// the JSON-encoded map of package-relative template paths (e.g.
// "templates/daemon.json.tmpl") to their contents, collected from the
// archive's templates/ entries at import; nil means no templates (stored
// as the empty JSON object "{}"). Trust is "signed" or "unsigned"
// (pkgsign.Trust); SignerKeyID is empty for unsigned packages.
type PackageRecord struct {
	ID          string // name-version-revision
	Name        string
	Version     string
	Revision    int
	Manifest    []byte
	Lock        []byte
	Templates   []byte
	Trust       string
	SignerKeyID string
	CreatedAt   time.Time
}

// TrustedKey is a publisher public key trusted to sign packages. KeyID
// is pkgsign.KeyID(PubKey).
type TrustedKey struct {
	KeyID     string
	Name      string
	PubKey    ed25519.PublicKey
	CreatedAt time.Time
}

// packageColumns is the canonical column list used by package queries;
// it must stay in sync with scanPackage.
const packageColumns = `id, name, version, revision, manifest, lock, templates, trust, signer_key_id, created_at`

// trustedKeyColumns is the canonical column list used by trusted key
// queries; it must stay in sync with scanTrustedKey.
const trustedKeyColumns = `key_id, name, pubkey, created_at`

// PutPackage inserts a package record, replacing any existing record
// with the same id so re-importing a package is idempotent. A nil
// Templates map is stored as the empty JSON object "{}", the column
// default, so records without templates round-trip as nil.
func (s *Store) PutPackage(ctx context.Context, p PackageRecord) error {
	templates := p.Templates
	if templates == nil {
		templates = []byte("{}")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO packages (`+packageColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Version, p.Revision, p.Manifest, p.Lock, templates, p.Trust, p.SignerKeyID, p.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put package %q: %w", p.ID, err)
	}
	return nil
}

// GetPackage returns the package with the given id, or ErrNotFound.
func (s *Store) GetPackage(ctx context.Context, id string) (PackageRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packageColumns+` FROM packages WHERE id = ?`, id)
	p, err := scanPackage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PackageRecord{}, ErrNotFound
	}
	if err != nil {
		return PackageRecord{}, fmt.Errorf("store: get package %q: %w", id, err)
	}
	return p, nil
}

// ListPackages returns all packages ordered by name, version, revision.
func (s *Store) ListPackages(ctx context.Context) ([]PackageRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+packageColumns+` FROM packages ORDER BY name, version, revision`)
	if err != nil {
		return nil, fmt.Errorf("store: list packages: %w", err)
	}
	defer rows.Close()
	pkgs := make([]PackageRecord, 0)
	for rows.Next() {
		p, err := scanPackage(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list packages: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list packages: %w", err)
	}
	return pkgs, nil
}

// AddTrustedKey registers a publisher public key under the given name.
// The key id is derived from the key itself; adding an already-trusted
// key again returns an error.
func (s *Store) AddTrustedKey(ctx context.Context, name string, pub ed25519.PublicKey) error {
	if name == "" {
		return fmt.Errorf("store: add trusted key: name must not be empty")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("store: add trusted key %q: invalid public key size %d", name, len(pub))
	}
	keyID := pkgsign.KeyID(pub)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO trusted_keys (`+trustedKeyColumns+`) VALUES (?, ?, ?, ?)`,
		keyID, name, []byte(pub), time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("store: add trusted key %q: %w", name, err)
	}
	return nil
}

// GetTrustedKey returns the name and public key registered under keyID,
// or ErrNotFound.
func (s *Store) GetTrustedKey(ctx context.Context, keyID string) (string, ed25519.PublicKey, error) {
	var name string
	var pub []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT name, pubkey FROM trusted_keys WHERE key_id = ?`, keyID).Scan(&name, &pub)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, fmt.Errorf("store: get trusted key %q: %w", keyID, err)
	}
	return name, ed25519.PublicKey(pub), nil
}

// ListTrustedKeys returns all trusted keys ordered by name, key id.
func (s *Store) ListTrustedKeys(ctx context.Context) ([]TrustedKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+trustedKeyColumns+` FROM trusted_keys ORDER BY name, key_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list trusted keys: %w", err)
	}
	defer rows.Close()
	keys := make([]TrustedKey, 0)
	for rows.Next() {
		k, err := scanTrustedKey(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list trusted keys: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list trusted keys: %w", err)
	}
	return keys, nil
}

// RemoveTrustedKey deletes the trusted key with the given key id. It
// returns ErrNotFound when no key has the given id.
func (s *Store) RemoveTrustedKey(ctx context.Context, keyID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM trusted_keys WHERE key_id = ?`, keyID)
	return checkUpdated(res, err, "remove trusted key", keyID)
}

// scanPackage decodes one packages row. It accepts both *sql.Row and
// *sql.Rows. The empty templates object "{}" (the column default, written
// by PutPackage for nil Templates) decodes back to nil so records without
// templates round-trip unchanged.
func scanPackage(row interface{ Scan(dest ...any) error }) (PackageRecord, error) {
	var p PackageRecord
	var createdAt int64
	err := row.Scan(&p.ID, &p.Name, &p.Version, &p.Revision, &p.Manifest, &p.Lock, &p.Templates, &p.Trust, &p.SignerKeyID, &createdAt)
	if err != nil {
		return PackageRecord{}, err
	}
	if string(p.Templates) == "{}" {
		p.Templates = nil
	}
	p.CreatedAt = time.UnixMilli(createdAt)
	return p, nil
}

// scanTrustedKey decodes one trusted_keys row. It accepts both *sql.Row
// and *sql.Rows.
func scanTrustedKey(row interface{ Scan(dest ...any) error }) (TrustedKey, error) {
	var k TrustedKey
	var pub []byte
	var createdAt int64
	err := row.Scan(&k.KeyID, &k.Name, &pub, &createdAt)
	if err != nil {
		return TrustedKey{}, err
	}
	k.PubKey = ed25519.PublicKey(pub)
	k.CreatedAt = time.UnixMilli(createdAt)
	return k, nil
}
