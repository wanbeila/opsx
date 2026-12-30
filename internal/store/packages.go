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
	"sort"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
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
		`INSERT INTO packages (`+packageColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name=excluded.name, version=excluded.version, revision=excluded.revision,
		   manifest=excluded.manifest, lock=excluded.lock, templates=excluded.templates,
		   trust=excluded.trust, signer_key_id=excluded.signer_key_id, created_at=excluded.created_at`,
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

// DeletePackage removes the package with the given id. It returns
// ErrNotFound when no package has that id. Reference checks are the
// caller's responsibility.
func (s *Store) DeletePackage(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM packages WHERE id = ?`, id)
	return checkUpdated(res, err, "delete package", id)
}

// PackageUsage lists what still points at a package. Deployments and
// Adoptions are runtime references (deployment name, adoption external
// name). Bundles are "<name>@<version>" product bundles whose manifest
// requires this package's (name, version), and only when this row is the
// sole packages row for that pair. A missing package is ErrNotFound.
type PackageUsage struct {
	Deployments []string
	Adoptions   []string
	Bundles     []string
}

// InUse reports whether any deployment, adoption, or bundle references
// the package.
func (u PackageUsage) InUse() bool {
	return len(u.Deployments) > 0 || len(u.Adoptions) > 0 || len(u.Bundles) > 0
}

// InRuntimeUse reports whether a deployment or adoption references the
// package. A bundle reference alone is not runtime use.
func (u PackageUsage) InRuntimeUse() bool {
	return len(u.Deployments) > 0 || len(u.Adoptions) > 0
}

// PackageUsage returns the deployments, adoptions, and product bundles
// that reference pkgID.
func (s *Store) PackageUsage(ctx context.Context, pkgID string) (PackageUsage, error) {
	p, err := s.GetPackage(ctx, pkgID)
	if err != nil {
		return PackageUsage{}, err
	}
	deps, err := s.queryStrings(ctx,
		`SELECT name FROM deployments WHERE package_id = ? ORDER BY name`, pkgID)
	if err != nil {
		return PackageUsage{}, fmt.Errorf("store: package usage %q deployments: %w", pkgID, err)
	}
	adoptions, err := s.queryStrings(ctx,
		`SELECT external_name FROM adoption_plans WHERE package_id = ? ORDER BY external_name`, pkgID)
	if err != nil {
		return PackageUsage{}, fmt.Errorf("store: package usage %q adoptions: %w", pkgID, err)
	}
	bundles, err := s.bundleReferrers(ctx, p.Name, p.Version)
	if err != nil {
		return PackageUsage{}, err
	}
	return PackageUsage{Deployments: deps, Adoptions: adoptions, Bundles: bundles}, nil
}

// bundleReferrers lists product bundles that require the package name and
// version. When more than one packages row shares that pair, the bundle
// does not name a single revision, so the result is empty.
func (s *Store) bundleReferrers(ctx context.Context, name, version string) ([]string, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM packages WHERE name = ? AND version = ?`, name, version).Scan(&n); err != nil {
		return nil, fmt.Errorf("store: package usage count %s@%s: %w", name, version, err)
	}
	if n > 1 {
		return []string{}, nil
	}
	all, err := s.ListProductBundles(ctx)
	if err != nil {
		return nil, err
	}
	refs := make([]string, 0)
	for _, b := range all {
		parsed, err := pkgformat.ParseBundle([]byte(b.Manifest))
		if err != nil {
			return nil, fmt.Errorf("store: package usage bundle %s@%s: %w", b.Name, b.Version, err)
		}
		for _, comp := range parsed.Components {
			if comp.Package == name && comp.Version == version {
				refs = append(refs, parsed.Metadata.Name+"@"+parsed.Metadata.Version)
				break
			}
		}
	}
	sort.Strings(refs)
	return refs, nil
}

// ArtifactReferrers returns the IDs of packages whose artifacts.lock
// contains sha, sorted. An unreferenced sha yields an empty slice.
// Empty locks are skipped; a lock that does not parse is an error.
func (s *Store) ArtifactReferrers(ctx context.Context, sha string) ([]string, error) {
	pkgs, err := s.ListPackages(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0)
	for _, p := range pkgs {
		if len(p.Lock) == 0 {
			continue
		}
		lock, err := pkgformat.ParseLock(p.Lock)
		if err != nil {
			return nil, fmt.Errorf("store: artifact referrers %q: package %q: %w", sha, p.ID, err)
		}
		if lock == nil {
			continue
		}
		for _, entry := range lock.Artifacts {
			if entry.SHA256 == sha {
				ids = append(ids, p.ID)
				break
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// queryStrings runs a query that returns one string column.
func (s *Store) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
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
