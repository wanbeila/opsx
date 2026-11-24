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
)

// SigningKey is a control-plane ed25519 key used to sign packages.
// PrivKeySealed holds the MasterKey-sealed private key; this package
// stores the bytes and does not open them.
type SigningKey struct {
	KeyID         string
	Name          string
	PubKey        ed25519.PublicKey
	PrivKeySealed []byte
	CreatedAt     time.Time
}

// signingKeyColumns is the canonical column list used by signing key
// queries; it must stay in sync with scanSigningKey.
const signingKeyColumns = `key_id, name, pubkey, privkey_sealed, created_at`

// PutSigningKey inserts a signing key. A duplicate key_id conflicts and
// leaves the existing row unchanged.
func (s *Store) PutSigningKey(ctx context.Context, k SigningKey) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO signing_keys (`+signingKeyColumns+`) VALUES (?, ?, ?, ?, ?)`,
		k.KeyID, k.Name, []byte(k.PubKey), k.PrivKeySealed, k.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put signing key %q: %w", k.KeyID, err)
	}
	return nil
}

// GetSigningKey returns the signing key with the given id, or ErrNotFound.
func (s *Store) GetSigningKey(ctx context.Context, keyID string) (SigningKey, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+signingKeyColumns+` FROM signing_keys WHERE key_id = ?`, keyID)
	k, err := scanSigningKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SigningKey{}, ErrNotFound
	}
	if err != nil {
		return SigningKey{}, fmt.Errorf("store: get signing key %q: %w", keyID, err)
	}
	return k, nil
}

// ListSigningKeys returns all signing keys ordered by name, key id.
func (s *Store) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+signingKeyColumns+` FROM signing_keys ORDER BY name, key_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list signing keys: %w", err)
	}
	defer rows.Close()
	keys := make([]SigningKey, 0)
	for rows.Next() {
		k, err := scanSigningKey(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list signing keys: %w", err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list signing keys: %w", err)
	}
	return keys, nil
}

// DeleteSigningKey removes the signing key with the given id. It returns
// ErrNotFound when no key has that id.
func (s *Store) DeleteSigningKey(ctx context.Context, keyID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM signing_keys WHERE key_id = ?`, keyID)
	return checkUpdated(res, err, "delete signing key", keyID)
}

// scanSigningKey decodes one signing_keys row. It accepts both *sql.Row
// and *sql.Rows.
func scanSigningKey(row interface{ Scan(dest ...any) error }) (SigningKey, error) {
	var k SigningKey
	var pub, sealed []byte
	var createdAt int64
	err := row.Scan(&k.KeyID, &k.Name, &pub, &sealed, &createdAt)
	if err != nil {
		return SigningKey{}, err
	}
	k.PubKey = ed25519.PublicKey(pub)
	k.PrivKeySealed = sealed
	k.CreatedAt = time.UnixMilli(createdAt)
	return k, nil
}
