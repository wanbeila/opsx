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
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

// API token scopes. Join tokens are a different credential.
const (
	APITokenScopeWrite       = "metrics.write"
	APITokenScopeRead        = "metrics.read"
	APITokenScopeStoreSubmit = "store.submit"
)

// ErrAPITokenNotFound is returned when no stored hash matches.
var ErrAPITokenNotFound = errors.New("api token not found")

// APIToken is the public view of a token. The plaintext and the hash
// are never included.
type APIToken struct {
	ID        string
	Name      string
	Scope     string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CreateAPIToken stores the SHA-256 hex of a token. The caller keeps the
// plaintext and shows it once.
func (s *Store) CreateAPIToken(ctx context.Context, id, name, hash, scope string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (id, name, hash, scope, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, name, hash, scope, expires.UnixMilli(), time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("store: create api token: %w", err)
	}
	return nil
}

// LookupAPIToken compares hash to every stored hash in constant time and
// returns the matching token. An expired match is still returned so the
// caller can answer 401 rather than treat it as unknown.
func (s *Store) LookupAPIToken(ctx context.Context, hash string) (id, scope string, expires time.Time, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, hash, scope, expires_at FROM api_tokens`)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
	}
	defer rows.Close()
	var foundID, foundScope string
	var foundExp int64
	matched := false
	for rows.Next() {
		var rowID, rowHash, rowScope string
		var exp int64
		if err := rows.Scan(&rowID, &rowHash, &rowScope, &exp); err != nil {
			return "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(rowHash), []byte(hash)) == 1 {
			matched = true
			foundID, foundScope, foundExp = rowID, rowScope, exp
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
	}
	if !matched {
		return "", "", time.Time{}, ErrAPITokenNotFound
	}
	return foundID, foundScope, time.UnixMilli(foundExp), nil
}

// LookupAPITokenWithName is like LookupAPIToken and also returns the token's
// human-readable name for attribution in audit logs and store submissions.
func (s *Store) LookupAPITokenWithName(ctx context.Context, hash string) (id, name, scope string, expires time.Time, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, hash, scope, expires_at FROM api_tokens`)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
	}
	defer rows.Close()
	var foundID, foundName, foundScope string
	var foundExp int64
	matched := false
	for rows.Next() {
		var rowID, rowName, rowHash, rowScope string
		var exp int64
		if err := rows.Scan(&rowID, &rowName, &rowHash, &rowScope, &exp); err != nil {
			return "", "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(rowHash), []byte(hash)) == 1 {
			matched = true
			foundID, foundName, foundScope, foundExp = rowID, rowName, rowScope, exp
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("store: lookup api token: %w", err)
	}
	if !matched {
		return "", "", "", time.Time{}, ErrAPITokenNotFound
	}
	return foundID, foundName, foundScope, time.UnixMilli(foundExp), nil
}

// ListAPITokens returns every token without its hash.
func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, scope, expires_at, created_at FROM api_tokens ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("store: list api tokens: %w", err)
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var tok APIToken
		var exp, created int64
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.Scope, &exp, &created); err != nil {
			return nil, fmt.Errorf("store: list api tokens: %w", err)
		}
		tok.ExpiresAt = time.UnixMilli(exp)
		tok.CreatedAt = time.UnixMilli(created)
		out = append(out, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list api tokens: %w", err)
	}
	return out, nil
}

// DeleteAPIToken removes one token. A missing id returns ErrNotFound.
func (s *Store) DeleteAPIToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete api token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete api token: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
