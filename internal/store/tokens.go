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
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// JoinToken is a one-time enrollment token for agents.
type JoinToken struct {
	ID         string
	SecretHash []byte
	Group      string
	RelayGroup string
	Role       string
	ExpiresAt  time.Time
	UsedAt     *time.Time
	UsedBy     string
	CreatedAt  time.Time
}

// CreateJoinToken inserts a new join token.
func (s *Store) CreateJoinToken(ctx context.Context, t JoinToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO join_tokens (id, secret_hash, group_name, expires_at, used_at, used_by, created_at, relay_group, role)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.SecretHash, t.Group, t.ExpiresAt.UnixMilli(), nullMS(t.UsedAt), t.UsedBy, t.CreatedAt.UnixMilli(), t.RelayGroup, t.Role)
	if err != nil {
		return fmt.Errorf("store: create join token %q: %w", t.ID, err)
	}
	return nil
}

// ConsumeJoinToken atomically marks a token as used by nodeID. The check and
// the update happen in a single UPDATE so that concurrent consumers cannot
// both succeed. It returns ErrTokenInvalid when the token is unknown, the
// secret hash does not match, the token is expired or already used; the
// reason is deliberately not distinguished.
func (s *Store) ConsumeJoinToken(ctx context.Context, id string, secretHash []byte, now time.Time, nodeID string) (JoinToken, error) {
	nowMS := now.UnixMilli()
	res, err := s.db.ExecContext(ctx,
		`UPDATE join_tokens SET used_at = ?, used_by = ?
		 WHERE id = ? AND secret_hash = ? AND used_at IS NULL AND expires_at > ?`,
		nowMS, nodeID, id, secretHash, nowMS)
	if err != nil {
		return JoinToken{}, fmt.Errorf("store: consume join token %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return JoinToken{}, fmt.Errorf("store: consume join token %q: %w", id, err)
	}
	if n != 1 {
		return JoinToken{}, ErrTokenInvalid
	}
	return s.getJoinToken(ctx, id)
}

// GetJoinToken loads a join token by id without consuming it. It returns
// ErrNotFound when the token does not exist.
func (s *Store) GetJoinToken(ctx context.Context, id string) (JoinToken, error) {
	return s.getJoinToken(ctx, id)
}

// joinTokenColumns is the canonical column list used by join token
// queries; it must stay in sync with scanJoinToken.
const joinTokenColumns = `id, secret_hash, group_name, expires_at, used_at, used_by, created_at, relay_group, role`

// ListJoinTokens returns all join tokens, newest first (ties broken by id).
func (s *Store) ListJoinTokens(ctx context.Context) ([]JoinToken, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+joinTokenColumns+` FROM join_tokens ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list join tokens: %w", err)
	}
	defer rows.Close()
	tokens := make([]JoinToken, 0)
	for rows.Next() {
		t, err := scanJoinToken(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list join tokens: %w", err)
		}
		tokens = append(tokens, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list join tokens: %w", err)
	}
	return tokens, nil
}

// DeleteJoinToken removes an unused join token. It returns ErrNotFound
// when no token has the given id and ErrTokenUsed when the token has
// already been consumed; consumed tokens are kept as enrollment history.
func (s *Store) DeleteJoinToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM join_tokens WHERE id = ? AND used_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("store: delete join token %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete join token %q: %w", id, err)
	}
	if n > 0 {
		return nil
	}
	// Nothing was deleted: distinguish an unknown id from a used token.
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM join_tokens WHERE id = ?)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("store: delete join token %q: %w", id, err)
	}
	if exists == 0 {
		return ErrNotFound
	}
	return ErrTokenUsed
}

// getJoinToken loads a token row by id.
func (s *Store) getJoinToken(ctx context.Context, id string) (JoinToken, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+joinTokenColumns+` FROM join_tokens WHERE id = ?`, id)
	t, err := scanJoinToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return JoinToken{}, ErrNotFound
	}
	if err != nil {
		return JoinToken{}, fmt.Errorf("store: get join token %q: %w", id, err)
	}
	return t, nil
}

// scanJoinToken decodes one join_tokens row. It accepts both *sql.Row and
// *sql.Rows.
func scanJoinToken(row interface{ Scan(dest ...any) error }) (JoinToken, error) {
	var t JoinToken
	var expiresAt, createdAt int64
	var usedAt sql.NullInt64
	err := row.Scan(&t.ID, &t.SecretHash, &t.Group, &expiresAt, &usedAt, &t.UsedBy, &createdAt, &t.RelayGroup, &t.Role)
	if err != nil {
		return JoinToken{}, err
	}
	t.ExpiresAt = time.UnixMilli(expiresAt)
	t.CreatedAt = time.UnixMilli(createdAt)
	t.UsedAt = timeFromNull(usedAt)
	return t, nil
}
