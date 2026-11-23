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
	"strings"
	"time"
)

// SetUserEmail stores the email that OIDC uses to find this user.
// An empty email clears it. A duplicate non-empty email is rejected.
func (s *Store) SetUserEmail(ctx context.Context, username, email string) error {
	email = strings.TrimSpace(email)
	res, err := s.db.ExecContext(ctx, `UPDATE users SET email = ? WHERE username = ?`, email, username)
	if err != nil {
		return fmt.Errorf("store: set user email %q: %w", username, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set user email %q: %w", username, err)
	}
	if n == 0 {
		return fmt.Errorf("store: set user email %q: %w", username, ErrNotFound)
	}
	return nil
}

// GetUserByEmail loads the local user for an OIDC email claim.
// An empty email and an unknown email are ErrNotFound. No row is created.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return User{}, ErrNotFound
	}
	var username string
	err := s.db.QueryRowContext(ctx,
		`SELECT username FROM users WHERE email = ?`, email).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user by email: %w", err)
	}
	return s.GetUser(ctx, username)
}

// SaveOIDCState records a single-use authorization state.
func (s *Store) SaveOIDCState(ctx context.Context, state string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_states (state, expires_at) VALUES (?, ?)`,
		state, expires.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: save oidc state: %w", err)
	}
	return nil
}

// ConsumeOIDCState deletes a state that matches and has not expired.
// A missing, mismatched, or expired state is ErrNotFound.
func (s *Store) ConsumeOIDCState(ctx context.Context, state string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM oidc_states WHERE state = ? AND expires_at > ?`,
		state, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: consume oidc state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: consume oidc state: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
