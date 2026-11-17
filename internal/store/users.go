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

// User is a management-UI account. M1 ships a single "admin" role.
// PasswordHash is the encoded Argon2id hash (salt and parameters
// included); times are stored as Unix milliseconds.
type User struct {
	Username     string
	PasswordHash []byte
	Role         string
	CreatedAt    time.Time
	LastLoginAt  *time.Time
}

// CreateUser inserts a new user. It fails when the username already
// exists (primary key conflict).
func (s *Store) CreateUser(ctx context.Context, u User) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, last_login_at)
		 VALUES (?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.Role, u.CreatedAt.UnixMilli(), nullMS(u.LastLoginAt))
	if err != nil {
		return fmt.Errorf("store: create user %q: %w", u.Username, err)
	}
	return nil
}

// CountUsers returns the number of management-UI accounts. A count of
// zero means the control plane has not been initialized yet.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count users: %w", err)
	}
	return n, nil
}

// GetUser loads a user by username. It returns ErrNotFound when the user
// does not exist.
func (s *Store) GetUser(ctx context.Context, username string) (User, error) {
	var u User
	var createdAt int64
	var lastLoginAt sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT username, password_hash, role, created_at, last_login_at
		 FROM users WHERE username = ?`, username).
		Scan(&u.Username, &u.PasswordHash, &u.Role, &createdAt, &lastLoginAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user %q: %w", username, err)
	}
	u.CreatedAt = time.UnixMilli(createdAt)
	u.LastLoginAt = timeFromNull(lastLoginAt)
	return u, nil
}

// UpdateUserLastLogin records a successful login time for username. It
// returns ErrNotFound when the user does not exist.
func (s *Store) UpdateUserLastLogin(ctx context.Context, username string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET last_login_at = ? WHERE username = ?`, at.UnixMilli(), username)
	return checkUpdated(res, err, "update user last login", username)
}

// RecordLoginFailure increments the consecutive login failure counter
// for username, creating the row on the first failure, and stamps the
// attempt time. Callers decide when a streak expires (see
// ClearLoginFailures); this method only counts.
func (s *Store) RecordLoginFailure(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO login_failures (username, failure_count, last_failure_at)
		 VALUES (?, 1, ?)
		 ON CONFLICT(username) DO UPDATE SET
		     failure_count = failure_count + 1,
		     last_failure_at = excluded.last_failure_at`,
		username, time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("store: record login failure %q: %w", username, err)
	}
	return nil
}

// ClearLoginFailures removes the failure counter for username, resetting
// the streak. It is called after a successful login and when a streak has
// expired. Clearing an absent counter is not an error.
func (s *Store) ClearLoginFailures(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_failures WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("store: clear login failures %q: %w", username, err)
	}
	return nil
}

// GetLoginFailures returns the consecutive failure count and the time of
// the last failed attempt for username. An absent counter yields
// (0, time.Time{}, nil).
func (s *Store) GetLoginFailures(ctx context.Context, username string) (int, time.Time, error) {
	var count int
	var lastMS int64
	err := s.db.QueryRowContext(ctx,
		`SELECT failure_count, last_failure_at FROM login_failures WHERE username = ?`, username).
		Scan(&count, &lastMS)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, nil
	}
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("store: get login failures %q: %w", username, err)
	}
	return count, time.UnixMilli(lastMS), nil
}
