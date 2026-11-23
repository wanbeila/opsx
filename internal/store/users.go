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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/authz"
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
	Scope        authz.Scope
	// ExpiresAt is set only for a vendor assistance account. Nil means
	// the account does not expire.
	ExpiresAt *time.Time
	Email     string
}

// CreateUser inserts a new user. It fails when the username already
// exists (primary key conflict).
func (s *Store) CreateUser(ctx context.Context, u User) error {
	scope, err := encodeScope(u.Scope)
	if err != nil {
		return err
	}
	var expiresAt any
	if u.ExpiresAt != nil {
		expiresAt = u.ExpiresAt.UnixMilli()
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, last_login_at, scope, expires_at, email)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.PasswordHash, u.Role, u.CreatedAt.UnixMilli(), nullMS(u.LastLoginAt), scope, expiresAt, strings.TrimSpace(u.Email))
	if err != nil {
		return fmt.Errorf("store: create user %q: %w", u.Username, err)
	}
	return nil
}

// ListUsers returns every management account ordered by username.
// Scope slices are empty, not nil.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT username, password_hash, role, created_at, last_login_at, scope, email
		 FROM users ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list users: %w", err)
	}
	if users == nil {
		users = []User{}
	}
	return users, nil
}

// UpdateUserRole sets role and scope for username. It returns ErrNotFound
// when the account does not exist.
func (s *Store) UpdateUserRole(ctx context.Context, username, role string, scope authz.Scope) error {
	raw, err := encodeScope(scope)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET role = ?, scope = ? WHERE username = ?`, role, raw, username)
	return checkUpdated(res, err, "update user role", username)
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
	row := s.db.QueryRowContext(ctx,
		`SELECT username, password_hash, role, created_at, last_login_at, scope, email
		 FROM users WHERE username = ?`, username)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user %q: %w", username, err)
	}
	return u, nil
}

type userScanner interface {
	Scan(dest ...any) error
}

func scanUser(row userScanner) (User, error) {
	var u User
	var createdAt int64
	var lastLoginAt sql.NullInt64
	var scope string
	err := row.Scan(&u.Username, &u.PasswordHash, &u.Role, &createdAt, &lastLoginAt, &scope, &u.Email)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: scan user: %w", err)
	}
	u.CreatedAt = time.UnixMilli(createdAt)
	u.LastLoginAt = timeFromNull(lastLoginAt)
	u.Scope, err = decodeScope(scope)
	if err != nil {
		return User{}, fmt.Errorf("store: scan user: %w", err)
	}
	return u, nil
}

func encodeScope(scope authz.Scope) (string, error) {
	if len(scope.Groups) == 0 && len(scope.Deployments) == 0 && len(scope.Envs) == 0 {
		return "{}", nil
	}
	scope.Groups = emptyIfNil(scope.Groups)
	scope.Deployments = emptyIfNil(scope.Deployments)
	scope.Envs = emptyIfNil(scope.Envs)
	raw, err := json.Marshal(scope)
	if err != nil {
		return "", fmt.Errorf("store: encode user scope: %w", err)
	}
	return string(raw), nil
}

func decodeScope(raw string) (authz.Scope, error) {
	scope := authz.Scope{Groups: []string{}, Deployments: []string{}, Envs: []string{}}
	if raw == "" || raw == "{}" {
		return scope, nil
	}
	if err := json.Unmarshal([]byte(raw), &scope); err != nil {
		return authz.Scope{}, fmt.Errorf("decode user scope: %w", err)
	}
	scope.Groups = emptyIfNil(scope.Groups)
	scope.Deployments = emptyIfNil(scope.Deployments)
	scope.Envs = emptyIfNil(scope.Envs)
	return scope, nil
}

func emptyIfNil(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

// UserExpiresAt returns the vendor expiry for username. A nil time means
// the account is not a vendor account. A missing user is ErrNotFound.
func (s *Store) UserExpiresAt(ctx context.Context, username string) (*time.Time, error) {
	var ms sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT expires_at FROM users WHERE username = ?`, username).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: user expires %q: %w", username, err)
	}
	if !ms.Valid {
		return nil, nil
	}
	at := time.UnixMilli(ms.Int64)
	return &at, nil
}

// UpdateUserPassword replaces the encoded password hash for username.
func (s *Store) UpdateUserPassword(ctx context.Context, username string, hash []byte) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ? WHERE username = ?`, hash, username)
	return checkUpdated(res, err, "update user password", username)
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
