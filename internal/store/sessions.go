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

// LoginSession is a management-UI login session. Times are stored as Unix
// milliseconds.
type LoginSession struct {
	ID           string
	Username     string
	CreatedAt    time.Time
	LastActiveAt time.Time
	ExpiresAt    time.Time
	Purpose      string
}

// CreateLoginSession inserts a new login session.
func (s *Store) CreateLoginSession(ctx context.Context, sess LoginSession) error {
	purpose := sess.Purpose
	if purpose == "" {
		purpose = "full"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, username, created_at, last_active_at, expires_at, purpose)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.Username, sess.CreatedAt.UnixMilli(), sess.LastActiveAt.UnixMilli(), sess.ExpiresAt.UnixMilli(), purpose)
	if err != nil {
		return fmt.Errorf("store: create login session %q: %w", sess.ID, err)
	}
	return nil
}

// GetLoginSession loads a login session by id. It returns ErrNotFound when
// the session does not exist; expiry is not checked here.
func (s *Store) GetLoginSession(ctx context.Context, id string) (LoginSession, error) {
	var sess LoginSession
	var createdAt, lastActiveAt, expiresAt int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, created_at, last_active_at, expires_at, purpose
		 FROM sessions WHERE id = ?`, id).
		Scan(&sess.ID, &sess.Username, &createdAt, &lastActiveAt, &expiresAt, &sess.Purpose)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginSession{}, ErrNotFound
	}
	if err != nil {
		return LoginSession{}, fmt.Errorf("store: get login session %q: %w", id, err)
	}
	sess.CreatedAt = time.UnixMilli(createdAt)
	sess.LastActiveAt = time.UnixMilli(lastActiveAt)
	sess.ExpiresAt = time.UnixMilli(expiresAt)
	return sess, nil
}

// TouchLoginSession updates the last activity time of a login session. It
// returns ErrNotFound when the session does not exist.
func (s *Store) TouchLoginSession(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_active_at = ? WHERE id = ?`, at.UnixMilli(), id)
	return checkUpdated(res, err, "touch login session", id)
}

// DeleteLoginSessionsForUser removes every login session for username.
// An account with no sessions is not an error.
func (s *Store) DeleteLoginSessionsForUser(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE username = ?`, username)
	if err != nil {
		return fmt.Errorf("store: delete login sessions for %q: %w", username, err)
	}
	return nil
}

// DeleteLoginSession removes a login session. It returns ErrNotFound when
// the session does not exist.
func (s *Store) DeleteLoginSession(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return checkUpdated(res, err, "delete login session", id)
}

// SetLoginSessionPurpose changes a session's purpose. A missing session
// is ErrNotFound.
func (s *Store) SetLoginSessionPurpose(ctx context.Context, id, purpose string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET purpose = ? WHERE id = ?`, purpose, id)
	return checkUpdated(res, err, "set login session purpose", id)
}

// DeleteExpiredLoginSessions removes every session whose expires_at is
// before now and returns the number of deleted rows.
func (s *Store) DeleteExpiredLoginSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, now.UnixMilli())
	if err != nil {
		return 0, fmt.Errorf("store: delete expired login sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired login sessions: %w", err)
	}
	return n, nil
}
