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

// TotpRequiredSetting is the settings key for "management roles must
// enroll TOTP". The value "on" means required. An empty value or a
// missing row means it is off.
const TotpRequiredSetting = "totp_required"

// TotpRecord is one user's TOTP material. Pending and Secret are sealed
// blobs. Empty slices mean there is no blob, and they are never nil.
type TotpRecord struct {
	Pending  []byte
	Secret   []byte
	Enabled  bool
	LastStep int64
}

// GetTotp reads the TOTP columns for username. A missing user is ErrNotFound.
func (s *Store) GetTotp(ctx context.Context, username string) (TotpRecord, error) {
	var rec TotpRecord
	var enabled int
	err := s.db.QueryRowContext(ctx,
		`SELECT totp_pending, totp_secret, totp_enabled, totp_last_step
		 FROM users WHERE username = ?`, username).
		Scan(&rec.Pending, &rec.Secret, &enabled, &rec.LastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return TotpRecord{}, ErrNotFound
	}
	if err != nil {
		return TotpRecord{}, fmt.Errorf("store: get totp %q: %w", username, err)
	}
	if rec.Pending == nil {
		rec.Pending = []byte{}
	}
	if rec.Secret == nil {
		rec.Secret = []byte{}
	}
	rec.Enabled = enabled != 0
	return rec, nil
}

// SetTotpPending stores a sealed secret that is not yet confirmed.
func (s *Store) SetTotpPending(ctx context.Context, username string, blob []byte) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_pending = ? WHERE username = ?`, blob, username)
	return checkUpdated(res, err, "set totp pending", username)
}

// ConfirmTotp moves a sealed secret into the live column, enables TOTP,
// records the accepted step, and clears the pending blob.
func (s *Store) ConfirmTotp(ctx context.Context, username string, secret []byte, step int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin confirm totp: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`UPDATE users
		 SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?, totp_pending = X''
		 WHERE username = ?`, secret, step, username)
	if err = checkUpdated(res, err, "confirm totp", username); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit confirm totp: %w", err)
	}
	return nil
}

// ClearTotp removes every TOTP column for username.
func (s *Store) ClearTotp(ctx context.Context, username string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users
		 SET totp_pending = X'', totp_secret = X'', totp_enabled = 0, totp_last_step = 0
		 WHERE username = ?`, username)
	return checkUpdated(res, err, "clear totp", username)
}

// AdvanceTotpStep records step when it is newer than the stored step.
// A false result means this step, or an older one, was already accepted.
func (s *Store) AdvanceTotpStep(ctx context.Context, username string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE username = ? AND totp_last_step < ?`,
		step, username, step)
	if err != nil {
		return false, fmt.Errorf("store: advance totp step %q: %w", username, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: advance totp step %q: %w", username, err)
	}
	return n == 1, nil
}

// SetTotpLastStep records the newest accepted time step.
func (s *Store) SetTotpLastStep(ctx context.Context, username string, step int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE username = ?`, step, username)
	return checkUpdated(res, err, "set totp last step", username)
}

// LoginChallengeUsername reads the username of an unused, unexpired
// challenge without consuming it. A missing challenge is ErrNotFound.
func (s *Store) LoginChallengeUsername(ctx context.Context, id string, now time.Time) (string, error) {
	var username string
	err := s.db.QueryRowContext(ctx,
		`SELECT username FROM login_challenges
		 WHERE id = ? AND used = 0 AND expires_at > ?`, id, now.UnixMilli()).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read login challenge %q: %w", id, err)
	}
	return username, nil
}

// CreateLoginChallenge inserts a single-use login challenge.
func (s *Store) CreateLoginChallenge(ctx context.Context, id, username string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO login_challenges (id, username, expires_at, used)
		 VALUES (?, ?, ?, 0)`, id, username, expires.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: create login challenge %q: %w", id, err)
	}
	return nil
}

// ConsumeLoginChallenge marks the challenge used and returns its username.
// A missing, already-used, or expired challenge is ErrNotFound. expires_at
// equal to now is already expired.
func (s *Store) ConsumeLoginChallenge(ctx context.Context, id string, now time.Time) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("store: begin consume login challenge: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE login_challenges SET used = 1
		 WHERE id = ? AND used = 0 AND expires_at > ?`, id, now.UnixMilli())
	if err != nil {
		return "", fmt.Errorf("store: consume login challenge %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("store: consume login challenge %q: %w", id, err)
	}
	if n == 0 {
		return "", ErrNotFound
	}
	var username string
	err = tx.QueryRowContext(ctx, `SELECT username FROM login_challenges WHERE id = ?`, id).Scan(&username)
	if err != nil {
		return "", fmt.Errorf("store: read login challenge %q: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("store: commit consume login challenge: %w", err)
	}
	return username, nil
}
