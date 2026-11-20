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
	"errors"
	"fmt"

	"github.com/suaniao-tech/opsx/internal/authz"
)

// SeparationSetting is the settings key for 三权分立. The value "on"
// means it is enabled. An empty value or a missing row means it is off.
const SeparationSetting = "separation_of_duties"

// ErrSeparationIncomplete means the assignment map does not give every
// existing user exactly one separation-of-duties role, or it leaves nobody
// who can manage users.
var ErrSeparationIncomplete = errors.New("separation assignments incomplete")

// EnableSeparation assigns each existing user a separation role and turns
// the setting on, in one transaction. Any failure rolls the whole change
// back and leaves the setting empty.
func (s *Store) EnableSeparation(ctx context.Context, assignments map[string]string) error {
	if assignments == nil {
		assignments = map[string]string{}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin separation: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT username FROM users`)
	if err != nil {
		return fmt.Errorf("store: list users for separation: %w", err)
	}
	defer rows.Close()
	seen := map[string]struct{}{}
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return fmt.Errorf("store: scan user for separation: %w", err)
		}
		role, ok := assignments[username]
		if !ok || !authz.SeparationRole(role) {
			return ErrSeparationIncomplete
		}
		seen[username] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: list users for separation: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("store: list users for separation: %w", err)
	}
	if len(seen) != len(assignments) {
		return ErrSeparationIncomplete
	}
	managers := 0
	for _, role := range assignments {
		if authz.Allows(role, "user.manage") {
			managers++
		}
	}
	if managers == 0 {
		return ErrSeparationIncomplete
	}
	for username, role := range assignments {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role = ? WHERE username = ?`, role, username); err != nil {
			return fmt.Errorf("store: assign separation role %q: %w", username, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (name, value) VALUES (?, ?)
		 ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
		SeparationSetting, "on"); err != nil {
		return fmt.Errorf("store: enable separation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit separation: %w", err)
	}
	return nil
}

// DisableSeparation writes an empty value for the separation setting.
// The management API must not call this; only the local CLI does.
func (s *Store) DisableSeparation(ctx context.Context) error {
	return s.PutSetting(ctx, SeparationSetting, "")
}
