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
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// FactsRecord is one entry of a node's facts history.
type FactsRecord struct {
	Facts     []byte
	ChangedAt time.Time
}

// SaveFacts stores the latest facts blob for a node. The blob is compared
// by SHA-256 against the stored hash; only when it changed are node_facts
// updated and a new entry appended to node_facts_history. It reports whether
// the facts changed.
func (s *Store) SaveFacts(ctx context.Context, id string, facts []byte, now time.Time) (bool, error) {
	sum := sha256.Sum256(facts)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: save facts %q: %w", id, err)
	}
	defer tx.Rollback()
	var prev []byte
	err = tx.QueryRowContext(ctx, `SELECT hash FROM node_facts WHERE node_id = ?`, id).Scan(&prev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// First save for this node.
	case err != nil:
		return false, fmt.Errorf("store: save facts %q: %w", id, err)
	case bytes.Equal(prev, sum[:]):
		return false, nil
	}
	nowMS := now.UnixMilli()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO node_facts (node_id, facts, hash, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(node_id) DO UPDATE SET facts = excluded.facts, hash = excluded.hash, updated_at = excluded.updated_at`,
		id, facts, sum[:], nowMS); err != nil {
		return false, fmt.Errorf("store: save facts %q: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO node_facts_history (node_id, facts, changed_at) VALUES (?, ?, ?)`,
		id, facts, nowMS); err != nil {
		return false, fmt.Errorf("store: save facts history %q: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("store: save facts %q: %w", id, err)
	}
	return true, nil
}

// GetFacts returns the latest facts blob of a node, or ErrNotFound.
func (s *Store) GetFacts(ctx context.Context, id string) ([]byte, error) {
	var facts []byte
	err := s.db.QueryRowContext(ctx, `SELECT facts FROM node_facts WHERE node_id = ?`, id).Scan(&facts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get facts %q: %w", id, err)
	}
	return facts, nil
}

// FactsHistory returns the facts change history of a node in chronological
// order.
func (s *Store) FactsHistory(ctx context.Context, id string) ([]FactsRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT facts, changed_at FROM node_facts_history WHERE node_id = ? ORDER BY changed_at, rowid`, id)
	if err != nil {
		return nil, fmt.Errorf("store: facts history %q: %w", id, err)
	}
	defer rows.Close()
	records := make([]FactsRecord, 0)
	for rows.Next() {
		var r FactsRecord
		var changedAt int64
		if err := rows.Scan(&r.Facts, &changedAt); err != nil {
			return nil, fmt.Errorf("store: facts history %q: %w", id, err)
		}
		r.ChangedAt = time.UnixMilli(changedAt)
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: facts history %q: %w", id, err)
	}
	return records, nil
}
