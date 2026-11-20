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

package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// querier is the subset of *sql.DB and *sql.Tx used by the storage
// helpers, so the same operations run inside or outside a transaction.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// auditColumns is the SELECT list shared by all read queries, in scan
// order.
const auditColumns = `id, timestamp, actor, source_ip, action, target_type, target_id, params, result, prev_hash, hash`

// lastHash returns the hash of the newest record, or nil when the log is
// empty (the first record chains from nothing).
func lastHash(ctx context.Context, q querier) ([]byte, error) {
	var hash []byte
	err := q.QueryRowContext(ctx, `SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: read last hash: %w", err)
	}
	return hash, nil
}

// insertEntry appends one record with its chain links. A nil prevHash is
// stored as SQL NULL.
func insertEntry(ctx context.Context, q querier, e Entry, prevHash, hash []byte) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO audit_logs (timestamp, actor, source_ip, action, target_type, target_id, params, result, prev_hash, hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Timestamp.UnixMilli(), e.Actor, e.SourceIP, e.Action, e.TargetType, e.TargetID, e.Params, e.Result, prevHash, hash)
	if err != nil {
		return fmt.Errorf("audit: insert: %w", err)
	}
	return nil
}

// allEntries loads every record oldest first for chain verification.
func allEntries(ctx context.Context, q querier) ([]StoredEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+auditColumns+` FROM audit_logs ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("audit: query chain: %w", err)
	}
	defer rows.Close()
	return scanEntries(rows)
}

// entriesAfter loads records newer than afterID, oldest first.
func entriesAfter(ctx context.Context, q querier, afterID int64) ([]StoredEntry, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+auditColumns+` FROM audit_logs WHERE id > ? ORDER BY id ASC`, afterID)
	if err != nil {
		return nil, fmt.Errorf("audit: query after: %w", err)
	}
	defer rows.Close()
	return scanEntries(rows)
}

// listEntries loads records with startMS <= timestamp <= endMS, newest
// first. A limit <= 0 means no limit.
func listEntries(ctx context.Context, q querier, startMS, endMS int64, limit int) ([]StoredEntry, error) {
	query := `SELECT ` + auditColumns + ` FROM audit_logs
		 WHERE timestamp >= ? AND timestamp <= ?
		 ORDER BY timestamp DESC, id DESC`
	args := []any{startMS, endMS}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: query range: %w", err)
	}
	defer rows.Close()
	return scanEntries(rows)
}

// deleteBefore removes records with timestamp < beforeMS.
func deleteBefore(ctx context.Context, q querier, beforeMS int64) error {
	if _, err := q.ExecContext(ctx, `DELETE FROM audit_logs WHERE timestamp < ?`, beforeMS); err != nil {
		return fmt.Errorf("audit: purge: %w", err)
	}
	return nil
}

// scanEntries drains rows into StoredEntry values. Nullable text columns
// are read as empty strings and a NULL prev_hash as a nil slice.
func scanEntries(rows *sql.Rows) ([]StoredEntry, error) {
	var out []StoredEntry
	for rows.Next() {
		var se StoredEntry
		var tsMS int64
		var sourceIP, targetType, targetID, params sql.NullString
		if err := rows.Scan(&se.ID, &tsMS, &se.Actor, &sourceIP, &se.Action,
			&targetType, &targetID, &params, &se.Result, &se.PrevHash, &se.Hash); err != nil {
			return nil, fmt.Errorf("audit: scan: %w", err)
		}
		se.Timestamp = time.UnixMilli(tsMS)
		se.SourceIP = sourceIP.String
		se.TargetType = targetType.String
		se.TargetID = targetID.String
		se.Params = params.String
		out = append(out, se)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: rows: %w", err)
	}
	return out, nil
}
