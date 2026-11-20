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

// Package audit implements the tamper-evident audit log for the opsx
// management interface. Every record is chained to its predecessor with
// SHA-256 so that modifying historical records is detectable.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// DefaultRetention is the minimum audit log retention period (decision
// D-18: 180 days, not reducible). Callers of PurgeOlderThan must not pass
// a cutoff newer than now minus DefaultRetention.
const DefaultRetention = 180 * 24 * time.Hour

// ErrChainBroken reports that the audit hash chain failed verification.
var ErrChainBroken = errors.New("audit chain broken")

// Entry is one audit record as supplied by callers.
type Entry struct {
	Timestamp  time.Time
	Actor      string
	SourceIP   string
	Action     string
	TargetType string
	TargetID   string
	Params     string
	Result     string
}

// StoredEntry is an Entry as persisted, including its chain links.
type StoredEntry struct {
	Entry
	ID       int64
	PrevHash []byte
	Hash     []byte
}

// AppendTx writes e on tx without committing. The caller owns the
// transaction, so a later rollback removes the record together with the
// caller's other writes.
func AppendTx(ctx context.Context, tx *sql.Tx, e Entry) error {
	prevHash, err := lastHash(ctx, tx)
	if err != nil {
		return err
	}
	return insertEntry(ctx, tx, e, prevHash, computeHash(e, prevHash))
}

// Log appends e to the audit log, chaining it to the previous record.
// Reading the last hash and inserting the new record happen in a single
// transaction so concurrent writers cannot fork the chain.
func Log(ctx context.Context, st *store.Store, e Entry) error {
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("audit: begin: %w", err)
	}
	defer tx.Rollback()

	prevHash, err := lastHash(ctx, tx)
	if err != nil {
		return err
	}
	hash := computeHash(e, prevHash)
	if err := insertEntry(ctx, tx, e, prevHash, hash); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("audit: commit: %w", err)
	}
	return nil
}

// VerifyChain recomputes every record's hash and checks the links between
// consecutive records, oldest first. It returns ErrChainBroken (wrapped
// with the offending record id) on the first mismatch. The oldest
// surviving record's prev_hash is taken as the chain anchor: purging old
// records truncates the chain but does not invalidate the remainder.
func VerifyChain(ctx context.Context, st *store.Store) error {
	entries, err := allEntries(ctx, st.DB())
	if err != nil {
		return err
	}
	var prev []byte
	for i, se := range entries {
		if i > 0 && !bytes.Equal(se.PrevHash, prev) {
			return fmt.Errorf("audit: record %d prev_hash mismatch: %w", se.ID, ErrChainBroken)
		}
		if !bytes.Equal(computeHash(se.Entry, se.PrevHash), se.Hash) {
			return fmt.Errorf("audit: record %d hash mismatch: %w", se.ID, ErrChainBroken)
		}
		prev = se.Hash
	}
	return nil
}

// ListAction returns audit records of one action with timestamp strictly
// after since, oldest first.
func ListAction(ctx context.Context, st *store.Store, action string, since time.Time) ([]StoredEntry, error) {
	rows, err := st.DB().QueryContext(ctx,
		`SELECT `+auditColumns+` FROM audit_logs WHERE action = ? AND timestamp > ? ORDER BY id ASC`,
		action, since.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("audit: list action %q: %w", action, err)
	}
	defer rows.Close()
	return scanEntries(rows)
}

// List returns records with start <= timestamp <= end, newest first
// (ties broken by descending id). A limit <= 0 means no limit.
func List(ctx context.Context, st *store.Store, start, end time.Time, limit int) ([]StoredEntry, error) {
	return listEntries(ctx, st.DB(), start.UnixMilli(), end.UnixMilli(), limit)
}

// PurgeOlderThan deletes records with timestamp < before. Callers are
// responsible for honoring DefaultRetention.
func PurgeOlderThan(ctx context.Context, st *store.Store, before time.Time) error {
	return deleteBefore(ctx, st.DB(), before.UnixMilli())
}

// computeHash returns SHA-256(timestamp || actor || source_ip || action ||
// target_type || target_id || params || result || prev_hash). The timestamp
// is encoded as 8 big-endian bytes of Unix milliseconds; each string field
// is length-prefixed (8 big-endian bytes) so that shifting bytes between
// adjacent fields cannot preserve the hash. prev_hash is appended raw
// (empty for the first record).
func computeHash(e Entry, prevHash []byte) []byte {
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(e.Timestamp.UnixMilli()))
	h.Write(buf[:])
	for _, s := range []string{e.Actor, e.SourceIP, e.Action, e.TargetType, e.TargetID, e.Params, e.Result} {
		binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
		h.Write(buf[:])
		h.Write([]byte(s))
	}
	h.Write(prevHash)
	return h.Sum(nil)
}
