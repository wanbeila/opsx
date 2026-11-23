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

// ApprovalOperationsSetting is the settings key for the comma-separated
// list of operations that need a second person. A missing row means the
// default set. An empty value means none of them do.
const ApprovalOperationsSetting = "approval_operations"

const approvalTTL = 30 * time.Minute

// Approval is one two-person request. Status is pending, approved,
// rejected, or consumed. Times are Unix milliseconds.
type Approval struct {
	ID        string
	Operation string
	Payload   string
	Requester string
	Approver  string
	Status    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateApproval inserts a pending row that expires 30 minutes after now.
func (s *Store) CreateApproval(ctx context.Context, id, operation, payload, requester string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO approvals (id, operation, payload, requester, approver, status, created_at, expires_at)
		 VALUES (?, ?, ?, ?, '', 'pending', ?, ?)`,
		id, operation, payload, requester, now.UnixMilli(), now.Add(approvalTTL).UnixMilli())
	if err != nil {
		return fmt.Errorf("store: create approval %q: %w", id, err)
	}
	return nil
}

// FindOpenApproval returns the newest unexpired pending or approved row
// for the same requester, operation, and payload.
func (s *Store) FindOpenApproval(ctx context.Context, requester, operation, payload string, now time.Time) (Approval, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, operation, payload, requester, approver, status, created_at, expires_at
		 FROM approvals
		 WHERE requester = ? AND operation = ? AND payload = ? AND status IN ('pending', 'approved') AND expires_at > ?
		 ORDER BY created_at DESC, id DESC
		 LIMIT 1`,
		requester, operation, payload, now.UnixMilli())
	rec, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	if err != nil {
		return Approval{}, fmt.Errorf("store: find open approval: %w", err)
	}
	return rec, nil
}

// GetApproval returns one row by id, including expired and finished rows.
func (s *Store) GetApproval(ctx context.Context, id string) (Approval, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, operation, payload, requester, approver, status, created_at, expires_at
		 FROM approvals WHERE id = ?`, id)
	rec, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	if err != nil {
		return Approval{}, fmt.Errorf("store: get approval %q: %w", id, err)
	}
	return rec, nil
}

// ListApprovals returns every row, oldest first.
func (s *Store) ListApprovals(ctx context.Context) ([]Approval, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, operation, payload, requester, approver, status, created_at, expires_at
		 FROM approvals ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list approvals: %w", err)
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		rec, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list approvals: %w", err)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list approvals: %w", err)
	}
	return out, nil
}

// ApproveApproval moves an unexpired pending row to approved.
func (s *Store) ApproveApproval(ctx context.Context, id, approver string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET status = 'approved', approver = ?
		 WHERE id = ? AND status = 'pending' AND expires_at > ?`,
		approver, id, now.UnixMilli())
	return approvalWrite(res, err, "approve approval "+id)
}

// RejectApproval moves an unexpired pending row to rejected.
func (s *Store) RejectApproval(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET status = 'rejected'
		 WHERE id = ? AND status = 'pending' AND expires_at > ?`,
		id, now.UnixMilli())
	return approvalWrite(res, err, "reject approval "+id)
}

// ConsumeApproval moves a matching unexpired approved row to consumed.
// A second call, or a mismatched requester, operation, or payload, is ErrNotFound.
func (s *Store) ConsumeApproval(ctx context.Context, id, requester, operation, payload string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET status = 'consumed'
		 WHERE id = ? AND status = 'approved' AND requester = ? AND operation = ? AND payload = ? AND expires_at > ?`,
		id, requester, operation, payload, now.UnixMilli())
	return approvalWrite(res, err, "consume approval "+id)
}

// RestoreConsumedApproval moves a consumed row back to approved when the
// side effect that consumed it did not happen. A row that is not consumed,
// or does not match the requester, operation, and payload, is ErrNotFound.
func (s *Store) RestoreConsumedApproval(ctx context.Context, id, requester, operation, payload string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET status = 'approved'
		 WHERE id = ? AND status = 'consumed' AND requester = ? AND operation = ? AND payload = ?`,
		id, requester, operation, payload)
	return approvalWrite(res, err, "restore approval "+id)
}

type approvalScanner interface {
	Scan(dest ...any) error
}

func scanApproval(row approvalScanner) (Approval, error) {
	var rec Approval
	var created, expires int64
	err := row.Scan(&rec.ID, &rec.Operation, &rec.Payload, &rec.Requester, &rec.Approver, &rec.Status, &created, &expires)
	if err != nil {
		return Approval{}, err
	}
	rec.CreatedAt = time.UnixMilli(created)
	rec.ExpiresAt = time.UnixMilli(expires)
	return rec, nil
}

func approvalWrite(res sql.Result, err error, what string) error {
	if err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s: %w", what, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
