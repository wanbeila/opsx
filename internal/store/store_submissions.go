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

const (
	SubmissionStatusPending  = "pending_review"
	SubmissionStatusApproved = "approved"
	SubmissionStatusRejected = "rejected"
)

// StoreSubmission is one candidate application version awaiting or completing
// human review before publication to the App Store catalog.
type StoreSubmission struct {
	ID            string
	PackageID     string
	Name          string
	Version       string
	Title         string
	Category      string
	Description   string
	Readme        string
	ReleaseNotes  string
	Manifest      []byte
	Lock          []byte
	Templates     []byte
	Status        string
	LintReport    string
	SubmittedBy   string
	Source        string
	ReviewedBy    string
	ReviewComment string
	ReviewedAt    time.Time
	CreatedAt     time.Time
}

const storeSubmissionColumns = `id, package_id, name, version, title, category, description, readme, release_notes, manifest, lock, templates, status, lint_report, submitted_by, source, reviewed_by, review_comment, reviewed_at, created_at`

func (s *Store) PutStoreSubmission(ctx context.Context, sub StoreSubmission) error {
	var reviewedAt int64
	if !sub.ReviewedAt.IsZero() {
		reviewedAt = sub.ReviewedAt.UnixMilli()
	}
	manifest := sub.Manifest
	if manifest == nil {
		manifest = []byte{}
	}
	lock := sub.Lock
	if lock == nil {
		lock = []byte("artifacts: {}\n")
	}
	templates := sub.Templates
	if templates == nil {
		templates = []byte("{}")
	}
	lintReport := sub.LintReport
	if lintReport == "" {
		lintReport = "[]"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO store_submissions (`+storeSubmissionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sub.ID, sub.PackageID, sub.Name, sub.Version, sub.Title, sub.Category, sub.Description,
		sub.Readme, sub.ReleaseNotes, manifest, lock, templates,
		sub.Status, lintReport, sub.SubmittedBy, sub.Source,
		sub.ReviewedBy, sub.ReviewComment, reviewedAt, sub.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put store submission %q: %w", sub.ID, err)
	}
	return nil
}

func (s *Store) GetStoreSubmission(ctx context.Context, id string) (StoreSubmission, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+storeSubmissionColumns+` FROM store_submissions WHERE id = ?`, id)
	sub, err := scanStoreSubmission(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StoreSubmission{}, ErrNotFound
	}
	if err != nil {
		return StoreSubmission{}, fmt.Errorf("store: get store submission %q: %w", id, err)
	}
	return sub, nil
}

func (s *Store) ListStoreSubmissions(ctx context.Context, status string) ([]StoreSubmission, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if status != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+storeSubmissionColumns+` FROM store_submissions WHERE status = ? ORDER BY created_at DESC`, status)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+storeSubmissionColumns+` FROM store_submissions ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, fmt.Errorf("store: list store submissions: %w", err)
	}
	defer rows.Close()
	out := make([]StoreSubmission, 0)
	for rows.Next() {
		sub, err := scanStoreSubmission(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list store submissions: %w", err)
		}
		out = append(out, sub)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list store submissions: %w", err)
	}
	return out, nil
}

func (s *Store) UpdateStoreSubmissionReview(ctx context.Context, id, status, reviewer, comment string, reviewedAt time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE store_submissions SET status = ?, reviewed_by = ?, review_comment = ?, reviewed_at = ? WHERE id = ?`,
		status, reviewer, comment, reviewedAt.UnixMilli(), id)
	return checkUpdated(res, err, "update store submission review", id)
}

func scanStoreSubmission(row interface{ Scan(dest ...any) error }) (StoreSubmission, error) {
	var sub StoreSubmission
	var reviewedAt, createdAt int64
	if err := row.Scan(
		&sub.ID, &sub.PackageID, &sub.Name, &sub.Version,
		&sub.Title, &sub.Category, &sub.Description, &sub.Readme, &sub.ReleaseNotes,
		&sub.Manifest, &sub.Lock, &sub.Templates,
		&sub.Status, &sub.LintReport, &sub.SubmittedBy, &sub.Source,
		&sub.ReviewedBy, &sub.ReviewComment, &reviewedAt, &createdAt,
	); err != nil {
		return StoreSubmission{}, err
	}
	if reviewedAt > 0 {
		sub.ReviewedAt = time.UnixMilli(reviewedAt)
	}
	sub.CreatedAt = time.UnixMilli(createdAt)
	return sub, nil
}
