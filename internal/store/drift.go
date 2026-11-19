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

// ErrDriftNotFound is returned when a requested drift record does not
// exist.
var ErrDriftNotFound = errors.New("drift record not found")

// Drift record status values (spec 07 section 7, decision D-29).
const (
	DriftStatusOpen        = "open"
	DriftStatusAccepted    = "accepted"
	DriftStatusOverwritten = "overwritten"
)

// ExpectedFile is the rendered hash of one managed file on one node,
// recorded at deploy/upgrade time. Path uses the stable "current"
// symlink so it survives upgrades; the primary key is (DeploymentID,
// NodeID, Path).
type ExpectedFile struct {
	DeploymentID string
	NodeID       string
	Path         string
	SHA256       string
	UpdatedAt    time.Time
}

// DriftRecord is one detected mismatch between the expected hash and the
// on-node file. ActualContent holds the size-capped actual content
// (Truncated marks a cut at the cap); ActualSHA is empty when the file is
// missing. Status is open|accepted|overwritten; ResolvedAt is the zero
// time and ResolvedBy empty until the record is resolved.
type DriftRecord struct {
	ID            string
	DeploymentID  string
	NodeID        string
	Path          string
	ExpectedSHA   string
	ActualSHA     string
	ActualContent string
	Truncated     bool
	Status        string
	DetectedAt    time.Time
	ResolvedAt    time.Time
	ResolvedBy    string
}

// FilePatch is a whole-file patch accepted by an operator, applied after
// template rendering on subsequent deployments of the same deployment.
// The primary key is (DeploymentID, Path).
type FilePatch struct {
	DeploymentID string
	Path         string
	Content      string
	AcceptedBy   string
	CreatedAt    time.Time
}

// DriftFilter narrows ListDriftRecords; empty fields do not filter.
type DriftFilter struct {
	DeploymentID string
	NodeID       string
	Status       string
}

// expectedFileColumns is the canonical column list used by expected file
// queries; it must stay in sync with scanExpectedFile.
const expectedFileColumns = `deployment_id, node_id, path, sha256, updated_at`

// driftRecordColumns is the canonical column list used by drift record
// queries; it must stay in sync with scanDriftRecord.
const driftRecordColumns = `id, deployment_id, node_id, path, expected_sha, actual_sha, actual_content, truncated, status, detected_at, resolved_at, resolved_by`

// filePatchColumns is the canonical column list used by file patch
// queries; it must stay in sync with scanFilePatch.
const filePatchColumns = `deployment_id, path, content, accepted_by, created_at`

// UpsertExpectedFile inserts or refreshes the expected hash of one
// (deployment, node, path), keyed by the composite primary key.
func (s *Store) UpsertExpectedFile(ctx context.Context, f ExpectedFile) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO expected_files (`+expectedFileColumns+`) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(deployment_id, node_id, path) DO UPDATE SET
		   sha256 = excluded.sha256,
		   updated_at = excluded.updated_at`,
		f.DeploymentID, f.NodeID, f.Path, f.SHA256, f.UpdatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert expected file %q/%q/%q: %w", f.DeploymentID, f.NodeID, f.Path, err)
	}
	return nil
}

// ListExpectedFiles returns expected files ordered by deployment, node
// and path. Empty deploymentID or nodeID values do not filter.
func (s *Store) ListExpectedFiles(ctx context.Context, deploymentID, nodeID string) ([]ExpectedFile, error) {
	query := `SELECT ` + expectedFileColumns + ` FROM expected_files WHERE 1 = 1`
	args := make([]any, 0, 2)
	if deploymentID != "" {
		query += ` AND deployment_id = ?`
		args = append(args, deploymentID)
	}
	if nodeID != "" {
		query += ` AND node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY deployment_id, node_id, path`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list expected files: %w", err)
	}
	defer rows.Close()
	files := make([]ExpectedFile, 0)
	for rows.Next() {
		f, err := scanExpectedFile(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list expected files: %w", err)
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list expected files: %w", err)
	}
	return files, nil
}

// DeleteExpectedFiles removes every expected file of a deployment. It is
// the cascade hook for deployment deletion and tolerates an absent or
// already cleared deployment (no error when nothing matches).
func (s *Store) DeleteExpectedFiles(ctx context.Context, deploymentID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM expected_files WHERE deployment_id = ?`, deploymentID); err != nil {
		return fmt.Errorf("store: delete expected files %q: %w", deploymentID, err)
	}
	return nil
}

// CreateDriftRecord inserts a new drift record. An empty Status defaults
// to open. Use UpsertDrift to fold repeated detections of the same file
// into a single open record.
func (s *Store) CreateDriftRecord(ctx context.Context, r DriftRecord) error {
	if r.Status == "" {
		r.Status = DriftStatusOpen
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO drift_records (`+driftRecordColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.DeploymentID, r.NodeID, r.Path, r.ExpectedSHA, r.ActualSHA, r.ActualContent,
		boolToInt(r.Truncated), r.Status, r.DetectedAt.UnixMilli(), resolvedMS(r.ResolvedAt), r.ResolvedBy)
	if err != nil {
		return fmt.Errorf("store: create drift record %q: %w", r.ID, err)
	}
	return nil
}

// GetDriftRecord returns the drift record with the given id, or
// ErrDriftNotFound.
func (s *Store) GetDriftRecord(ctx context.Context, id string) (DriftRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+driftRecordColumns+` FROM drift_records WHERE id = ?`, id)
	r, err := scanDriftRecord(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DriftRecord{}, ErrDriftNotFound
	}
	if err != nil {
		return DriftRecord{}, fmt.Errorf("store: get drift record %q: %w", id, err)
	}
	return r, nil
}

// ListDriftRecords returns drift records matching the filter (empty
// fields do not filter), ordered newest detection first (ties broken by
// id).
func (s *Store) ListDriftRecords(ctx context.Context, filter DriftFilter) ([]DriftRecord, error) {
	query := `SELECT ` + driftRecordColumns + ` FROM drift_records WHERE 1 = 1`
	args := make([]any, 0, 3)
	if filter.DeploymentID != "" {
		query += ` AND deployment_id = ?`
		args = append(args, filter.DeploymentID)
	}
	if filter.NodeID != "" {
		query += ` AND node_id = ?`
		args = append(args, filter.NodeID)
	}
	if filter.Status != "" {
		query += ` AND status = ?`
		args = append(args, filter.Status)
	}
	query += ` ORDER BY detected_at DESC, id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list drift records: %w", err)
	}
	defer rows.Close()
	records := make([]DriftRecord, 0)
	for rows.Next() {
		r, err := scanDriftRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list drift records: %w", err)
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list drift records: %w", err)
	}
	return records, nil
}

// UpdateDriftStatus resolves a drift record: it sets the status and
// stamps resolved_at/resolved_by. It returns ErrDriftNotFound when no
// record has the given id.
func (s *Store) UpdateDriftStatus(ctx context.Context, id, status, by string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE drift_records SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?`,
		status, time.Now().UnixMilli(), by, id)
	if err != nil {
		return fmt.Errorf("store: update drift status %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update drift status %q: %w", id, err)
	}
	if n == 0 {
		return ErrDriftNotFound
	}
	return nil
}

// UpsertDrift folds a detection into the drift history of one
// (deployment, node, path): when an open record already exists it
// refreshes actual_sha/actual_content/truncated/detected_at in place
// (keeping the record id), otherwise it inserts r as a new record. An
// empty Status defaults to open. The lookup and the write share one
// transaction.
func (s *Store) UpsertDrift(ctx context.Context, r DriftRecord) error {
	if r.Status == "" {
		r.Status = DriftStatusOpen
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: upsert drift %q/%q/%q: %w", r.DeploymentID, r.NodeID, r.Path, err)
	}
	defer tx.Rollback()

	var openID string
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM drift_records
		 WHERE deployment_id = ? AND node_id = ? AND path = ? AND status = ?
		 ORDER BY detected_at DESC, id LIMIT 1`,
		r.DeploymentID, r.NodeID, r.Path, DriftStatusOpen).Scan(&openID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: upsert drift %q/%q/%q: %w", r.DeploymentID, r.NodeID, r.Path, err)
	}
	if openID != "" {
		if _, err := tx.ExecContext(ctx,
			`UPDATE drift_records SET actual_sha = ?, actual_content = ?, truncated = ?, detected_at = ?
			 WHERE id = ?`,
			r.ActualSHA, r.ActualContent, boolToInt(r.Truncated), r.DetectedAt.UnixMilli(), openID); err != nil {
			return fmt.Errorf("store: upsert drift %q/%q/%q: %w", r.DeploymentID, r.NodeID, r.Path, err)
		}
	} else {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO drift_records (`+driftRecordColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.DeploymentID, r.NodeID, r.Path, r.ExpectedSHA, r.ActualSHA, r.ActualContent,
			boolToInt(r.Truncated), r.Status, r.DetectedAt.UnixMilli(), resolvedMS(r.ResolvedAt), r.ResolvedBy); err != nil {
			return fmt.Errorf("store: upsert drift %q/%q/%q: %w", r.DeploymentID, r.NodeID, r.Path, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: upsert drift %q/%q/%q: %w", r.DeploymentID, r.NodeID, r.Path, err)
	}
	return nil
}

// UpsertFilePatch inserts or replaces the accepted patch of one
// (deployment, path), keyed by the composite primary key.
func (s *Store) UpsertFilePatch(ctx context.Context, p FilePatch) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO file_patches (`+filePatchColumns+`) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(deployment_id, path) DO UPDATE SET
		   content = excluded.content,
		   accepted_by = excluded.accepted_by,
		   created_at = excluded.created_at`,
		p.DeploymentID, p.Path, p.Content, p.AcceptedBy, p.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: upsert file patch %q/%q: %w", p.DeploymentID, p.Path, err)
	}
	return nil
}

// GetFilePatch returns the accepted patch of one (deployment, path), or
// ErrNotFound.
func (s *Store) GetFilePatch(ctx context.Context, deploymentID, path string) (FilePatch, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+filePatchColumns+` FROM file_patches WHERE deployment_id = ? AND path = ?`,
		deploymentID, path)
	p, err := scanFilePatch(row)
	if errors.Is(err, sql.ErrNoRows) {
		return FilePatch{}, ErrNotFound
	}
	if err != nil {
		return FilePatch{}, fmt.Errorf("store: get file patch %q/%q: %w", deploymentID, path, err)
	}
	return p, nil
}

// ListFilePatches returns the accepted patches of a deployment ordered
// by path.
func (s *Store) ListFilePatches(ctx context.Context, deploymentID string) ([]FilePatch, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+filePatchColumns+` FROM file_patches WHERE deployment_id = ? ORDER BY path`,
		deploymentID)
	if err != nil {
		return nil, fmt.Errorf("store: list file patches %q: %w", deploymentID, err)
	}
	defer rows.Close()
	patches := make([]FilePatch, 0)
	for rows.Next() {
		p, err := scanFilePatch(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list file patches %q: %w", deploymentID, err)
		}
		patches = append(patches, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list file patches %q: %w", deploymentID, err)
	}
	return patches, nil
}

// DeleteFilePatch removes the accepted patch of one (deployment, path).
// It returns ErrNotFound when no patch matches.
func (s *Store) DeleteFilePatch(ctx context.Context, deploymentID, path string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM file_patches WHERE deployment_id = ? AND path = ?`, deploymentID, path)
	return checkUpdated(res, err, "delete file patch", deploymentID+"/"+path)
}

// resolvedMS maps the zero time (unresolved) to SQL NULL for the
// nullable resolved_at column.
func resolvedMS(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

// scanExpectedFile decodes one expected_files row. It accepts both
// *sql.Row and *sql.Rows.
func scanExpectedFile(row interface{ Scan(dest ...any) error }) (ExpectedFile, error) {
	var f ExpectedFile
	var updatedAt int64
	err := row.Scan(&f.DeploymentID, &f.NodeID, &f.Path, &f.SHA256, &updatedAt)
	if err != nil {
		return ExpectedFile{}, err
	}
	f.UpdatedAt = time.UnixMilli(updatedAt)
	return f, nil
}

// scanDriftRecord decodes one drift_records row. It accepts both
// *sql.Row and *sql.Rows. A NULL resolved_at decodes to the zero time.
func scanDriftRecord(row interface{ Scan(dest ...any) error }) (DriftRecord, error) {
	var r DriftRecord
	var truncated int
	var detectedAt int64
	var resolvedAt sql.NullInt64
	err := row.Scan(&r.ID, &r.DeploymentID, &r.NodeID, &r.Path, &r.ExpectedSHA, &r.ActualSHA, &r.ActualContent,
		&truncated, &r.Status, &detectedAt, &resolvedAt, &r.ResolvedBy)
	if err != nil {
		return DriftRecord{}, err
	}
	r.Truncated = truncated != 0
	r.DetectedAt = time.UnixMilli(detectedAt)
	if resolvedAt.Valid {
		r.ResolvedAt = time.UnixMilli(resolvedAt.Int64)
	}
	return r, nil
}

// scanFilePatch decodes one file_patches row. It accepts both *sql.Row
// and *sql.Rows.
func scanFilePatch(row interface{ Scan(dest ...any) error }) (FilePatch, error) {
	var p FilePatch
	var createdAt int64
	err := row.Scan(&p.DeploymentID, &p.Path, &p.Content, &p.AcceptedBy, &createdAt)
	if err != nil {
		return FilePatch{}, err
	}
	p.CreatedAt = time.UnixMilli(createdAt)
	return p, nil
}
