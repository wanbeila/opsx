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

// ArtifactMeta describes one content-addressed artifact. The bytes live on
// disk under <DataDir>/artifacts/<SHA256>; this record is its metadata.
type ArtifactMeta struct {
	SHA256    string
	Size      int64
	Name      string
	CreatedAt time.Time
}

// artifactColumns is the canonical column list used by artifact queries;
// it must stay in sync with scanArtifact.
const artifactColumns = `sha256, size, name, created_at`

// PutArtifactMeta inserts artifact metadata. When a record with the same
// SHA256 already exists the insert is ignored (INSERT OR IGNORE), so the
// first upload's name and timestamp win.
func (s *Store) PutArtifactMeta(ctx context.Context, m ArtifactMeta) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO artifacts (`+artifactColumns+`) VALUES (?, ?, ?, ?)`,
		m.SHA256, m.Size, m.Name, m.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put artifact meta %q: %w", m.SHA256, err)
	}
	return nil
}

// GetArtifactMeta returns the metadata for sha, or ErrNotFound when no
// artifact with that hash has been recorded.
func (s *Store) GetArtifactMeta(ctx context.Context, sha string) (ArtifactMeta, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+artifactColumns+` FROM artifacts WHERE sha256 = ?`, sha)
	m, err := scanArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ArtifactMeta{}, ErrNotFound
	}
	if err != nil {
		return ArtifactMeta{}, fmt.Errorf("store: get artifact meta %q: %w", sha, err)
	}
	return m, nil
}

// ListArtifacts returns all artifact metadata, newest first (ties broken
// by sha256).
func (s *Store) ListArtifacts(ctx context.Context) ([]ArtifactMeta, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+artifactColumns+` FROM artifacts ORDER BY created_at DESC, sha256`)
	if err != nil {
		return nil, fmt.Errorf("store: list artifacts: %w", err)
	}
	defer rows.Close()
	metas := make([]ArtifactMeta, 0)
	for rows.Next() {
		m, err := scanArtifact(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list artifacts: %w", err)
		}
		metas = append(metas, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list artifacts: %w", err)
	}
	return metas, nil
}

// DeleteArtifactMeta removes the metadata row for sha. It returns
// ErrNotFound when no artifact with that hash has been recorded. The
// content file on disk is left to the caller.
func (s *Store) DeleteArtifactMeta(ctx context.Context, sha string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM artifacts WHERE sha256 = ?`, sha)
	return checkUpdated(res, err, "delete artifact meta", sha)
}

// HasArtifact reports whether metadata for sha exists.
func (s *Store) HasArtifact(ctx context.Context, sha string) (bool, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM artifacts WHERE sha256 = ?)`, sha).Scan(&exists); err != nil {
		return false, fmt.Errorf("store: has artifact %q: %w", sha, err)
	}
	return exists != 0, nil
}

// scanArtifact decodes one artifacts row. It accepts both *sql.Row and
// *sql.Rows.
func scanArtifact(row interface{ Scan(dest ...any) error }) (ArtifactMeta, error) {
	var m ArtifactMeta
	var createdAt int64
	if err := row.Scan(&m.SHA256, &m.Size, &m.Name, &createdAt); err != nil {
		return ArtifactMeta{}, err
	}
	m.CreatedAt = time.UnixMilli(createdAt)
	return m, nil
}
