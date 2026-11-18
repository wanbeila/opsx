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

// ErrConfigGroupExists is returned when creating a config group whose name
// is already taken by another config group.
var ErrConfigGroupExists = errors.New("config group name already exists")

// ConfigGroupRecord is a shared configuration group (spec 03 section 8).
// Schema holds the JSON Schema subset serialized as YAML; Values holds the
// user-supplied values serialized as JSON. Name is the primary key and is
// restricted to letters, digits and underscores so templates can reference
// it as {{ .Config.<name>.<key> }}.
type ConfigGroupRecord struct {
	Name      string
	Schema    string
	Values    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// configGroupColumns is the canonical column list used by config group
// queries; it must stay in sync with scanConfigGroup. "values" is quoted
// because it is a SQLite reserved word.
const configGroupColumns = `name, schema, "values", created_at, updated_at`

// CreateConfigGroup inserts a new config group after checking name
// uniqueness inside the same transaction: if another group already uses the
// name, it returns ErrConfigGroupExists.
func (s *Store) CreateConfigGroup(ctx context.Context, g ConfigGroupRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create config group %q: %w", g.Name, err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM config_groups WHERE name = ?`, g.Name).Scan(&exists); err != nil {
		return fmt.Errorf("store: create config group %q: %w", g.Name, err)
	}
	if exists > 0 {
		return ErrConfigGroupExists
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO config_groups (`+configGroupColumns+`) VALUES (?, ?, ?, ?, ?)`,
		g.Name, g.Schema, g.Values, g.CreatedAt.UnixMilli(), g.UpdatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("store: create config group %q: %w", g.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create config group %q: %w", g.Name, err)
	}
	return nil
}

// GetConfigGroup returns the config group with the given name, or
// ErrNotFound.
func (s *Store) GetConfigGroup(ctx context.Context, name string) (ConfigGroupRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+configGroupColumns+` FROM config_groups WHERE name = ?`, name)
	g, err := scanConfigGroup(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigGroupRecord{}, ErrNotFound
	}
	if err != nil {
		return ConfigGroupRecord{}, fmt.Errorf("store: get config group %q: %w", name, err)
	}
	return g, nil
}

// ListConfigGroups returns all config groups ordered by name.
func (s *Store) ListConfigGroups(ctx context.Context) ([]ConfigGroupRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+configGroupColumns+` FROM config_groups ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list config groups: %w", err)
	}
	defer rows.Close()
	groups := make([]ConfigGroupRecord, 0)
	for rows.Next() {
		g, err := scanConfigGroup(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list config groups: %w", err)
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list config groups: %w", err)
	}
	return groups, nil
}

// UpdateConfigGroup refreshes the schema, values and updated_at of an
// existing config group, preserving created_at. It returns ErrNotFound when
// no group has the given name.
func (s *Store) UpdateConfigGroup(ctx context.Context, g ConfigGroupRecord) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE config_groups SET schema = ?, "values" = ?, updated_at = ? WHERE name = ?`,
		g.Schema, g.Values, g.UpdatedAt.UnixMilli(), g.Name)
	return checkUpdated(res, err, "update config group", g.Name)
}

// DeleteConfigGroup removes the config group with the given name. It returns
// ErrNotFound when no group has the given name.
func (s *Store) DeleteConfigGroup(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM config_groups WHERE name = ?`, name)
	return checkUpdated(res, err, "delete config group", name)
}

// scanConfigGroup decodes one config_groups row. It accepts both *sql.Row
// and *sql.Rows.
func scanConfigGroup(row interface{ Scan(dest ...any) error }) (ConfigGroupRecord, error) {
	var g ConfigGroupRecord
	var createdAt, updatedAt int64
	err := row.Scan(&g.Name, &g.Schema, &g.Values, &createdAt, &updatedAt)
	if err != nil {
		return ConfigGroupRecord{}, err
	}
	g.CreatedAt = time.UnixMilli(createdAt)
	g.UpdatedAt = time.UnixMilli(updatedAt)
	return g, nil
}
