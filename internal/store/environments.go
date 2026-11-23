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
	"strings"
)

// ErrEnvironmentNotFound is returned when a deployment names an
// environment that has not been created.
var ErrEnvironmentNotFound = errors.New("环境不存在")

// ErrEnvironmentExists is returned when creating an environment whose
// name is already stored, including the seeded default.
var ErrEnvironmentExists = errors.New("环境已存在")

// Environment is one deployment environment on this control plane.
// PromoteFrom empty means promotion is not required. WindowJSON and
// FreezeJSON empty means the site change window and freeze still apply.
type Environment struct {
	Name        string
	PromoteFrom string
	WindowJSON  string
	FreezeJSON  string
}

const environmentColumns = `name, promote_from, window_json, freeze_json`

// CreateEnvironment inserts an environment. Name is required.
func (s *Store) CreateEnvironment(ctx context.Context, e Environment) error {
	e.Name = strings.TrimSpace(e.Name)
	if e.Name == "" {
		return fmt.Errorf("store: create environment: name is required")
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM environments WHERE name = ?`, e.Name).Scan(&n); err != nil {
		return fmt.Errorf("store: create environment %q: %w", e.Name, err)
	}
	if n > 0 {
		return ErrEnvironmentExists
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO environments (`+environmentColumns+`) VALUES (?, ?, ?, ?)`,
		e.Name, e.PromoteFrom, e.WindowJSON, e.FreezeJSON)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return ErrEnvironmentExists
		}
		return fmt.Errorf("store: create environment %q: %w", e.Name, err)
	}
	return nil
}

// GetEnvironment returns the environment with the given name, or
// ErrEnvironmentNotFound.
func (s *Store) GetEnvironment(ctx context.Context, name string) (Environment, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+environmentColumns+` FROM environments WHERE name = ?`, name)
	e, err := scanEnvironment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, ErrEnvironmentNotFound
	}
	if err != nil {
		return Environment{}, fmt.Errorf("store: get environment %q: %w", name, err)
	}
	return e, nil
}

// UpdateEnvironment replaces promote-from, window and freeze for an
// existing environment. The name is the key and is not renamed.
func (s *Store) UpdateEnvironment(ctx context.Context, e Environment) error {
	e.Name = strings.TrimSpace(e.Name)
	res, err := s.db.ExecContext(ctx,
		`UPDATE environments SET promote_from = ?, window_json = ?, freeze_json = ? WHERE name = ?`,
		e.PromoteFrom, e.WindowJSON, e.FreezeJSON, e.Name)
	if err != nil {
		return fmt.Errorf("store: update environment %q: %w", e.Name, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update environment %q: %w", e.Name, err)
	}
	if n == 0 {
		return ErrEnvironmentNotFound
	}
	return nil
}

// ListEnvironments returns every environment ordered by name.
func (s *Store) ListEnvironments(ctx context.Context) ([]Environment, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+environmentColumns+` FROM environments ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list environments: %w", err)
	}
	defer rows.Close()
	envs := make([]Environment, 0)
	for rows.Next() {
		e, err := scanEnvironment(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list environments: %w", err)
		}
		envs = append(envs, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list environments: %w", err)
	}
	return envs, nil
}

// resolveEnvironment maps an empty name to default and rejects a name
// that is not in the environments table. The sentinel is returned
// unwrapped so callers can show 环境不存在.
func resolveEnvironment(ctx context.Context, tx *sql.Tx, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM environments WHERE name = ?`, name).Scan(&n); err != nil {
		return "", fmt.Errorf("store: environment %q: %w", name, err)
	}
	if n == 0 {
		return "", ErrEnvironmentNotFound
	}
	return name, nil
}

// RecordEnvironmentRelease remembers that product version reached a
// successful install or upgrade in the environment. Repeating the same
// triple is not an error.
func (s *Store) RecordEnvironmentRelease(ctx context.Context, environment, product, version string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO environment_releases (environment, product, version) VALUES (?, ?, ?)
		 ON CONFLICT(environment, product, version) DO NOTHING`,
		environment, product, version)
	if err != nil {
		return fmt.Errorf("store: record environment release %s/%s/%s: %w", environment, product, version, err)
	}
	return nil
}

// HasEnvironmentRelease reports whether a successful install record exists.
func (s *Store) HasEnvironmentRelease(ctx context.Context, environment, product, version string) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM environment_releases WHERE environment = ? AND product = ? AND version = ?`,
		environment, product, version).Scan(&n); err != nil {
		return false, fmt.Errorf("store: environment release %s/%s/%s: %w", environment, product, version, err)
	}
	return n > 0, nil
}

func scanEnvironment(row interface{ Scan(dest ...any) error }) (Environment, error) {
	var e Environment
	err := row.Scan(&e.Name, &e.PromoteFrom, &e.WindowJSON, &e.FreezeJSON)
	if err != nil {
		return Environment{}, err
	}
	return e, nil
}
