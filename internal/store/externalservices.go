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

// ErrExternalServiceExists is returned when creating an external service
// whose name is already taken by another external service.
var ErrExternalServiceExists = errors.New("external service name already exists")

// ExternalServiceRecord is a registered external service (spec 03 section
// 9.3, decision D-26): a service the platform can bind and health-check but
// never installs, upgrades or backs up. Outputs holds the output map as
// JSON with secretRef references preserved; plaintext secret values never
// reach this table (they are sealed in the secrets table under
// dep:ext:<name>:<output>). Health holds the probe configuration as JSON.
type ExternalServiceRecord struct {
	Name      string
	Provides  string
	Version   string
	Outputs   string
	Health    string
	CreatedAt time.Time
	UpdatedAt time.Time
	Retired   bool
}

// externalServiceColumns is the canonical column list used by external
// service queries; it must stay in sync with scanExternalService.
const externalServiceColumns = `name, provides, version, outputs, health, created_at, updated_at, retired`

// CreateExternalService inserts a new external service after checking name
// uniqueness inside the same transaction: if another service already uses
// the name, it returns ErrExternalServiceExists.
func (s *Store) CreateExternalService(ctx context.Context, rec ExternalServiceRecord) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create external service %q: %w", rec.Name, err)
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM external_services WHERE name = ?`, rec.Name).Scan(&exists); err != nil {
		return fmt.Errorf("store: create external service %q: %w", rec.Name, err)
	}
	if exists > 0 {
		return ErrExternalServiceExists
	}

	retired := 0
	if rec.Retired {
		retired = 1
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO external_services (`+externalServiceColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Name, rec.Provides, rec.Version, rec.Outputs, rec.Health,
		rec.CreatedAt.UnixMilli(), rec.UpdatedAt.UnixMilli(), retired); err != nil {
		return fmt.Errorf("store: create external service %q: %w", rec.Name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create external service %q: %w", rec.Name, err)
	}
	return nil
}

// GetExternalService returns the external service with the given name, or
// ErrNotFound.
func (s *Store) GetExternalService(ctx context.Context, name string) (ExternalServiceRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+externalServiceColumns+` FROM external_services WHERE name = ?`, name)
	rec, err := scanExternalService(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ExternalServiceRecord{}, ErrNotFound
	}
	if err != nil {
		return ExternalServiceRecord{}, fmt.Errorf("store: get external service %q: %w", name, err)
	}
	return rec, nil
}

// ListExternalServices returns all external services ordered by name.
func (s *Store) ListExternalServices(ctx context.Context) ([]ExternalServiceRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+externalServiceColumns+` FROM external_services ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list external services: %w", err)
	}
	defer rows.Close()
	services := make([]ExternalServiceRecord, 0)
	for rows.Next() {
		rec, err := scanExternalService(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list external services: %w", err)
		}
		services = append(services, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list external services: %w", err)
	}
	return services, nil
}

// DeleteExternalService removes the external service with the given name.
// It returns ErrNotFound when no service has the given name. Sealed secrets
// under dep:ext:<name>:* are not touched by this call.
func (s *Store) DeleteExternalService(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM external_services WHERE name = ?`, name)
	return checkUpdated(res, err, "delete external service", name)
}

// SetExternalServiceRetired updates only the retired flag and updated_at.
func (s *Store) SetExternalServiceRetired(ctx context.Context, name string, retired bool) error {
	flag := 0
	if retired {
		flag = 1
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE external_services SET retired = ?, updated_at = ? WHERE name = ?`,
		flag, time.Now().UnixMilli(), name)
	return checkUpdated(res, err, "retire external service", name)
}

// scanExternalService decodes one external_services row. It accepts both
// *sql.Row and *sql.Rows.
func scanExternalService(row interface{ Scan(dest ...any) error }) (ExternalServiceRecord, error) {
	var rec ExternalServiceRecord
	var createdAt, updatedAt int64
	var retired int
	err := row.Scan(&rec.Name, &rec.Provides, &rec.Version, &rec.Outputs, &rec.Health, &createdAt, &updatedAt, &retired)
	if err != nil {
		return ExternalServiceRecord{}, err
	}
	rec.CreatedAt = time.UnixMilli(createdAt)
	rec.UpdatedAt = time.UnixMilli(updatedAt)
	rec.Retired = retired != 0
	return rec, nil
}
