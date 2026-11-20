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
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrAdoptionExists means this external service already has an adoption
// plan, including one that is finished or aborted.
var ErrAdoptionExists = errors.New("adoption already exists")

// ErrExternalRetired means the external service has finished migrating
// and cannot start another adoption.
var ErrExternalRetired = errors.New("external service is retired")

// ErrAdoptionConflict means the plan changed after it was read, so the
// write was not applied.
var ErrAdoptionConflict = errors.New("adoption state changed")

// AdoptionPlan is one migration of a registered external service.
// NodeIDs is stored as a JSON array; an empty list is [].
type AdoptionPlan struct {
	ExternalName string
	PackageID    string
	Runtime      string
	NodeIDs      []string
	DeploymentID string
	State        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const adoptionColumns = `external_name, package_id, runtime, node_ids, deployment_id, state, created_at, updated_at`

// CreateAdoption inserts a plan after confirming the external service
// exists, is not retired, and has no plan yet. The checks and the insert
// share one transaction.
func (s *Store) CreateAdoption(ctx context.Context, plan AdoptionPlan) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	defer tx.Rollback()

	var retired int
	err = tx.QueryRowContext(ctx,
		`SELECT retired FROM external_services WHERE name = ?`, plan.ExternalName).Scan(&retired)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	if retired != 0 {
		return ErrExternalRetired
	}

	var exists int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM adoption_plans WHERE external_name = ?`, plan.ExternalName).Scan(&exists); err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	if exists > 0 {
		return ErrAdoptionExists
	}

	nodeIDs, err := encodeNodeIDs(plan.NodeIDs)
	if err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO adoption_plans (`+adoptionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		plan.ExternalName, plan.PackageID, plan.Runtime, nodeIDs, plan.DeploymentID, plan.State,
		plan.CreatedAt.UnixMilli(), plan.UpdatedAt.UnixMilli()); err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: create adoption %q: %w", plan.ExternalName, err)
	}
	return nil
}

// GetAdoption returns the plan for externalName, or ErrNotFound.
func (s *Store) GetAdoption(ctx context.Context, externalName string) (AdoptionPlan, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+adoptionColumns+` FROM adoption_plans WHERE external_name = ?`, externalName)
	plan, err := scanAdoption(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AdoptionPlan{}, ErrNotFound
	}
	if err != nil {
		return AdoptionPlan{}, fmt.Errorf("store: get adoption %q: %w", externalName, err)
	}
	return plan, nil
}

// ListAdoptions returns every plan ordered by external name.
func (s *Store) ListAdoptions(ctx context.Context) ([]AdoptionPlan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+adoptionColumns+` FROM adoption_plans ORDER BY external_name`)
	if err != nil {
		return nil, fmt.Errorf("store: list adoptions: %w", err)
	}
	defer rows.Close()
	out := make([]AdoptionPlan, 0)
	for rows.Next() {
		plan, err := scanAdoption(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list adoptions: %w", err)
		}
		out = append(out, plan)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list adoptions: %w", err)
	}
	return out, nil
}

// UpdateAdoption replaces the mutable fields of an existing plan.
func (s *Store) UpdateAdoption(ctx context.Context, plan AdoptionPlan) error {
	nodeIDs, err := encodeNodeIDs(plan.NodeIDs)
	if err != nil {
		return fmt.Errorf("store: update adoption %q: %w", plan.ExternalName, err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE adoption_plans
		 SET package_id = ?, runtime = ?, node_ids = ?, deployment_id = ?, state = ?, updated_at = ?
		 WHERE external_name = ?`,
		plan.PackageID, plan.Runtime, nodeIDs, plan.DeploymentID, plan.State,
		plan.UpdatedAt.UnixMilli(), plan.ExternalName)
	return checkUpdated(res, err, "update adoption", plan.ExternalName)
}

// UpdateAdoptionFrom writes plan only when its current state is fromState.
// Zero rows means the plan is missing or another step already moved it.
func (s *Store) UpdateAdoptionFrom(ctx context.Context, plan AdoptionPlan, fromState string) error {
	nodeIDs, err := encodeNodeIDs(plan.NodeIDs)
	if err != nil {
		return fmt.Errorf("store: update adoption %q: %w", plan.ExternalName, err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE adoption_plans
		 SET package_id = ?, runtime = ?, node_ids = ?, deployment_id = ?, state = ?, updated_at = ?
		 WHERE external_name = ? AND state = ?`,
		plan.PackageID, plan.Runtime, nodeIDs, plan.DeploymentID, plan.State,
		plan.UpdatedAt.UnixMilli(), plan.ExternalName, fromState)
	if err != nil {
		return fmt.Errorf("store: update adoption %q: %w", plan.ExternalName, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update adoption %q: %w", plan.ExternalName, err)
	}
	if n == 1 {
		return nil
	}
	if _, err := s.GetAdoption(ctx, plan.ExternalName); err != nil {
		return err
	}
	return ErrAdoptionConflict
}

func encodeNodeIDs(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func scanAdoption(row interface{ Scan(dest ...any) error }) (AdoptionPlan, error) {
	var plan AdoptionPlan
	var nodeIDs string
	var createdAt, updatedAt int64
	err := row.Scan(&plan.ExternalName, &plan.PackageID, &plan.Runtime, &nodeIDs,
		&plan.DeploymentID, &plan.State, &createdAt, &updatedAt)
	if err != nil {
		return AdoptionPlan{}, err
	}
	plan.NodeIDs = []string{}
	if nodeIDs != "" {
		if err := json.Unmarshal([]byte(nodeIDs), &plan.NodeIDs); err != nil {
			return AdoptionPlan{}, err
		}
	}
	if plan.NodeIDs == nil {
		plan.NodeIDs = []string{}
	}
	plan.CreatedAt = time.UnixMilli(createdAt)
	plan.UpdatedAt = time.UnixMilli(updatedAt)
	return plan, nil
}
