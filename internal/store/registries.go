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

// ContainerRegistry stores an external OCI registry endpoint (such as Huawei
// Cloud SWR or Harbor) and its MasterKey-sealed pull credential.
type ContainerRegistry struct {
	ID           string
	Name         string
	Server       string
	Prefix       string
	Username     string
	SecretSealed []byte
	Description  string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const containerRegistryColumns = `id, name, server, prefix, username, secret_sealed, description, created_at, updated_at`

// PutContainerRegistry inserts a new container registry record.
func (s *Store) PutContainerRegistry(ctx context.Context, r ContainerRegistry) error {
	secret := r.SecretSealed
	if secret == nil {
		secret = []byte{}
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO container_registries (`+containerRegistryColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Name, r.Server, r.Prefix, r.Username, secret, r.Description,
		r.CreatedAt.UnixMilli(), r.UpdatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put container registry %q: %w", r.Name, err)
	}
	return nil
}

// UpdateContainerRegistry updates an existing container registry by id.
func (s *Store) UpdateContainerRegistry(ctx context.Context, r ContainerRegistry) error {
	secret := r.SecretSealed
	if secret == nil {
		secret = []byte{}
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE container_registries SET name = ?, server = ?, prefix = ?, username = ?, secret_sealed = ?, description = ?, updated_at = ? WHERE id = ?`,
		r.Name, r.Server, r.Prefix, r.Username, secret, r.Description, r.UpdatedAt.UnixMilli(), r.ID)
	return checkUpdated(res, err, "update container registry", r.ID)
}

// GetContainerRegistry loads one container registry by id, or ErrNotFound.
func (s *Store) GetContainerRegistry(ctx context.Context, id string) (ContainerRegistry, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+containerRegistryColumns+` FROM container_registries WHERE id = ?`, id)
	r, err := scanContainerRegistry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ContainerRegistry{}, ErrNotFound
	}
	if err != nil {
		return ContainerRegistry{}, fmt.Errorf("store: get container registry %q: %w", id, err)
	}
	return r, nil
}

// ListContainerRegistries returns all configured container registries ordered by name.
func (s *Store) ListContainerRegistries(ctx context.Context) ([]ContainerRegistry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+containerRegistryColumns+` FROM container_registries ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list container registries: %w", err)
	}
	defer rows.Close()
	out := make([]ContainerRegistry, 0)
	for rows.Next() {
		r, err := scanContainerRegistry(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list container registries: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list container registries: %w", err)
	}
	return out, nil
}

// DeleteContainerRegistry removes one registry by id, returning ErrNotFound when absent.
func (s *Store) DeleteContainerRegistry(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM container_registries WHERE id = ?`, id)
	return checkUpdated(res, err, "delete container registry", id)
}

func scanContainerRegistry(row interface{ Scan(dest ...any) error }) (ContainerRegistry, error) {
	var r ContainerRegistry
	var secret []byte
	var createdAt, updatedAt int64
	if err := row.Scan(&r.ID, &r.Name, &r.Server, &r.Prefix, &r.Username, &secret, &r.Description, &createdAt, &updatedAt); err != nil {
		return ContainerRegistry{}, err
	}
	r.SecretSealed = secret
	r.CreatedAt = time.UnixMilli(createdAt)
	r.UpdatedAt = time.UnixMilli(updatedAt)
	return r, nil
}
