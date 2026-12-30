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
	"time"
)

// HasSealedData guards master key creation for both secrets and archives.
func (s *Store) HasSealedData(ctx context.Context) (bool, error) {
	var sealed bool
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM secrets),
		COALESCE(MAX(version), 0) FROM schema_version`).Scan(&sealed, &version); err != nil {
		return false, fmt.Errorf("store: has sealed data: %w", err)
	}
	// Read-only tools can open a database before the archive columns exist.
	if sealed || version < 45 {
		return sealed, nil
	}
	return s.HasSealedArchives(ctx)
}

// HasSealedArchives checks the migrated ledger before key or CA creation.
func (s *Store) HasSealedArchives(ctx context.Context) (bool, error) {
	var sealed bool
	// A partial or unfamiliar record must not authorize a replacement key.
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM instance_backups
		WHERE storage_format <> 'plain_v0' OR wrapped_keyset <> '' OR stored_bytes <> 0 OR stored_sha256 <> '')`).Scan(&sealed); err != nil {
		return false, fmt.Errorf("store: check sealed archives: %w", err)
	}
	return sealed, nil
}

// PutSecret inserts or replaces the sealed blob stored under name.
func (s *Store) PutSecret(ctx context.Context, name string, blob []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO secrets (name, blob, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET blob = excluded.blob, created_at = excluded.created_at`,
		name, blob, time.Now().UnixMilli())
	if err != nil {
		return fmt.Errorf("store: put secret %q: %w", name, err)
	}
	return nil
}

// GetSecret returns the sealed blob stored under name, or ErrNotFound.
func (s *Store) GetSecret(ctx context.Context, name string) ([]byte, error) {
	var blob []byte
	err := s.db.QueryRowContext(ctx, `SELECT blob FROM secrets WHERE name = ?`, name).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get secret %q: %w", name, err)
	}
	return blob, nil
}

// ListSecretNames returns the names of all secrets whose name starts
// with prefix, sorted by name. An empty prefix lists every secret.
// Only names are returned, never the sealed blobs.
func (s *Store) ListSecretNames(ctx context.Context, prefix string) ([]string, error) {
	// Escape LIKE wildcards so the prefix matches literally.
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	rows, err := s.db.QueryContext(ctx,
		`SELECT name FROM secrets WHERE name LIKE ? ESCAPE '\' ORDER BY name`,
		esc.Replace(prefix)+"%")
	if err != nil {
		return nil, fmt.Errorf("store: list secret names: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: list secret names: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list secret names: %w", err)
	}
	return names, nil
}

// PutSetting inserts or replaces a setting value.
func (s *Store) PutSetting(ctx context.Context, name, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (name, value) VALUES (?, ?)
		 ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
		name, value)
	if err != nil {
		return fmt.Errorf("store: put setting %q: %w", name, err)
	}
	return nil
}

// GetSetting returns a setting value, or ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, name string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE name = ?`, name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: get setting %q: %w", name, err)
	}
	return value, nil
}

// DeleteSetting removes a setting. Deleting an absent setting is not an
// error.
func (s *Store) DeleteSetting(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE name = ?`, name)
	if err != nil {
		return fmt.Errorf("store: delete setting %q: %w", name, err)
	}
	return nil
}

// ClearDeploymentPassword invalidates the old binding after a passwordless
// redeploy. A replaced deployment must never lose its credential.
func (s *Store) ClearDeploymentPassword(ctx context.Context, deploymentID, packageID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM secrets WHERE name = ? AND EXISTS (SELECT 1 FROM deployments WHERE id = ? AND package_id = ?)`,
		"dep:"+deploymentID+":password", deploymentID, packageID)
	return err
}
