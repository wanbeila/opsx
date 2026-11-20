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
	"net"
	"strconv"
)

// RelayGroup is a named list of relay listen addresses (host:port).
type RelayGroup struct {
	Name      string
	Addresses []string
}

// UpsertRelayGroup replaces the address list for name. Each address must
// be host:port with a port in 1..65535 and no scheme.
func (s *Store) UpsertRelayGroup(ctx context.Context, g RelayGroup) error {
	if g.Name == "" {
		return fmt.Errorf("store: relay group name is empty")
	}
	if len(g.Addresses) == 0 {
		return fmt.Errorf("store: relay group %q has no addresses", g.Name)
	}
	for _, addr := range g.Addresses {
		if err := validRelayAddr(addr); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(g.Addresses)
	if err != nil {
		return fmt.Errorf("store: marshal relay group %q: %w", g.Name, err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO relay_groups (name, addresses) VALUES (?, ?)
		 ON CONFLICT(name) DO UPDATE SET addresses = excluded.addresses`,
		g.Name, string(raw))
	if err != nil {
		return fmt.Errorf("store: upsert relay group %q: %w", g.Name, err)
	}
	return nil
}

// ListRelayGroups returns every group ordered by name.
func (s *Store) ListRelayGroups(ctx context.Context) ([]RelayGroup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, addresses FROM relay_groups ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list relay groups: %w", err)
	}
	defer rows.Close()
	var out []RelayGroup
	for rows.Next() {
		g, err := scanRelayGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list relay groups: %w", err)
	}
	return out, nil
}

// GetRelayGroup returns one group or ErrNotFound.
func (s *Store) GetRelayGroup(ctx context.Context, name string) (RelayGroup, error) {
	row := s.db.QueryRowContext(ctx, `SELECT name, addresses FROM relay_groups WHERE name = ?`, name)
	g, err := scanRelayGroup(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayGroup{}, ErrNotFound
	}
	if err != nil {
		return RelayGroup{}, fmt.Errorf("store: get relay group %q: %w", name, err)
	}
	return g, nil
}

// DeleteRelayGroup removes a group. A missing name is ErrNotFound.
func (s *Store) DeleteRelayGroup(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM relay_groups WHERE name = ?`, name)
	if err != nil {
		return fmt.Errorf("store: delete relay group %q: %w", name, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete relay group %q: %w", name, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanRelayGroup(row interface{ Scan(dest ...any) error }) (RelayGroup, error) {
	var g RelayGroup
	var raw string
	if err := row.Scan(&g.Name, &raw); err != nil {
		return RelayGroup{}, err
	}
	if err := json.Unmarshal([]byte(raw), &g.Addresses); err != nil {
		return RelayGroup{}, fmt.Errorf("store: unmarshal relay group %q: %w", g.Name, err)
	}
	if g.Addresses == nil {
		g.Addresses = []string{}
	}
	return g, nil
}

func validRelayAddr(addr string) error {
	if addr == "" || containsScheme(addr) {
		return fmt.Errorf("store: relay address %q must be host:port", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("store: relay address %q must be host:port", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("store: relay address %q has an invalid port", addr)
	}
	return nil
}

func containsScheme(addr string) bool {
	for i := 0; i+2 < len(addr); i++ {
		if addr[i] == ':' && addr[i+1] == '/' && addr[i+2] == '/' {
			return true
		}
	}
	return false
}
