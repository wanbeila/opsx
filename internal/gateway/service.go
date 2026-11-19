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

// Package gateway implements the data layer of the site gateway's route
// registry (spec 03 section 12, D-32): customer-defined routes
// (kind: GatewayRoute) are registered here and take part in the same
// conflict check as package-declared routes. Identical host+path pairs
// block registration/deployment; prefix nesting only warns and needs
// operator confirmation. Rendering nginx fragments, nginx -t and hot
// reload belong to the gateway execution layer (deferred to P6); this
// package only persists routes and reports conflicts.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Service registers custom gateway routes and runs route conflict checks
// over the registered routes plus caller-supplied entries.
type Service struct {
	store *store.Store
}

// NewService creates a gateway route service over the store.
func NewService(st *store.Store) *Service {
	return &Service{store: st}
}

// Register validates and persists a custom route manifest. A route whose
// host+path is identical (after trailing-slash normalization) to an
// already registered route is rejected; prefix nesting is allowed and
// only logged — the API layer surfaces nested overlaps by querying
// Conflicts. A reused name returns store.ErrGatewayRouteExists verbatim.
func (s *Service) Register(ctx context.Context, m *pkgformat.GatewayRouteManifest) error {
	if m == nil {
		return errors.New("gateway: manifest is required")
	}
	if strings.TrimSpace(m.Metadata.Name) == "" {
		return errors.New("gateway: metadata.name is required")
	}
	if m.Path == "" {
		return errors.New("gateway: path is required")
	}
	if m.Port < 1 || m.Port > 65535 {
		return fmt.Errorf("gateway: port must be between 1 and 65535, got %d", m.Port)
	}

	// Name uniqueness first: a re-registration reports the existence error
	// rather than a confusing self-conflict on the identical path.
	if _, err := s.store.GetGatewayRoute(ctx, m.Metadata.Name); err == nil {
		return store.ErrGatewayRouteExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}

	entries, err := s.Entries(ctx)
	if err != nil {
		return err
	}
	entry := pkgformat.RouteEntry{Host: m.Host, Path: m.Path, Source: m.Metadata.Name}
	entries = append(entries, entry)
	for _, c := range pkgformat.CheckRouteConflicts(entries) {
		if c.A != entry.Source && c.B != entry.Source {
			continue // a pre-existing overlap between other routes
		}
		other := c.A
		if other == entry.Source {
			other = c.B
		}
		if !c.Nested {
			return fmt.Errorf("gateway: route %q conflicts with registered route %q: identical path on the same host", entry.Source, other)
		}
		slog.Warn("gateway: nested route overlap, operator confirmation required",
			"route", entry.Source, "other", other, "host", m.Host, "path", m.Path)
	}

	now := time.Now()
	return s.store.CreateGatewayRoute(ctx, store.GatewayRouteRecord{
		Name:      m.Metadata.Name,
		Host:      m.Host,
		Path:      m.Path,
		Port:      m.Port,
		Upstream:  m.Upstream,
		CreatedAt: now,
		UpdatedAt: now,
	})
}

// List returns all registered custom routes ordered by name.
func (s *Service) List(ctx context.Context) ([]store.GatewayRouteRecord, error) {
	return s.store.ListGatewayRoutes(ctx)
}

// Delete removes the registered route with the given name, or returns
// store.ErrNotFound.
func (s *Service) Delete(ctx context.Context, name string) error {
	return s.store.DeleteGatewayRoute(ctx, name)
}

// Entries projects the registered custom routes into conflict-check
// entries: the route name is the source, an empty host stays the default
// (same-machine) gateway host.
func (s *Service) Entries(ctx context.Context) ([]pkgformat.RouteEntry, error) {
	records, err := s.store.ListGatewayRoutes(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]pkgformat.RouteEntry, 0, len(records))
	for _, r := range records {
		entries = append(entries, pkgformat.RouteEntry{Host: r.Host, Path: r.Path, Source: r.Name})
	}
	return entries, nil
}

// Conflicts checks the registered routes plus the caller-supplied extra
// entries (e.g. a deployment's rendered package routes) pairwise per host
// and returns the sorted conflict list (D-32).
func (s *Service) Conflicts(ctx context.Context, extra []pkgformat.RouteEntry) ([]pkgformat.RouteConflict, error) {
	entries, err := s.Entries(ctx)
	if err != nil {
		return nil, err
	}
	entries = append(entries, extra...)
	return pkgformat.CheckRouteConflicts(entries), nil
}
