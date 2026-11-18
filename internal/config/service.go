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

// Package config implements the control-plane service for shared
// configuration groups (spec 03 section 8): site administrators maintain a
// group once and packages reference it via uses. Saving validates the group
// name and the values against the group's JSON Schema subset before
// persisting; Affected reports the deployments whose package references a
// group so a change can trigger their re-render.
package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// configGroupName matches config group names: letters, digits and
// underscores only, so templates can access them as
// {{ .Config.<name>.<key> }} (same rule as pkgformat.ParseConfigGroup).
var configGroupName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// Service manages shared configuration groups over the store.
type Service struct {
	store *store.Store
	log   *slog.Logger
}

// NewService creates a config group service. Logging falls back to
// slog.Default().
func NewService(st *store.Store) *Service {
	return &Service{store: st, log: slog.Default()}
}

// Save validates and persists a config group, creating it when the name is
// new and updating it in place otherwise (preserving created_at). The name
// must match ^[A-Za-z0-9_]+$ and values must satisfy the JSON Schema subset
// declared by schema (pkgformat.ValidateValues). Schema is stored as YAML
// and values as JSON.
func (s *Service) Save(ctx context.Context, name string, schema yaml.Node, values map[string]any) error {
	if !configGroupName.MatchString(name) {
		return fmt.Errorf("config: name %q: only letters, digits and underscores are allowed", name)
	}
	if err := pkgformat.ValidateValues(schema, values); err != nil {
		return fmt.Errorf("config: validate values for %q: %w", name, err)
	}

	schemaYAML, err := yaml.Marshal(&schema)
	if err != nil {
		return fmt.Errorf("config: marshal schema for %q: %w", name, err)
	}
	if values == nil {
		values = map[string]any{}
	}
	valuesJSON, err := json.Marshal(values)
	if err != nil {
		return fmt.Errorf("config: marshal values for %q: %w", name, err)
	}

	now := time.Now()
	rec := store.ConfigGroupRecord{
		Name:      name,
		Schema:    string(schemaYAML),
		Values:    string(valuesJSON),
		CreatedAt: now,
		UpdatedAt: now,
	}

	existing, err := s.store.GetConfigGroup(ctx, name)
	if err == nil {
		rec.CreatedAt = existing.CreatedAt
		return s.store.UpdateConfigGroup(ctx, rec)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return s.store.CreateConfigGroup(ctx, rec)
}

// Get returns the config group with the given name, or store.ErrNotFound.
func (s *Service) Get(ctx context.Context, name string) (store.ConfigGroupRecord, error) {
	return s.store.GetConfigGroup(ctx, name)
}

// List returns all config groups ordered by name.
func (s *Service) List(ctx context.Context) ([]store.ConfigGroupRecord, error) {
	return s.store.ListConfigGroups(ctx)
}

// Delete removes the config group with the given name.
func (s *Service) Delete(ctx context.Context, name string) error {
	return s.store.DeleteConfigGroup(ctx, name)
}

// Affected returns the deployments whose package references the named config
// group via uses. It loads each deployment's package manifest; a package that
// cannot be loaded or parsed is skipped with a warning rather than failing
// the whole lookup. The result preserves the store's deployment ordering.
func (s *Service) Affected(ctx context.Context, name string) ([]store.DeploymentRecord, error) {
	deployments, err := s.store.ListDeployments(ctx)
	if err != nil {
		return nil, err
	}
	affected := make([]store.DeploymentRecord, 0)
	for _, dep := range deployments {
		rec, err := s.store.GetPackage(ctx, dep.PackageID)
		if err != nil {
			s.log.Warn("config: affected: load package failed, skipping deployment",
				"deployment", dep.Name, "package_id", dep.PackageID, "err", err)
			continue
		}
		pkg, err := pkgformat.ParsePackage(rec.Manifest)
		if err != nil {
			s.log.Warn("config: affected: parse package failed, skipping deployment",
				"deployment", dep.Name, "package_id", dep.PackageID, "err", err)
			continue
		}
		if slices.Contains(pkg.Uses, name) {
			affected = append(affected, dep)
		}
	}
	return affected, nil
}
