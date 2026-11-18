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

// Package builtin registers the installation packages shipped inside the
// control-plane binary. Built-in packages carry trust "builtin": they need
// no signature because they are part of the trusted control plane itself.
package builtin

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// TrustBuiltin marks packages embedded in the control plane, alongside
// pkgsign's "signed" and "unsigned" trust levels.
const TrustBuiltin = "builtin"

// BaselinePackageID is the package ID of the embedded minimal server
// baseline (metadata.name-version-revision of baseline.yaml). The
// baseline apply API and CLI read the package by this ID.
const BaselinePackageID = "server-baseline-1.0.0-1"

//go:embed baseline.yaml
var baselineYAML []byte

// baselineLockYAML is the empty artifact lock of the built-in baseline:
// it ships no runtime artifacts (steps run through agent baseline modules).
var baselineLockYAML = []byte("artifacts: {}\n")

// Register parses, validates and stores the embedded built-in packages.
// A package whose ID already exists is skipped, so Register is idempotent
// and safe to call on every control-plane startup after store migrations.
func Register(ctx context.Context, st *store.Store) error {
	p, err := pkgformat.ParsePackage(baselineYAML)
	if err != nil {
		return fmt.Errorf("builtin: parse baseline package: %w", err)
	}
	l, err := pkgformat.ParseLock(baselineLockYAML)
	if err != nil {
		return fmt.Errorf("builtin: parse baseline lock: %w", err)
	}
	if err := pkgformat.Validate(p, l); err != nil {
		return fmt.Errorf("builtin: validate baseline package: %w", err)
	}
	if _, err := pkgformat.ParsePreflight(p.Preflight); err != nil {
		return fmt.Errorf("builtin: baseline preflight: %w", err)
	}

	if _, err := st.GetPackage(ctx, p.ID()); err == nil {
		return nil // already registered; keep the existing record untouched
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("builtin: check package %q: %w", p.ID(), err)
	}

	rec := store.PackageRecord{
		ID:          p.ID(),
		Name:        p.Metadata.Name,
		Version:     p.Metadata.Version,
		Revision:    p.Metadata.Revision,
		Manifest:    baselineYAML,
		Lock:        baselineLockYAML,
		Trust:       TrustBuiltin,
		SignerKeyID: TrustBuiltin,
		CreatedAt:   time.Now(),
	}
	if err := st.PutPackage(ctx, rec); err != nil {
		return fmt.Errorf("builtin: register package %q: %w", p.ID(), err)
	}
	return nil
}
