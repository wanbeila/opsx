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
	"bytes"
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

// DockerPackageID is the package ID of the embedded docker-engine package
// (metadata.name-version-revision of docker.yaml). The deploy API reads
// the package by this ID.
const DockerPackageID = "docker-engine-29.9.3-1"

// RedisPackageID is the package ID of the embedded Redis package.
const RedisPackageID = "redis-7.4.2-1"

// MySQLPackageID is the package ID of the embedded MySQL package.
const MySQLPackageID = "mysql-8.0.40-1"

// NginxPackageID is the package ID of the embedded Nginx Compose package.
const NginxPackageID = "nginx-1.27.3-1"

// PostgresPackageID is the package ID of the embedded PostgreSQL Compose package.
const PostgresPackageID = "postgres-16.6.0-1"

//go:embed baseline.yaml
var baselineYAML []byte

//go:embed docker.yaml
var dockerYAML []byte

//go:embed redis.yaml
var redisYAML []byte

//go:embed mysql.yaml
var mysqlYAML []byte

//go:embed nginx.yaml
var nginxYAML []byte

//go:embed postgres.yaml
var postgresYAML []byte

//go:embed redis.lock.yaml
var redisLockYAML []byte

//go:embed mysql.lock.yaml
var mysqlLockYAML []byte

//go:embed templates/daemon.json.tmpl
var daemonJSONTemplate []byte

//go:embed templates/containerd.service.tmpl
var containerdServiceTemplate []byte

//go:embed templates/redis.conf.tmpl
var redisConfTemplate []byte

//go:embed templates/redis-compose.yml.tmpl
var redisComposeTemplate []byte

//go:embed templates/my.cnf.tmpl
var myCnfTemplate []byte

//go:embed templates/mysql-compose.yml.tmpl
var mysqlComposeTemplate []byte

//go:embed templates/nginx-compose.yml.tmpl
var nginxComposeTemplate []byte

//go:embed templates/nginx.conf.tmpl
var nginxConfTemplate []byte

//go:embed templates/postgres-compose.yml.tmpl
var postgresComposeTemplate []byte

// baselineLockYAML is the empty artifact lock of the built-in baseline:
// it ships no runtime artifacts (steps run through agent baseline modules).
var baselineLockYAML = []byte("artifacts: {}\n")

// dockerLockYAML is the empty artifact lock shipped with docker-engine:
// the static-binary artifacts are not embedded in the control plane but
// arrive via offline bundle import. Registration is decoupled from the
// artifacts; deployment validates the lock at deploy time.
var dockerLockYAML = []byte("artifacts: {}\n")

var emptyLockYAML = []byte("artifacts: {}\n")

// dockerTemplates holds the docker-engine template contents keyed by
// package-relative path, for deploy.BuildSystemdSteps.
var dockerTemplates = map[string]string{
	"templates/daemon.json.tmpl":        string(daemonJSONTemplate),
	"templates/containerd.service.tmpl": string(containerdServiceTemplate),
}

var redisTemplates = map[string]string{
	"templates/redis.conf.tmpl":        string(redisConfTemplate),
	"templates/redis-compose.yml.tmpl": string(redisComposeTemplate),
}

var mysqlTemplates = map[string]string{
	"templates/my.cnf.tmpl":            string(myCnfTemplate),
	"templates/mysql-compose.yml.tmpl": string(mysqlComposeTemplate),
}

var nginxTemplates = map[string]string{
	"templates/nginx-compose.yml.tmpl": string(nginxComposeTemplate),
	"templates/nginx.conf.tmpl":        string(nginxConfTemplate),
}

var postgresTemplates = map[string]string{
	"templates/postgres-compose.yml.tmpl": string(postgresComposeTemplate),
}

// DockerTemplates returns a copy of the docker-engine package's template
// contents keyed by package-relative path (e.g. "templates/daemon.json.tmpl"),
// for constructing deployment steps.
func DockerTemplates() map[string]string {
	return copyTemplates(dockerTemplates)
}

// TemplatesFor returns the embedded templates of a built-in package.
// Packages without templates (the server baseline) return an empty map.
func TemplatesFor(packageID string) map[string]string {
	switch packageID {
	case DockerPackageID:
		return DockerTemplates()
	case RedisPackageID:
		return copyTemplates(redisTemplates)
	case MySQLPackageID:
		return copyTemplates(mysqlTemplates)
	case NginxPackageID:
		return copyTemplates(nginxTemplates)
	case PostgresPackageID:
		return copyTemplates(postgresTemplates)
	default:
		return map[string]string{}
	}
}

func copyTemplates(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Register parses, validates and stores the embedded built-in packages.
// A package whose ID already exists is refreshed only when its stored trust
// is "builtin" and the embedded manifest changed, so Register is idempotent
// and safe to call on every control-plane startup after store migrations.
func Register(ctx context.Context, st *store.Store) error {
	pkgs := []struct {
		manifest []byte
		lock     []byte
	}{
		{baselineYAML, baselineLockYAML},
		{dockerYAML, dockerLockYAML},
		{nginxYAML, emptyLockYAML},
		{postgresYAML, emptyLockYAML},
		{redisYAML, redisLockYAML},
		{mysqlYAML, mysqlLockYAML},
	}
	for _, pkg := range pkgs {
		if err := registerOne(ctx, st, pkg.manifest, pkg.lock); err != nil {
			return err
		}
	}
	return nil
}

// registerOne parses, validates and stores a single built-in package.
func registerOne(ctx context.Context, st *store.Store, manifest, lock []byte) error {
	p, err := pkgformat.ParsePackage(manifest)
	if err != nil {
		return fmt.Errorf("builtin: parse package: %w", err)
	}
	l, err := pkgformat.ParseLock(lock)
	if err != nil {
		return fmt.Errorf("builtin: parse lock: %w", err)
	}
	if err := pkgformat.Validate(p, l); err != nil {
		return fmt.Errorf("builtin: validate package %q: %w", p.ID(), err)
	}
	if _, err := pkgformat.ParsePreflight(p.Preflight); err != nil {
		return fmt.Errorf("builtin: preflight %q: %w", p.ID(), err)
	}

	createdAt := time.Now()
	if existing, err := st.GetPackage(ctx, p.ID()); err == nil {
		if existing.Trust != TrustBuiltin || existing.SignerKeyID != TrustBuiltin || bytes.Equal(existing.Manifest, manifest) {
			return nil
		}
		// Refresh outdated built-in manifest while keeping any custom lock
		// entries imported offline and the original CreatedAt timestamp.
		createdAt = existing.CreatedAt
		if len(existing.Lock) > 0 && !bytes.Equal(existing.Lock, lock) {
			if el, lerr := pkgformat.ParseLock(existing.Lock); lerr == nil && len(el.Artifacts) > 0 {
				lock = existing.Lock
			}
		}
		if derr := st.DeletePackage(ctx, p.ID()); derr != nil {
			return fmt.Errorf("builtin: refresh package %q: %w", p.ID(), derr)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("builtin: check package %q: %w", p.ID(), err)
	}

	rec := store.PackageRecord{
		ID:          p.ID(),
		Name:        p.Metadata.Name,
		Version:     p.Metadata.Version,
		Revision:    p.Metadata.Revision,
		Manifest:    manifest,
		Lock:        lock,
		Trust:       TrustBuiltin,
		SignerKeyID: TrustBuiltin,
		CreatedAt:   createdAt,
	}
	if err := st.PutPackage(ctx, rec); err != nil {
		return fmt.Errorf("builtin: register package %q: %w", p.ID(), err)
	}
	return nil
}

// IsRedisPackage excludes local overrides before trusting the embedded Redis
// Compose contract with a deployment-scoped credential. Offline locks may vary.
func IsRedisPackage(rec store.PackageRecord) bool {
	return rec.ID == RedisPackageID && rec.Trust == TrustBuiltin && rec.SignerKeyID == TrustBuiltin &&
		rec.Name == "redis" && rec.Version == "7.4.2" && rec.Revision == 1 &&
		bytes.Equal(rec.Manifest, redisYAML) && len(rec.Templates) == 0
}

// IsNginxPackage pins the embedded manifest and templates. Offline locks
// may vary without changing the trusted file and mount contract.
func IsNginxPackage(rec store.PackageRecord) bool {
	return rec.ID == NginxPackageID && rec.Trust == TrustBuiltin && rec.SignerKeyID == TrustBuiltin &&
		rec.Name == "nginx" && rec.Version == "1.27.3" && rec.Revision == 1 &&
		bytes.Equal(rec.Manifest, nginxYAML) && len(rec.Templates) == 0
}
