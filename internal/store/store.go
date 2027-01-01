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

// Package store implements the control-plane metadata storage for opsx.
// An empty DSN keeps the pure-Go SQLite file (no CGO). A postgres:// or
// postgresql:// DSN uses PostgreSQL instead.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// errNotPostgres is returned when a DSN is set but is not a PostgreSQL URL.
// The connection is not opened.
var errNotPostgres = errors.New("元数据存储只接受 PostgreSQL")

//go:embed migrations/*.sql
var migrationFS embed.FS

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrTokenInvalid is returned when a join token cannot be consumed.
	// The reason (unknown, wrong secret, expired or already used) is
	// deliberately not distinguished.
	ErrTokenInvalid = errors.New("invalid join token")
	// ErrTokenUsed is returned when an operation requires an unused join
	// token but the token has already been consumed.
	ErrTokenUsed = errors.New("join token already used")
)

// Store wraps the control-plane SQLite database.
type Store struct {
	db *sql.DB
}

// Open opens metadata storage and applies pending migrations.
// An empty dsn opens the SQLite file at sqlitePath, same as the historical
// single-argument open. A postgres:// or postgresql:// dsn uses PostgreSQL
// and ignores sqlitePath. Any other dsn is rejected without connecting.
func Open(ctx context.Context, sqlitePath, dsn string) (*Store, error) {
	if dsn == "" {
		return openSQLite(sqlitePath)
	}
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return nil, errNotPostgres
	}
	return openPostgres(ctx, dsn)
}

// OpenReadOnly opens an existing SQLite file without creating or migrating it.
// Maintenance probes must not advance the schema of the running service.
func OpenReadOnly(srcPath string) (*Store, error) {
	abs, err := filepath.Abs(srcPath)
	if err != nil {
		return nil, fmt.Errorf("store: resolve database path: %w", err)
	}
	// The modernc.org/sqlite driver only honors SQLite URI parameters such
	// as mode=ro for file: URIs; a plain "path?mode=ro" would silently open
	// read-write. Build a percent-encoded file:/// URI that works on both
	// POSIX and Windows paths.
	segments := strings.Split(strings.TrimPrefix(filepath.ToSlash(abs), "/"), "/")
	for i, s := range segments {
		segments[i] = url.PathEscape(s)
	}
	dsn := "file:///" + strings.Join(segments, "/") + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open database read-only: %w", err)
	}

	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping database: %w", err)
	}
	return &Store{db: db}, nil
}

// LatestSchemaVersion reports the newest migration in this build.
func LatestSchemaVersion() (int, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return 0, err
	}
	latest := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		n, err := strconv.Atoi(strings.SplitN(entry.Name(), "_", 2)[0])
		if err != nil {
			return 0, err
		}
		latest = max(latest, n)
	}
	return latest, nil
}

// openSQLite opens (or creates) the SQLite database at path and applies all
// pending migrations in order.
func openSQLite(path string) (*Store, error) {
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(off)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// SQLite only supports one writer; a single connection also makes
	// read-modify-write sequences safe without extra locking.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// openPostgres opens a PostgreSQL database. Placeholder and a few SQLite
// spellings are rewritten by the driver selected here.
func openPostgres(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open(pgDialectDriverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	return s.db.Close()
}

// DB exposes the underlying database handle for packages that implement
// their own storage operations on top of the shared schema (e.g. audit).
// The handle is limited to a single connection; callers must not change
// its concurrency settings.
func (s *Store) DB() *sql.DB {
	return s.db
}

// migrate applies every embedded migration whose version is newer than the
// recorded schema version. Each migration runs in its own transaction.
func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)`); err != nil {
		return fmt.Errorf("store: bootstrap schema_version: %w", err)
	}
	var current int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&current); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("store: read migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("store: bad migration name %q: %w", name, err)
		}
		if version <= current {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("store: read migration %s: %w", name, err)
		}
		if err := s.applyMigration(version, string(body)); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration executes one migration script and records its version
// atomically.
func (s *Store) applyMigration(version int, body string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin migration %d: %w", version, err)
	}
	defer tx.Rollback()
	if _, postgres := s.db.Driver().(pgDialectDriver); postgres {
		switch version {
		case 45:
			body += postgresMigration45
		case 47:
			body += postgresMigration47
		case 48:
			body += postgresMigration48
		case 49:
			body += postgresMigration49
		}
	}
	if _, err := tx.Exec(body); err != nil {
		return fmt.Errorf("store: apply migration %d: %w", version, err)
	}
	if _, err := tx.Exec(`INSERT INTO schema_version (version) VALUES (?)`, version); err != nil {
		return fmt.Errorf("store: record migration %d: %w", version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit migration %d: %w", version, err)
	}
	return nil
}

// nullMS converts an optional time to a Unix-millisecond value suitable for
// a nullable INTEGER column (nil becomes SQL NULL).
func nullMS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMilli()
}

// timeFromNull converts a nullable Unix-millisecond column back to a time.
func timeFromNull(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64)
	return &t
}

// boolToInt maps a bool to the INTEGER representation used by SQLite.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// checkUpdated wraps an UPDATE result, returning ErrNotFound when no row
// matched the given id.
func checkUpdated(res sql.Result, err error, op, id string) error {
	if err != nil {
		return fmt.Errorf("store: %s %q: %w", op, id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: %s %q: %w", op, id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
