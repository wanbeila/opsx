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

// Package ha decides which control-plane process is the leader.
// The decision is one row in external PostgreSQL. A process that does
// not hold the lease stays a standby: it answers health checks and
// refuses writes and agent connections.
package ha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/suaniao-tech/opsx/internal/fsutil"
	"github.com/suaniao-tech/opsx/internal/wire"
)

const (
	// LeaseTTL is how long a lease stays valid after Acquire.
	// A later Acquire at exactly this age may take the row.
	LeaseTTL = 15 * time.Second
	// LeaseRefresh is how often a running control plane renews the lease.
	// Callers inject the clock into Acquire; this duration is not slept in tests.
	LeaseRefresh = 5 * time.Second

	needsPostgres  = "主备需要外部 PostgreSQL"
	standbyMessage = "控制面处于备机"

	createLeaseTable = `
CREATE TABLE IF NOT EXISTS control_plane_lease (
    singleton INTEGER PRIMARY KEY,
    holder TEXT NOT NULL,
    expires_at BIGINT NOT NULL
)`

	// claimLease writes this instance's id only when the row is missing,
	// expires_at is due (less than or equal to now), or the holder is
	// already this instance. A failed conflict update returns no row.
	claimLease = `
INSERT INTO control_plane_lease (singleton, holder, expires_at)
VALUES (1, $1, $2)
ON CONFLICT (singleton) DO UPDATE
SET holder = EXCLUDED.holder,
    expires_at = EXCLUDED.expires_at
WHERE control_plane_lease.expires_at <= $3
   OR control_plane_lease.holder = EXCLUDED.holder
RETURNING holder`
)

// RequireExternal reports whether standby mode has an external PostgreSQL
// metadata DSN. An empty or non-PostgreSQL DSN with standby set returns
// 主备需要外部 PostgreSQL so the process can stop before it listens.
func RequireExternal(dsn string, standby bool) error {
	if !standby || postgresDSN(dsn) {
		return nil
	}
	return errors.New(needsPostgres)
}

func postgresDSN(dsn string) bool {
	dsn = strings.ToLower(strings.TrimSpace(dsn))
	return strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
}

// OpenPostgres opens the lease database. The DSN must be a PostgreSQL URL.
func OpenPostgres(dsn string) (*sql.DB, error) {
	if err := RequireExternal(dsn, true); err != nil {
		return nil, err
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("ha: open lease db: %w", err)
	}
	return db, nil
}

// InstanceID reads or creates the stable id of this control-plane process.
func InstanceID(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("ha: data dir is required")
	}
	path := filepath.Join(dir, "ha-instance-id")
	b, err := os.ReadFile(path)
	if err == nil {
		id := strings.TrimSpace(string(b))
		if id != "" {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	id := uuid.NewString()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := fsutil.WriteFileAtomic(path, []byte(id+"\n"), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

// Acquire tries to hold the single lease row until now+LeaseTTL.
// leader is false when another live holder owns the row. An error means
// the caller must stay a standby rather than assume it is the leader.
func Acquire(ctx context.Context, db *sql.DB, id string, now time.Time) (leader bool, err error) {
	if db == nil {
		return false, errors.New("ha: lease db is required")
	}
	if id == "" {
		return false, errors.New("ha: instance id is required")
	}
	if _, err := db.ExecContext(ctx, createLeaseTable); err != nil {
		return false, err
	}
	expires := now.Add(LeaseTTL).UnixNano()
	rows, err := db.QueryContext(ctx, claimLease, id, expires, now.UnixNano())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	var holder string
	if err := rows.Scan(&holder); err != nil {
		return false, err
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return holder == id, nil
}

// Guard rejects data-changing requests and agent connections while
// leader reports false. GET /health still reaches next.
func Guard(leader func() bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if leader != nil && leader() {
			next.ServeHTTP(w, r)
			return
		}
		if allowStandby(r) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, standbyMessage, http.StatusServiceUnavailable)
	})
}

func allowStandby(r *http.Request) bool {
	if r.URL.Path == "/health" || r.URL.Path == "/healthz" {
		return true
	}
	if r.URL.Path == wire.WSPath {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}
