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
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// columnInfo describes one column as reported by PRAGMA table_info.
type columnInfo struct {
	typ     string
	notNull bool
	dflt    sql.NullString
	pk      int
}

// requireTable fails the test unless the named table exists.
func requireTable(t *testing.T, s *Store, name string) {
	t.Helper()
	var n int
	require.NoError(t, s.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n))
	require.Equal(t, 1, n, "table %s must exist", name)
}

// requireIndex fails the test unless the named index exists.
func requireIndex(t *testing.T, s *Store, name string) {
	t.Helper()
	var n int
	require.NoError(t, s.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&n))
	require.Equal(t, 1, n, "index %s must exist", name)
}

// tableColumns returns the columns of a table keyed by column name.
func tableColumns(t *testing.T, s *Store, table string) map[string]columnInfo {
	t.Helper()
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	require.NoError(t, err)
	defer rows.Close()
	cols := make(map[string]columnInfo)
	for rows.Next() {
		var cid int
		var name string
		var c columnInfo
		require.NoError(t, rows.Scan(&cid, &name, &c.typ, &c.notNull, &c.dflt, &c.pk))
		cols[name] = c
	}
	require.NoError(t, rows.Err())
	return cols
}

func TestMigrationsCreateAuditTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "audit_logs")

	cols := tableColumns(t, s, "audit_logs")
	for _, name := range []string{
		"id", "timestamp", "actor", "source_ip", "action",
		"target_type", "target_id", "params", "result", "prev_hash", "hash",
	} {
		require.Contains(t, cols, name, "audit_logs must have column %s", name)
	}
	require.Equal(t, 1, cols["id"].pk, "id must be the primary key")
	require.Equal(t, "INTEGER", cols["timestamp"].typ, "timestamp must store Unix milliseconds")
	for _, name := range []string{"timestamp", "actor", "action", "result", "hash"} {
		require.True(t, cols[name].notNull, "audit_logs.%s must be NOT NULL", name)
	}
	require.Equal(t, "BLOB", cols["prev_hash"].typ)
	require.Equal(t, "BLOB", cols["hash"].typ)

	requireIndex(t, s, "idx_audit_timestamp")
}

func TestMigrationsCreateUsersTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "users")

	cols := tableColumns(t, s, "users")
	for _, name := range []string{"username", "password_hash", "role", "created_at", "last_login_at"} {
		require.Contains(t, cols, name, "users must have column %s", name)
	}
	require.Equal(t, 1, cols["username"].pk, "username must be the primary key")
	require.Equal(t, "BLOB", cols["password_hash"].typ)
	require.True(t, cols["password_hash"].notNull)
	require.True(t, cols["role"].notNull)
	require.True(t, cols["created_at"].notNull)
	require.False(t, cols["last_login_at"].notNull, "last_login_at must be nullable until first login")

	// role defaults to 'admin' when omitted on insert.
	_, err := s.db.Exec(
		`INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)`,
		"alice", []byte("argon2id-hash"), int64(1_700_000_000_000))
	require.NoError(t, err)
	var role string
	require.NoError(t, s.db.QueryRow(`SELECT role FROM users WHERE username = ?`, "alice").Scan(&role))
	require.Equal(t, "admin", role)
}

func TestMigrationsCreateSessionsTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "sessions")

	cols := tableColumns(t, s, "sessions")
	for _, name := range []string{"id", "username", "created_at", "last_active_at", "expires_at"} {
		require.Contains(t, cols, name, "sessions must have column %s", name)
	}
	require.Equal(t, 1, cols["id"].pk, "id must be the primary key")
	require.Equal(t, "TEXT", cols["id"].typ, "id must be the hex encoding of random bytes")
	for _, name := range []string{"username", "created_at", "last_active_at", "expires_at"} {
		require.True(t, cols[name].notNull, "sessions.%s must be NOT NULL", name)
	}

	requireIndex(t, s, "idx_sessions_expires")
}

func TestMigrationsCreateLoginFailuresTable(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "login_failures")

	cols := tableColumns(t, s, "login_failures")
	for _, name := range []string{"username", "failure_count", "last_failure_at"} {
		require.Contains(t, cols, name, "login_failures must have column %s", name)
	}
	require.Equal(t, 1, cols["username"].pk, "username must be the primary key")
	require.Equal(t, "INTEGER", cols["failure_count"].typ)
	require.True(t, cols["failure_count"].notNull)
	require.Equal(t, "INTEGER", cols["last_failure_at"].typ, "last_failure_at must store Unix milliseconds")
	require.True(t, cols["last_failure_at"].notNull)
}

func TestMigrationsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	s1, err := Open(context.Background(), path, "")
	require.NoError(t, err)
	var v1 int
	require.NoError(t, s1.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v1))
	require.GreaterOrEqual(t, v1, 6, "all migrations through 0006 must be applied")
	require.NoError(t, s1.Close())

	// Opening the same path a second time must not error or re-apply.
	s2, err := Open(context.Background(), path, "")
	require.NoError(t, err)
	defer s2.Close()
	var v2 int
	require.NoError(t, s2.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v2))
	require.Equal(t, v1, v2, "reopening must not re-apply migrations")

	// The new tables must exist and be usable after the second open.
	for _, table := range []string{"audit_logs", "users", "sessions", "login_failures"} {
		requireTable(t, s2, table)
		var n int
		require.NoError(t, s2.db.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&n))
		require.Equal(t, 0, n)
	}
}

func storeBeforeMigration(t *testing.T, path, before string) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec("CREATE TABLE schema_version (version INTEGER PRIMARY KEY)")
	require.NoError(t, err)
	s := &Store{db: db}
	entries, err := migrationFS.ReadDir("migrations")
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.Name() >= before {
			break
		}
		version, err := strconv.Atoi(entry.Name()[:4])
		require.NoError(t, err)
		body, err := migrationFS.ReadFile("migrations/" + entry.Name())
		require.NoError(t, err)
		require.NoError(t, s.applyMigration(version, string(body)))
	}
	return s
}

func TestLegacyMetadataMigration(t *testing.T) {
	s := storeBeforeMigration(t, filepath.Join(t.TempDir(), "legacy.db"), "0039")
	db := s.db
	_, err := db.Exec(`
		INSERT INTO tasks(id,node_id,instance,status,created_at,updated_at)
			VALUES ('old-task','n','pg','succeeded',123,123);
		INSERT INTO backup_schedules(id, deployment, every_ms, keep, dest_kind, dest_path)
			VALUES ('s1', 'new-deployment', 60000, 1, 'local', '/new');
		INSERT INTO instance_backups(id, schedule_id, path, sha256, created_at)
			VALUES ('b1', 's1', '/old/pg.dump', 'abc', 123)`)
	require.NoError(t, err)
	require.NoError(t, s.migrate())
	var kind, path, deployment, node, pkg, database, dest, identity string
	var size int64
	require.NoError(t, db.QueryRow(`SELECT deployment_id FROM tasks WHERE id='old-task'`).Scan(&deployment))
	require.Empty(t, deployment)
	require.NoError(t, db.QueryRow(`SELECT kind, path, deployment_id, node_id, package_id, database_name, dest_kind, size_bytes, source_identity
		FROM instance_backups WHERE id='b1'`).Scan(&kind, &path, &deployment, &node, &pkg, &database, &dest, &size, &identity))
	require.Equal(t, "metadata", kind)
	require.Equal(t, "/old/pg.dump", path)
	require.Empty(t, deployment+node+pkg+database+dest+identity)
	require.Zero(t, size)
	require.NoError(t, db.QueryRow(`SELECT deployment_id, node_id, package_id, database_name, source_identity FROM backup_schedules WHERE id='s1'`).
		Scan(&deployment, &node, &pkg, &database, &identity))
	require.Empty(t, deployment+node+pkg+database+identity)
}

func TestMySQLBackupMigration(t *testing.T) {
	testBackupMigration(t, "0042")
}

func TestRedisBackupMigration(t *testing.T) {
	testBackupMigration(t, "0043")
}

func TestAppBackupMigration(t *testing.T) {
	testBackupMigration(t, "0044")
}

func TestBackupStorageMigration(t *testing.T) {
	testBackupMigration(t, "0045")
}

func testBackupMigration(t *testing.T, before string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "opsx.db")
	old := storeBeforeMigration(t, path, before)
	const columns = `id, schedule_id, path, sha256, created_at, kind, deployment_id, node_id,
		package_id, database_name, dest_kind, size_bytes, source_identity`
	const insert = "INSERT INTO instance_backups (" + columns + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
	records := [][]any{
		{"legacy", "s", "/old/metadata", "abc", int64(1700000000123), "metadata", "", "", "", "", "", int64(0), ""},
		{"pg", "s", "/old/pg.dump", "def", int64(1700000000456), "postgres_custom", "d", "n", "pg16", "app", "local", int64(5000000000), "original"},
		{"mysql", "s", "/old/mysql.sql", "ghi", int64(1700000000789), "mysql_sql", "d2", "n2", "mysql8", "shop", "local", int64(5000000000), "identity"},
		{"redis", "s", "/new/redis.rdb", "jkl", int64(1700000000999), "redis_rdb", "d3", "n3", "redis7", "all", "local", int64(5000000000), "redis-identity"},
		{"app", "s", "/new/site.tar", "mno", int64(1700000001111), "app_tar", "d4", "n4", "nginx-1.27.3-1", "nginx_bind", "local", int64(10240), "site-identity"},
	}
	switch before {
	case "0042":
		records = records[:3]
	case "0043":
		records = records[:4]
	case "0045":
		records = append(records, []any{"new", "s", "/new/metadata", "pqr", int64(1700000002222), "metadata", "", "", "", "", "", int64(0), ""})
	}
	previous := records[:len(records)-1]
	for _, row := range previous {
		_, err := old.db.Exec(insert, row...)
		require.NoError(t, err)
	}
	require.NoError(t, old.Close())
	ro, err := OpenReadOnly(path)
	require.NoError(t, err)
	sealed, err := ro.HasSealedData(t.Context())
	require.NoError(t, err)
	require.False(t, sealed)
	require.NoError(t, ro.Close())

	s, err := Open(t.Context(), path, "")
	require.NoError(t, err)
	defer s.Close()
	for _, row := range previous {
		got := make([]any, len(row))
		dest := make([]any, len(row))
		for i := range got {
			dest[i] = &got[i]
		}
		require.NoError(t, s.db.QueryRow("SELECT "+columns+" FROM instance_backups WHERE id=?", row[0]).Scan(dest...))
		require.Equal(t, row, got)
	}
	_, err = s.db.Exec(insert, records[len(records)-1]...)
	require.NoError(t, err)
	_, err = s.db.Exec(insert, "unknown", "s", "/new/unknown", "jkl", 123, "unknown", "d", "n", "pkg", "db", "local", 4096, "identity")
	require.Error(t, err)
	require.NoError(t, s.Close())
	again, err := Open(t.Context(), path, "")
	require.NoError(t, err)
	defer again.Close()
	var versions, count int
	require.NoError(t, again.db.QueryRow("SELECT COUNT(*) FROM schema_version WHERE version=?", before).Scan(&versions))
	require.Equal(t, 1, versions)
	require.NoError(t, again.db.QueryRow("SELECT COUNT(*) FROM instance_backups").Scan(&count))
	require.Equal(t, len(records), count)
	require.NoError(t, again.db.QueryRow(`SELECT COUNT(*) FROM instance_backups
		WHERE storage_format='plain_v0' AND stored_sha256='' AND stored_bytes=0 AND wrapped_keyset=''`).Scan(&count))
	require.Equal(t, len(records), count)
	sealed, err = again.HasSealedData(t.Context())
	require.NoError(t, err)
	require.False(t, sealed)
}
