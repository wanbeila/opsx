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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// TestDefaultStoreIsSQLite checks that an empty DSN still opens the SQLite
// file: a setting written through Open is readable from that same file.
func TestDefaultStoreIsSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "opsx.db")

	s, err := Open(ctx, path, "")
	require.NoError(t, err)
	require.NoError(t, s.PutSetting(ctx, "site", "alpha"))
	require.NoError(t, s.Close())

	header, err := os.ReadFile(path)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(header), 16)
	require.Equal(t, "SQLite format 3\x00", string(header[:16]))

	again, err := Open(ctx, path, "")
	require.NoError(t, err)
	defer again.Close()
	got, err := again.GetSetting(ctx, "site")
	require.NoError(t, err)
	require.Equal(t, "alpha", got)
}

// TestRejectsNonPostgresDSN refuses a non-PostgreSQL DSN without opening it.
func TestRejectsNonPostgresDSN(t *testing.T) {
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "mysql://localhost/x")
	require.Nil(t, s)
	require.EqualError(t, err, "元数据存储只接受 PostgreSQL")
}

// TestPostgresRoundTrip checks settings, package imports and backup records
// on a migrated PostgreSQL database. It skips when
// OPSX_TEST_POSTGRES is empty so the default run does not need a server.
func TestPostgresRoundTrip(t *testing.T) {
	dsn := os.Getenv("OPSX_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("OPSX_TEST_POSTGRES is empty")
	}
	ctx := context.Background()
	s, err := Open(ctx, "", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	require.NoError(t, s.PutSetting(ctx, "site", "pg"))
	got, err := s.GetSetting(ctx, "site")
	require.NoError(t, err)
	require.Equal(t, "pg", got)

	var settings int
	require.NoError(t, s.db.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&settings))
	require.GreaterOrEqual(t, settings, 1)

	var versions int
	require.NoError(t, s.db.QueryRow(`SELECT COUNT(*) FROM schema_version`).Scan(&versions))
	require.Greater(t, versions, 0)
	t.Run("LifecycleConcurrentUninstall", func(t *testing.T) { testLifecycleConcurrentUninstall(t, s) })

	name := "sample-" + uuid.NewString()
	pkg := testPackage(name+"-1.0.0-1", name, "1.0.0", 1, nil)
	require.NoError(t, s.PutPackage(ctx, pkg))
	t.Cleanup(func() { require.NoError(t, s.DeletePackage(ctx, pkg.ID)) })
	pkg.Manifest = []byte("updated manifest")
	pkg.Lock = []byte("artifacts: {}\n")
	pkg.Templates = []byte(`{"templates/sample":"updated"}`)
	require.NoError(t, s.PutPackage(ctx, pkg))
	savedPkg, err := s.GetPackage(ctx, pkg.ID)
	require.NoError(t, err)
	require.Equal(t, pkg, savedPkg)

	now := time.Now().Truncate(time.Millisecond)
	session := LoginSession{
		ID: uuid.NewString(), Username: name, Purpose: "full",
		CreatedAt: now, LastActiveAt: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	require.NoError(t, s.CreateLoginSession(ctx, session))
	t.Cleanup(func() { require.NoError(t, s.DeleteLoginSession(ctx, session.ID)) })
	savedSession, err := s.GetLoginSession(ctx, session.ID)
	require.NoError(t, err)
	require.Equal(t, session, savedSession)

	const ms = int64(1700000000123)
	for _, kind := range []string{"metadata", "postgres_custom", "mysql_sql", "redis_rdb", "app_tar"} {
		id := uuid.NewString()
		_, err := s.db.ExecContext(ctx, `INSERT INTO instance_backups (id,schedule_id,path,sha256,created_at,kind,size_bytes)
			VALUES (?, 'round-trip', 'sample', 'abc', ?, ?, ?)`, id, ms, kind, int64(5000000000))
		require.NoError(t, err)
		t.Cleanup(func() {
			result, err := s.db.ExecContext(ctx, "DELETE FROM instance_backups WHERE id=?", id)
			require.NoError(t, err)
			n, err := result.RowsAffected()
			require.NoError(t, err)
			require.Equal(t, int64(1), n)
		})
		var saved string
		var created, size int64
		require.NoError(t, s.db.QueryRowContext(ctx,
			"SELECT kind, created_at, size_bytes FROM instance_backups WHERE id=?", id).Scan(&saved, &created, &size))
		require.Equal(t, kind, saved)
		require.Equal(t, ms, created)
		require.Equal(t, int64(5000000000), size)
		var format, digest, wrapped string
		var stored int64
		const storage = "SELECT storage_format, stored_sha256, stored_bytes, wrapped_keyset FROM instance_backups WHERE id=?"
		require.NoError(t, s.db.QueryRowContext(ctx, storage, id).Scan(&format, &digest, &stored, &wrapped))
		require.Equal(t, "plain_v0", format)
		require.Empty(t, digest+wrapped)
		require.Zero(t, stored)
		if kind != "metadata" {
			_, err = s.db.ExecContext(ctx, `UPDATE instance_backups SET storage_format='sealed_v1',
				stored_sha256='def', stored_bytes=5000000080, wrapped_keyset='wrapped' WHERE id=?`, id)
			require.NoError(t, err)
			require.NoError(t, s.db.QueryRowContext(ctx, storage, id).Scan(&format, &digest, &stored, &wrapped))
			require.Equal(t, "sealed_v1", format)
			require.Equal(t, "def", digest)
			require.Equal(t, int64(5000000080), stored)
			require.Equal(t, "wrapped", wrapped)
			sealed, err := s.HasSealedData(ctx)
			require.NoError(t, err)
			require.True(t, sealed)
		}
		t.Logf("verified backup kind %s", kind)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO instance_backups (id,schedule_id,path,sha256,created_at,kind)
		VALUES (?, 'round-trip', 'sample', 'abc', ?, 'unknown')`, uuid.NewString(), ms)
	require.Error(t, err)
}

func TestRewritePostgresSnippets(t *testing.T) {
	require.Equal(t, "INSERT INTO schema_version (version) VALUES ($1)",
		rewritePostgres("INSERT INTO schema_version (version) VALUES (?)"))
	require.Equal(t, "id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY",
		rewritePostgres("id INTEGER PRIMARY KEY AUTOINCREMENT"))
	require.Equal(t, "totp_pending BYTEA NOT NULL DEFAULT ''::bytea",
		rewritePostgres("totp_pending BLOB NOT NULL DEFAULT X''"))
	require.Equal(t, "templates BYTEA NOT NULL DEFAULT '\\x7b7d'::bytea",
		rewritePostgres("templates BLOB NOT NULL DEFAULT '{}'"))
	require.Equal(t, "INSERT INTO task_events (task_id) VALUES ($1) ON CONFLICT DO NOTHING",
		rewritePostgres("INSERT OR IGNORE INTO task_events (task_id) VALUES (?)"))
	parts := sqlStatements("-- header\nCREATE TABLE a (id INTEGER);\nCREATE TABLE b (name TEXT);\n")
	require.Len(t, parts, 2)
}
