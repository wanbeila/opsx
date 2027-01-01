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
	"database/sql/driver"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// pgDialectDriverName is the database/sql driver selected when Open is
// given a PostgreSQL DSN. SQLite keeps the modernc driver and is not
// rewritten.
const pgDialectDriverName = "opsx-pg"

// PostgreSQL INTEGER cannot hold Unix milliseconds. Widen the columns used
// by startup, login and SSH instance backup/restore in migration 0045, including
// on existing 0044 databases. instance_backups.created_at is already BIGINT.
const postgresMigration45 = `
ALTER TABLE packages ALTER COLUMN created_at TYPE BIGINT;
ALTER TABLE secrets ALTER COLUMN created_at TYPE BIGINT;
ALTER TABLE audit_logs ALTER COLUMN timestamp TYPE BIGINT;
ALTER TABLE users ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN last_login_at TYPE BIGINT, ALTER COLUMN expires_at TYPE BIGINT;
ALTER TABLE sessions ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN last_active_at TYPE BIGINT, ALTER COLUMN expires_at TYPE BIGINT;
ALTER TABLE login_failures ALTER COLUMN last_failure_at TYPE BIGINT;
ALTER TABLE login_challenges ALTER COLUMN expires_at TYPE BIGINT;
ALTER TABLE nodes ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN cert_not_after TYPE BIGINT, ALTER COLUMN last_seen TYPE BIGINT;
ALTER TABLE node_facts ALTER COLUMN updated_at TYPE BIGINT;
ALTER TABLE node_facts_history ALTER COLUMN changed_at TYPE BIGINT;
ALTER TABLE deployments ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN updated_at TYPE BIGINT;
ALTER TABLE deployment_nodes ALTER COLUMN updated_at TYPE BIGINT;
ALTER TABLE expected_files ALTER COLUMN updated_at TYPE BIGINT;
ALTER TABLE tasks ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN updated_at TYPE BIGINT;
ALTER TABLE task_events ALTER COLUMN timestamp TYPE BIGINT;
ALTER TABLE approvals ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN expires_at TYPE BIGINT;
ALTER TABLE backup_schedules ALTER COLUMN every_ms TYPE BIGINT;
`

// PostgreSQL needs 64 bits for Unix milliseconds, nanosecond clock skew
// and large artifact sizes. Identity columns supply the insertion order
// used by FactsHistory and ListScrapeTargetsByNode on SQLite.
const postgresMigration47 = `
ALTER TABLE join_tokens ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN expires_at TYPE BIGINT, ALTER COLUMN used_at TYPE BIGINT;
ALTER TABLE artifacts ALTER COLUMN created_at TYPE BIGINT, ALTER COLUMN size TYPE BIGINT;
ALTER TABLE nodes ALTER COLUMN clock_skew TYPE BIGINT;
ALTER TABLE node_denylist ALTER COLUMN created_at TYPE BIGINT;
ALTER TABLE node_facts_history ADD COLUMN rowid BIGINT GENERATED ALWAYS AS IDENTITY;
ALTER TABLE scrape_targets ADD COLUMN rowid BIGINT GENERATED ALWAYS AS IDENTITY;
`

const postgresMigration48 = `
ALTER TABLE pending_deliveries ALTER COLUMN created_at TYPE BIGINT;
`

const postgresMigration49 = `
ALTER TABLE alert_deliveries ALTER COLUMN starts_at TYPE BIGINT, ALTER COLUMN next_at TYPE BIGINT, ALTER COLUMN succeeded_at TYPE BIGINT, ALTER COLUMN updated_at TYPE BIGINT;
`

func init() {
	sql.Register(pgDialectDriverName, pgDialectDriver{})
}

// pgDialectDriver opens PostgreSQL connections that speak the SQLite
// placeholder dialect used by the rest of the store.
type pgDialectDriver struct{}

func (pgDialectDriver) Open(name string) (driver.Conn, error) {
	connector, err := pgDialectDriver{}.OpenConnector(name)
	if err != nil {
		return nil, err
	}
	return connector.Connect(context.Background())
}

func (pgDialectDriver) OpenConnector(name string) (driver.Connector, error) {
	return &pgConnector{dsn: name}, nil
}

type pgConnector struct {
	dsn string
}

func (c *pgConnector) Driver() driver.Driver { return pgDialectDriver{} }

func (c *pgConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := pgx.Connect(ctx, c.dsn)
	if err != nil {
		return nil, err
	}
	return &pgConn{conn: conn}, nil
}

// pgConn rewrites SQL before the underlying pgx connection sees it.
// An open transaction is tracked here because pgx requires the Tx handle
// for statements that belong to it.
type pgConn struct {
	conn *pgx.Conn
	tx   pgx.Tx
}

func (c *pgConn) Prepare(query string) (driver.Stmt, error) {
	return &pgStmt{conn: c, query: rewritePostgres(query)}, nil
}

func (c *pgConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return c.Prepare(query)
}

func (c *pgConn) Close() error {
	return c.conn.Close(context.Background())
}

func (c *pgConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *pgConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if c.tx != nil {
		return nil, fmt.Errorf("store: postgres transaction already open")
	}
	tx, err := c.conn.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &pgTx{conn: c, ctx: ctx}, nil
}

func (c *pgConn) Ping(ctx context.Context) error { return c.conn.Ping(ctx) }

func (c *pgConn) CheckNamedValue(*driver.NamedValue) error { return driver.ErrSkip }

func (c *pgConn) ResetSession(context.Context) error {
	if c.tx != nil || c.conn.IsClosed() {
		return driver.ErrBadConn
	}
	return nil
}

func (c *pgConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	parts := sqlStatements(query)
	if len(parts) == 0 {
		return driver.RowsAffected(0), nil
	}
	if len(parts) == 1 {
		return c.execSQL(ctx, rewritePostgres(parts[0]), args)
	}
	var res driver.Result = driver.RowsAffected(0)
	for _, part := range parts {
		var err error
		res, err = c.execSQL(ctx, rewritePostgres(part), nil)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

func (c *pgConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	parts := sqlStatements(query)
	if len(parts) == 0 {
		return c.querySQL(ctx, rewritePostgres(query), args)
	}
	if len(parts) == 1 {
		return c.querySQL(ctx, rewritePostgres(parts[0]), args)
	}
	for _, part := range parts[:len(parts)-1] {
		if _, err := c.execSQL(ctx, rewritePostgres(part), nil); err != nil {
			return nil, err
		}
	}
	return c.querySQL(ctx, rewritePostgres(parts[len(parts)-1]), args)
}

func (c *pgConn) execSQL(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	var tag interface{ RowsAffected() int64 }
	var err error
	bound := namedArgs(args)
	if c.tx != nil {
		tag, err = c.tx.Exec(ctx, query, bound...)
	} else {
		tag, err = c.conn.Exec(ctx, query, bound...)
	}
	if err != nil {
		return nil, err
	}
	return driver.RowsAffected(tag.RowsAffected()), nil
}

func (c *pgConn) querySQL(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	bound := namedArgs(args)
	var rows pgx.Rows
	var err error
	if c.tx != nil {
		rows, err = c.tx.Query(ctx, query, bound...)
	} else {
		rows, err = c.conn.Query(ctx, query, bound...)
	}
	if err != nil {
		return nil, err
	}
	return &pgRows{rows: rows}, nil
}

func namedArgs(args []driver.NamedValue) []any {
	if len(args) == 0 {
		return nil
	}
	out := make([]any, len(args))
	for _, arg := range args {
		idx := arg.Ordinal - 1
		if idx < 0 || idx >= len(out) {
			continue
		}
		out[idx] = arg.Value
	}
	return out
}

type pgTx struct {
	conn *pgConn
	ctx  context.Context
}

func (t *pgTx) Commit() error {
	if t.conn.tx == nil {
		return nil
	}
	err := t.conn.tx.Commit(t.ctx)
	if err == nil {
		t.conn.tx = nil
	}
	return err
}

func (t *pgTx) Rollback() error {
	if t.conn.tx == nil {
		return nil
	}
	err := t.conn.tx.Rollback(t.ctx)
	t.conn.tx = nil
	return err
}

type pgStmt struct {
	conn  *pgConn
	query string
}

func (s *pgStmt) Close() error  { return nil }
func (s *pgStmt) NumInput() int { return -1 }

func (s *pgStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.conn.execSQL(context.Background(), s.query, valuesToNamed(args))
}

func (s *pgStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.conn.querySQL(context.Background(), s.query, valuesToNamed(args))
}

func valuesToNamed(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, arg := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: arg}
	}
	return out
}

type pgRows struct {
	rows pgx.Rows
}

func (r *pgRows) Columns() []string {
	fields := r.rows.FieldDescriptions()
	cols := make([]string, len(fields))
	for i, field := range fields {
		cols[i] = field.Name
	}
	return cols
}

func (r *pgRows) Close() error {
	r.rows.Close()
	return r.rows.Err()
}

func (r *pgRows) Next(dest []driver.Value) error {
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	vals, err := r.rows.Values()
	if err != nil {
		return err
	}
	for i, val := range vals {
		if i < len(dest) {
			dest[i] = driverValue(val)
		}
	}
	return nil
}

func driverValue(val any) driver.Value {
	switch v := val.(type) {
	case nil:
		return nil
	case int:
		return int64(v)
	case int8:
		return int64(v)
	case int16:
		return int64(v)
	case int32:
		return int64(v)
	case int64:
		return v
	case uint:
		return int64(v)
	case uint8:
		return int64(v)
	case uint16:
		return int64(v)
	case uint32:
		return int64(v)
	case uint64:
		return int64(v)
	case float32:
		return float64(v)
	case float64:
		return v
	case bool:
		return v
	case string:
		return v
	case []byte:
		return v
	default:
		return fmt.Sprint(v)
	}
}

var (
	blobDefault  = regexp.MustCompile(`BLOB NOT NULL DEFAULT '\{\}'`)
	blobWord     = regexp.MustCompile(`\bBLOB\b`)
	hexBlob      = regexp.MustCompile(`X'([0-9A-Fa-f]*)'`)
	insertIgnore = regexp.MustCompile(`(?i)INSERT\s+OR\s+IGNORE`)
)

// rewritePostgres turns one SQLite statement into PostgreSQL: placeholders,
// blob literals, and the few type spellings migrations use.
func rewritePostgres(stmt string) string {
	stmt = hexBlob.ReplaceAllStringFunc(stmt, func(m string) string {
		hex := hexBlob.FindStringSubmatch(m)[1]
		if hex == "" {
			return `''::bytea`
		}
		return `'\x` + hex + `'::bytea`
	})
	stmt = blobDefault.ReplaceAllString(stmt, `BYTEA NOT NULL DEFAULT '\x7b7d'::bytea`)
	stmt = blobWord.ReplaceAllString(stmt, "BYTEA")
	stmt = strings.ReplaceAll(stmt, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY")
	if insertIgnore.MatchString(stmt) {
		stmt = insertIgnore.ReplaceAllString(stmt, "INSERT")
		stmt = strings.TrimRight(stmt, " \t\r\n") + " ON CONFLICT DO NOTHING"
	}
	return rewritePlaceholders(stmt)
}

// rewritePlaceholders replaces ? binders with $1, $2, ... outside of
// strings and comments.
func rewritePlaceholders(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 8)
	n := 0
	inSingle, inDouble, inLine, inBlock := false, false, false, false
	for i := 0; i < len(query); i++ {
		c := query[i]
		if inLine {
			b.WriteByte(c)
			if c == '\n' {
				inLine = false
			}
			continue
		}
		if inBlock {
			b.WriteByte(c)
			if c == '*' && i+1 < len(query) && query[i+1] == '/' {
				b.WriteByte(query[i+1])
				i++
				inBlock = false
			}
			continue
		}
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				if i+1 < len(query) && query[i+1] == '\'' {
					b.WriteByte(query[i+1])
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '"' {
				if i+1 < len(query) && query[i+1] == '"' {
					b.WriteByte(query[i+1])
					i++
					continue
				}
				inDouble = false
			}
			continue
		}
		if c == '-' && i+1 < len(query) && query[i+1] == '-' {
			b.WriteByte(c)
			b.WriteByte(query[i+1])
			i++
			inLine = true
			continue
		}
		if c == '/' && i+1 < len(query) && query[i+1] == '*' {
			b.WriteByte(c)
			b.WriteByte(query[i+1])
			i++
			inBlock = true
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inDouble = true
			b.WriteByte(c)
			continue
		}
		if c == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(itoa(n))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [4]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// sqlStatements splits a script on semicolons that are not inside strings
// or comments, dropping comment-only chunks.
func sqlStatements(script string) []string {
	var parts []string
	var b strings.Builder
	inSingle, inDouble, inLine, inBlock := false, false, false, false
	flush := func() {
		part := b.String()
		b.Reset()
		if strings.TrimSpace(stripSQLComments(part)) != "" {
			parts = append(parts, part)
		}
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		if inLine {
			b.WriteByte(c)
			if c == '\n' {
				inLine = false
			}
			continue
		}
		if inBlock {
			b.WriteByte(c)
			if c == '*' && i+1 < len(script) && script[i+1] == '/' {
				b.WriteByte(script[i+1])
				i++
				inBlock = false
			}
			continue
		}
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				if i+1 < len(script) && script[i+1] == '\'' {
					b.WriteByte(script[i+1])
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '"' {
				if i+1 < len(script) && script[i+1] == '"' {
					b.WriteByte(script[i+1])
					i++
					continue
				}
				inDouble = false
			}
			continue
		}
		if c == '-' && i+1 < len(script) && script[i+1] == '-' {
			b.WriteByte(c)
			b.WriteByte(script[i+1])
			i++
			inLine = true
			continue
		}
		if c == '/' && i+1 < len(script) && script[i+1] == '*' {
			b.WriteByte(c)
			b.WriteByte(script[i+1])
			i++
			inBlock = true
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inDouble = true
			b.WriteByte(c)
			continue
		}
		if c == ';' {
			flush()
			continue
		}
		b.WriteByte(c)
	}
	flush()
	return parts
}

func stripSQLComments(stmt string) string {
	var b strings.Builder
	inSingle, inDouble, inLine, inBlock := false, false, false, false
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		if inLine {
			if c == '\n' {
				inLine = false
				b.WriteByte(c)
			}
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(stmt) && stmt[i+1] == '/' {
				i++
				inBlock = false
			}
			continue
		}
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				if i+1 < len(stmt) && stmt[i+1] == '\'' {
					b.WriteByte(stmt[i+1])
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '"' {
				if i+1 < len(stmt) && stmt[i+1] == '"' {
					b.WriteByte(stmt[i+1])
					i++
					continue
				}
				inDouble = false
			}
			continue
		}
		if c == '-' && i+1 < len(stmt) && stmt[i+1] == '-' {
			i++
			inLine = true
			continue
		}
		if c == '/' && i+1 < len(stmt) && stmt[i+1] == '*' {
			i++
			inBlock = true
			continue
		}
		if c == '\'' {
			inSingle = true
			b.WriteByte(c)
			continue
		}
		if c == '"' {
			inDouble = true
			b.WriteByte(c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
