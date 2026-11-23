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

package ha

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStandbyRejectsSQLite(t *testing.T) {
	err := RequireExternal("", true)
	require.EqualError(t, err, "主备需要外部 PostgreSQL")
	err = RequireExternal("mysql://localhost/opsx", true)
	require.EqualError(t, err, "主备需要外部 PostgreSQL")
	require.NoError(t, RequireExternal("postgres://localhost/opsx", true))
	require.NoError(t, RequireExternal("postgresql://localhost/opsx", true))
	require.NoError(t, RequireExternal("", false))
}

func TestStandbyRejectsWrites(t *testing.T) {
	db := openLeaseStandIn(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)

	leader, err := Acquire(ctx, db, "primary", now)
	require.NoError(t, err)
	require.True(t, leader)

	leader, err = Acquire(ctx, db, "secondary", now)
	require.NoError(t, err)
	require.False(t, leader)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "written")
	})
	h := Guard(func() bool { return leader }, next)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(`{"settings":{"site_name":"x"}}`))
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Body.String(), "控制面处于备机")
	require.NotContains(t, rec.Body.String(), "written")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/agent/connect", nil)
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Body.String(), "控制面处于备机")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "written")
}

func TestLeaseMoves(t *testing.T) {
	db := openLeaseStandIn(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)

	leader, err := Acquire(ctx, db, "a", now)
	require.NoError(t, err)
	require.True(t, leader)

	// The holder may refresh its own row. That must not hand the lease away.
	leader, err = Acquire(ctx, db, "a", now)
	require.NoError(t, err)
	require.True(t, leader)

	leader, err = Acquire(ctx, db, "b", now)
	require.NoError(t, err)
	require.False(t, leader)

	later := now.Add(15 * time.Second)
	leader, err = Acquire(ctx, db, "b", later)
	require.NoError(t, err)
	require.True(t, leader)

	leader, err = Acquire(ctx, db, "a", later)
	require.NoError(t, err)
	require.False(t, leader)
}

func openLeaseStandIn(t *testing.T) *sql.DB {
	t.Helper()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	db, err := sql.Open("opsx-lease-standin", name)
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func init() {
	sql.Register("opsx-lease-standin", standDriver{})
}

// standDriver is the SQL stand-in for the lease tests. It stores the one
// lease row and applies the comparison written in the statement, so the
// tests do not need a live PostgreSQL.
type standDriver struct{}

func (standDriver) Open(name string) (driver.Conn, error) {
	v, _ := standStates.LoadOrStore(name, &leaseState{})
	return &standConn{state: v.(*leaseState)}, nil
}

var standStates sync.Map

type leaseState struct {
	mu      sync.Mutex
	has     bool
	holder  string
	expires int64
}

type standConn struct {
	state *leaseState
}

func (c *standConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("stand-in: prepare is unused")
}

func (c *standConn) Close() error { return nil }

func (c *standConn) Begin() (driver.Tx, error) {
	return nil, fmt.Errorf("stand-in: transactions are unused")
}

func (c *standConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(strings.ToUpper(query), "CREATE TABLE") {
		return standResult(0), nil
	}
	return nil, fmt.Errorf("stand-in: unexpected exec: %s", query)
}

func (c *standConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "control_plane_lease") || !strings.Contains(query, "holder") {
		return nil, fmt.Errorf("stand-in: unexpected query: %s", query)
	}
	inclusive := strings.Contains(query, "expires_at <=")
	strict := !inclusive && strings.Contains(query, "expires_at <")
	if !inclusive && !strict {
		return nil, fmt.Errorf("stand-in: lease query has no expires_at comparison: %s", query)
	}
	if len(args) < 3 {
		return nil, fmt.Errorf("stand-in: want id, expires_at, now")
	}
	id, ok := args[0].Value.(string)
	if !ok {
		return nil, fmt.Errorf("stand-in: holder id %T", args[0].Value)
	}
	expires, err := standInt64(args[1].Value)
	if err != nil {
		return nil, err
	}
	now, err := standInt64(args[2].Value)
	if err != nil {
		return nil, err
	}

	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	expired := c.state.has && c.state.expires < now
	if inclusive {
		expired = c.state.has && c.state.expires <= now
	}
	if !c.state.has || expired || c.state.holder == id {
		c.state.has = true
		c.state.holder = id
		c.state.expires = expires
		return &standRows{holder: id}, nil
	}
	return &standRows{empty: true}, nil
}

func standInt64(v any) (int64, error) {
	switch n := v.(type) {
	case int64:
		return n, nil
	case int32:
		return int64(n), nil
	default:
		return 0, fmt.Errorf("stand-in: integer arg %T", v)
	}
}

type standResult int64

func (r standResult) LastInsertId() (int64, error) { return int64(r), nil }
func (r standResult) RowsAffected() (int64, error) { return int64(r), nil }

type standRows struct {
	holder string
	empty  bool
	done   bool
}

func (r *standRows) Columns() []string { return []string{"holder"} }
func (r *standRows) Close() error      { return nil }
func (r *standRows) Next(dest []driver.Value) error {
	if r.empty || r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.holder
	return nil
}
