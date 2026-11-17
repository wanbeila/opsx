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

package tsdb

import (
	"context"
	"fmt"
	"time"

	"github.com/prometheus/common/promslog"
	"github.com/prometheus/prometheus/promql/parser"
	"github.com/prometheus/prometheus/storage"
	promtsdb "github.com/prometheus/prometheus/tsdb"
)

// ReadOnly answers PromQL queries against a TSDB directory without taking
// the directory's write lock, so it can run while the control plane is
// actively writing to the same directory (the "opsx query" CLI). Each
// query replays the current blocks and WAL into a private sandbox; the
// live storage is never modified.
//
// A ReadOnly must not be used concurrently: the underlying read-only
// database supports only one querier at a time.
type ReadOnly struct {
	db *promtsdb.DBReadOnly
}

// OpenReadOnly opens dir for read-only querying. The directory must have
// been created by a previous Open (or "opsx server" run).
func OpenReadOnly(dir string) (*ReadOnly, error) {
	db, err := promtsdb.OpenDBReadOnly(dir, "", promslog.NewNopLogger())
	if err != nil {
		return nil, fmt.Errorf("tsdb: open read-only: %w", err)
	}
	return &ReadOnly{db: db}, nil
}

// Close releases the block readers and removes the query sandbox.
func (db *ReadOnly) Close() error {
	return db.db.Close()
}

// InstantQuery evaluates the PromQL expression at ts and returns the
// result value (typically a promql.Vector).
func (db *ReadOnly) InstantQuery(ctx context.Context, query string, ts time.Time) (parser.Value, error) {
	q, err := newEngine().NewInstantQuery(ctx, db.queryable(), nil, query, ts)
	if err != nil {
		return nil, fmt.Errorf("tsdb: instant query: %w", err)
	}
	res := q.Exec(ctx)
	if res.Err != nil {
		return nil, fmt.Errorf("tsdb: instant query: %w", res.Err)
	}
	return res.Value, nil
}

// RangeQuery evaluates the PromQL expression over [start, end] at the
// given step and returns the result value (typically a promql.Matrix).
func (db *ReadOnly) RangeQuery(ctx context.Context, query string, start, end time.Time, step time.Duration) (parser.Value, error) {
	q, err := newEngine().NewRangeQuery(ctx, db.queryable(), nil, query, start, end, step)
	if err != nil {
		return nil, fmt.Errorf("tsdb: range query: %w", err)
	}
	res := q.Exec(ctx)
	if res.Err != nil {
		return nil, fmt.Errorf("tsdb: range query: %w", res.Err)
	}
	return res.Value, nil
}

// queryable adapts the read-only database to the storage.Queryable
// interface expected by the PromQL engine.
func (db *ReadOnly) queryable() storage.Queryable {
	return storage.QueryableFunc(db.db.Querier)
}
