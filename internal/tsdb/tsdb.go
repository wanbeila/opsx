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

// Package tsdb embeds a Prometheus TSDB in the opsx control plane. It
// accepts remote_write TimeSeries batches reported by agents and answers
// PromQL instant and range queries against the stored metrics. Data is
// persisted to disk and survives restarts.
package tsdb

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/prometheus/common/promslog"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/promql"
	"github.com/prometheus/prometheus/promql/parser"
	"github.com/prometheus/prometheus/storage"
	promtsdb "github.com/prometheus/prometheus/tsdb"
)

// Defaults for the embedded TSDB. The out-of-order window matches the
// agent-side offline WAL duration so batches replayed after an outage are
// still accepted.
const (
	DefaultRetention = 15 * 24 * time.Hour // 15 天
	DefaultOOOWindow = 24 * time.Hour      // 与断线缓存时长一致

	defaultQueryTimeout  = 2 * time.Minute
	defaultMaxSamples    = 10_000_000
	defaultLookbackDelta = 5 * time.Minute
)

// DB wraps the Prometheus TSDB together with a PromQL engine that queries
// it. All methods are safe for concurrent use.
type DB struct {
	storage *promtsdb.DB
	engine  *promql.Engine

	// forwardMu guards pending remote_write bodies that failed to send.
	forwardMu sync.Mutex
	pending   [][]byte
}

// Open opens (or creates) the TSDB in dir. retention is how long persisted
// data is kept; oooWindow is the out-of-order write window. Non-positive
// values select DefaultRetention and DefaultOOOWindow respectively.
func Open(dir string, retention, oooWindow time.Duration) (*DB, error) {
	if retention <= 0 {
		retention = DefaultRetention
	}
	if oooWindow <= 0 {
		oooWindow = DefaultOOOWindow
	}
	opts := promtsdb.DefaultOptions()
	opts.RetentionDuration = retention.Milliseconds()
	opts.OutOfOrderTimeWindow = oooWindow.Milliseconds()

	logger := promslog.NewNopLogger()
	storage, err := promtsdb.Open(dir, logger, nil, opts, nil)
	if err != nil {
		return nil, fmt.Errorf("tsdb: open: %w", err)
	}
	return &DB{storage: storage, engine: newEngine()}, nil
}

// newEngine builds the PromQL engine shared by the writable DB and the
// read-only query path.
func newEngine() *promql.Engine {
	return promql.NewEngine(promql.EngineOpts{
		Logger:                   promslog.NewNopLogger(),
		MaxSamples:               defaultMaxSamples,
		Timeout:                  defaultQueryTimeout,
		LookbackDelta:            defaultLookbackDelta,
		EnableAtModifier:         true,
		EnableNegativeOffset:     true,
		NoStepSubqueryIntervalFn: func(int64) int64 { return int64(time.Minute / time.Millisecond) },
	})
}

// Close flushes and closes the underlying storage. It is safe to call
// more than once.
func (db *DB) Close() error {
	return db.storage.Close()
}

// Write appends remote_write TimeSeries to the TSDB in a single batch.
// Timestamps are Unix milliseconds as carried by prompb.Sample. The batch
// is atomic: on any append or commit error nothing is persisted.
func (db *DB) Write(series []*prompb.TimeSeries) error {
	if len(series) == 0 {
		return nil
	}
	app := db.storage.Appender(context.Background())
	committed := false
	defer func() {
		if !committed {
			_ = app.Rollback()
		}
	}()
	for _, s := range series {
		ls := make([]labels.Label, 0, len(s.Labels))
		for _, l := range s.Labels {
			ls = append(ls, labels.Label{Name: l.Name, Value: l.Value})
		}
		metric := labels.New(ls...)
		// Reuse the series reference across the samples of one series so
		// the appender skips repeated label lookups.
		var ref storage.SeriesRef
		for _, sample := range s.Samples {
			var err error
			ref, err = app.Append(ref, metric, sample.Timestamp, sample.Value)
			if err != nil {
				return fmt.Errorf("tsdb: append: %w", err)
			}
		}
	}
	if err := app.Commit(); err != nil {
		return fmt.Errorf("tsdb: commit: %w", err)
	}
	committed = true
	return nil
}

// InstantQuery evaluates the PromQL expression at ts and returns the
// result value (typically a promql.Vector).
func (db *DB) InstantQuery(ctx context.Context, query string, ts time.Time) (parser.Value, error) {
	q, err := db.engine.NewInstantQuery(ctx, db.queryable(), nil, query, ts)
	if err != nil {
		return nil, fmt.Errorf("tsdb: instant query: %w", err)
	}
	// The returned Value shares sample slices with the query, so the
	// query must not be Close()d here; the slices are reclaimed by GC.
	res := q.Exec(ctx)
	if res.Err != nil {
		return nil, fmt.Errorf("tsdb: instant query: %w", res.Err)
	}
	return res.Value, nil
}

// RangeQuery evaluates the PromQL expression over [start, end] at the
// given step and returns the result value (typically a promql.Matrix).
func (db *DB) RangeQuery(ctx context.Context, query string, start, end time.Time, step time.Duration) (parser.Value, error) {
	q, err := db.engine.NewRangeQuery(ctx, db.queryable(), nil, query, start, end, step)
	if err != nil {
		return nil, fmt.Errorf("tsdb: range query: %w", err)
	}
	// See InstantQuery for why the query is not Close()d.
	res := q.Exec(ctx)
	if res.Err != nil {
		return nil, fmt.Errorf("tsdb: range query: %w", res.Err)
	}
	return res.Value, nil
}

// ActiveSeries returns the number of time series currently held in the
// TSDB head.
func (db *DB) ActiveSeries() uint64 {
	return db.storage.Head().NumSeries()
}

// queryable adapts the TSDB to the storage.Queryable interface expected by
// the PromQL engine.
func (db *DB) queryable() storage.Queryable {
	return storage.QueryableFunc(db.storage.Querier)
}
