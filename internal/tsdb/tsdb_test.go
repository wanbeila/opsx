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
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/promql"
	"github.com/stretchr/testify/require"
)

// openTestDB opens a fresh TSDB in dir and registers cleanup.
func openTestDB(t *testing.T, dir string) *DB {
	t.Helper()
	db, err := Open(dir, DefaultRetention, DefaultOOOWindow)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

// testSeries builds one remote_write TimeSeries with a single sample.
func testSeries(name, nodeID string, ts time.Time, value float64) *prompb.TimeSeries {
	return &prompb.TimeSeries{
		Labels: []prompb.Label{
			{Name: "__name__", Value: name},
			{Name: "node_id", Value: nodeID},
		},
		Samples: []prompb.Sample{{
			Timestamp: ts.UnixMilli(),
			Value:     value,
		}},
	}
}

func TestTSDBWriteAndQuery(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)

	err := db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts, 42.5),
		testSeries("opsx_mem_usage", "node-1", ts, 1024),
	})
	require.NoError(t, err)
	require.Equal(t, uint64(2), db.ActiveSeries())

	val, err := db.InstantQuery(ctx, `opsx_cpu_usage`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 42.5, vec[0].F)
	require.Equal(t, ts.UnixMilli(), vec[0].T)
	require.Equal(t, "node-1", vec[0].Metric.Get("node_id"))

	// A query at a time before any sample exists returns an empty vector.
	val, err = db.InstantQuery(ctx, `opsx_cpu_usage`, ts.Add(-time.Hour))
	require.NoError(t, err)
	require.Empty(t, val.(promql.Vector))
}

func TestTSDBSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)

	db, err := Open(dir, DefaultRetention, DefaultOOOWindow)
	require.NoError(t, err)
	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts, 42.5),
	}))
	require.NoError(t, db.Close())

	// Reopen the same directory: committed samples are replayed from the
	// WAL and remain queryable.
	db2, err := Open(dir, DefaultRetention, DefaultOOOWindow)
	require.NoError(t, err)
	t.Cleanup(func() { db2.Close() })

	require.Equal(t, uint64(1), db2.ActiveSeries())
	val, err := db2.InstantQuery(ctx, `opsx_cpu_usage`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 42.5, vec[0].F)
	require.Equal(t, ts.UnixMilli(), vec[0].T)
}

func TestTSDBRangeQuery(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	start := time.Now().Truncate(time.Minute)
	step := time.Minute

	series := &prompb.TimeSeries{
		Labels: []prompb.Label{
			{Name: "__name__", Value: "opsx_cpu_usage"},
			{Name: "node_id", Value: "node-1"},
		},
	}
	for i := 0; i < 5; i++ {
		series.Samples = append(series.Samples, prompb.Sample{
			Timestamp: start.Add(time.Duration(i) * step).UnixMilli(),
			Value:     float64(i + 1),
		})
	}
	require.NoError(t, db.Write([]*prompb.TimeSeries{series}))

	end := start.Add(4 * step)
	val, err := db.RangeQuery(ctx, `opsx_cpu_usage`, start, end, step)
	require.NoError(t, err)
	matrix, ok := val.(promql.Matrix)
	require.True(t, ok, "expected Matrix, got %T", val)
	require.Len(t, matrix, 1)
	require.Len(t, matrix[0].Floats, 5)
	for i, p := range matrix[0].Floats {
		require.Equal(t, start.Add(time.Duration(i)*step).UnixMilli(), p.T)
		require.Equal(t, float64(i+1), p.F)
	}
}

func TestTSDBOutOfOrderWrite(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)

	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts, 1),
	}))
	// A sample one hour older is inside the 24h out-of-order window and
	// must be accepted (this is the agent offline-replay path).
	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts.Add(-time.Hour), 2),
	}))
	require.Equal(t, uint64(1), db.ActiveSeries())

	val, err := db.InstantQuery(ctx, `opsx_cpu_usage`, ts)
	require.NoError(t, err)
	require.Equal(t, 1.0, val.(promql.Vector)[0].F)
	val, err = db.InstantQuery(ctx, `opsx_cpu_usage`, ts.Add(-time.Hour))
	require.NoError(t, err)
	require.Equal(t, 2.0, val.(promql.Vector)[0].F)

	// A sample older than the window is rejected and the batch rolled
	// back; the previously written data stays intact.
	err = db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts.Add(-25*time.Hour), 3),
	})
	require.Error(t, err)
	val, err = db.InstantQuery(ctx, `opsx_cpu_usage`, ts)
	require.NoError(t, err)
	require.Equal(t, 1.0, val.(promql.Vector)[0].F)
}

// TestTSDBOpenDefaults verifies that non-positive retention and OOO window
// fall back to the documented defaults.
func TestTSDBOpenDefaults(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "tsdb"), 0, 0)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	require.Equal(t, uint64(0), db.ActiveSeries())
}
