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
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/promql"
	"github.com/stretchr/testify/require"
)

// TestReadOnlyQueriesLiveDB verifies that read-only queries work while a
// writable DB holds the same directory open (the "opsx query" CLI running
// alongside a live control plane), and that they see freshly written
// samples still living in the WAL.
func TestReadOnlyQueriesLiveDB(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	db := openTestDB(t, dir)
	ts := time.Now().Truncate(time.Second)

	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts, 42.5),
	}))

	ro, err := OpenReadOnly(dir)
	require.NoError(t, err)
	t.Cleanup(func() { ro.Close() })

	val, err := ro.InstantQuery(ctx, `opsx_cpu_usage{node_id="node-1"}`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 42.5, vec[0].F)
	require.Equal(t, ts.UnixMilli(), vec[0].T)

	// A sample written after the read-only handle was opened must be
	// visible to the next query (WAL is replayed per query).
	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts.Add(time.Second), 43.5),
	}))
	val, err = ro.InstantQuery(ctx, `opsx_cpu_usage`, ts.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, 43.5, val.(promql.Vector)[0].F)

	// Range queries work over the live directory as well.
	val, err = ro.RangeQuery(ctx, `opsx_cpu_usage`, ts, ts.Add(time.Second), time.Second)
	require.NoError(t, err)
	matrix, ok := val.(promql.Matrix)
	require.True(t, ok, "expected Matrix, got %T", val)
	require.Len(t, matrix, 1)
	require.Len(t, matrix[0].Floats, 2)
	require.Equal(t, 42.5, matrix[0].Floats[0].F)
	require.Equal(t, 43.5, matrix[0].Floats[1].F)

	// The writable DB is unaffected by the read-only queries.
	require.Equal(t, uint64(1), db.ActiveSeries())
	val, err = db.InstantQuery(ctx, `opsx_cpu_usage`, ts.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, 43.5, val.(promql.Vector)[0].F)
}

// TestReadOnlyAfterClose verifies the offline path: querying a directory
// whose writable DB has been closed (server stopped).
func TestReadOnlyAfterClose(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)

	db, err := Open(dir, DefaultRetention, DefaultOOOWindow)
	require.NoError(t, err)
	require.NoError(t, db.Write([]*prompb.TimeSeries{
		testSeries("opsx_cpu_usage", "node-1", ts, 42.5),
	}))
	require.NoError(t, db.Close())

	ro, err := OpenReadOnly(dir)
	require.NoError(t, err)
	t.Cleanup(func() { ro.Close() })

	val, err := ro.InstantQuery(ctx, `opsx_cpu_usage`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 42.5, vec[0].F)
}
