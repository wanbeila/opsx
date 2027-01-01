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
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/promql"
	"github.com/stretchr/testify/require"
)

// TestTSDBConcurrentWrites simulates several agents backfilling at the
// same time: 10 goroutines each append 1000 distinct series through
// concurrent Appenders (in batches of 100 to interleave commits). All
// writes must succeed without panics, and an instant query must find
// every written sample with its original value. Prometheus TSDB
// guarantees Appender concurrency safety; this test pins that contract
// for the control-plane write path used by backfill.
func TestTSDBConcurrentWrites(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)

	const (
		writers         = 10
		seriesPerWriter = 1000
		batchSize       = 100
	)

	var wg sync.WaitGroup
	errs := make([]error, writers)
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					errs[g] = fmt.Errorf("writer %d panicked: %v", g, r)
				}
				wg.Done()
			}()
			nodeID := fmt.Sprintf("node-%d", g)
			for start := 0; start < seriesPerWriter; start += batchSize {
				series := make([]*prompb.TimeSeries, 0, batchSize)
				for i := start; i < start+batchSize; i++ {
					s := testSeries("opsx_backfill_load", nodeID, ts, float64(g*seriesPerWriter+i))
					s.Labels = append(s.Labels, prompb.Label{Name: "seq", Value: strconv.Itoa(i)})
					series = append(series, s)
				}
				if err := db.Write(series); err != nil {
					errs[g] = fmt.Errorf("writer %d: %w", g, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	for g, err := range errs {
		require.NoError(t, err, "writer %d failed", g)
	}

	require.Equal(t, uint64(writers*seriesPerWriter), db.ActiveSeries())

	val, err := db.InstantQuery(ctx, `opsx_backfill_load`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, writers*seriesPerWriter)

	// Every (node_id, seq) sample must be present with its exact value.
	got := make(map[string]float64, len(vec))
	for _, s := range vec {
		require.Equal(t, ts.UnixMilli(), s.T)
		got[s.Metric.Get("node_id")+"/"+s.Metric.Get("seq")] = s.F
	}
	for g := 0; g < writers; g++ {
		for i := 0; i < seriesPerWriter; i++ {
			key := fmt.Sprintf("node-%d/%d", g, i)
			v, found := got[key]
			require.True(t, found, "sample %s missing from query result", key)
			require.Equal(t, float64(g*seriesPerWriter+i), v, "sample %s has wrong value", key)
		}
	}
}

// TestTSDBBackfillRetry writes the same sample twice, as a backfill retry
// after a lost ACK would. The second write must succeed and the timestamp
// must still hold a single value.
func TestTSDBBackfillRetry(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)
	series := []*prompb.TimeSeries{testSeries("opsx_backfill_retry", "node-1", ts, 42)}

	require.NoError(t, db.Write(series))
	require.NoError(t, db.Write(series), "identical retry after ACK loss must be accepted")

	val, err := db.InstantQuery(ctx, `opsx_backfill_retry`, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 42.0, vec[0].F)
	require.Equal(t, ts.UnixMilli(), vec[0].T)

	rangeVal, err := db.RangeQuery(ctx, `opsx_backfill_retry`, ts, ts, time.Second)
	require.NoError(t, err)
	matrix, ok := rangeVal.(promql.Matrix)
	require.True(t, ok, "expected Matrix, got %T", rangeVal)
	require.Len(t, matrix, 1)
	require.Len(t, matrix[0].Floats, 1)
	require.Equal(t, 42.0, matrix[0].Floats[0].F)
}
