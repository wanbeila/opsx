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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"
)

var limitTestTS = time.Unix(1_700_000_000, 0)

func TestSeriesLimitDropsNewSeries(t *testing.T) {
	l := NewSeriesLimiter(2, 100)
	batch := []*prompb.TimeSeries{
		testSeries("m1", "node-1", limitTestTS, 1),
		testSeries("m2", "node-1", limitTestTS, 2),
		testSeries("m3", "node-1", limitTestTS, 3),
	}

	allowed, dropped := l.Check("node-1", "target-a", batch)
	require.Len(t, allowed, 2)
	require.Equal(t, 1, dropped)
	require.Equal(t, batch[0], allowed[0])
	require.Equal(t, batch[1], allowed[1])
	require.Equal(t, 2, l.Count("node-1"))

	// The dropped series stays dropped while the target is at its limit.
	allowed, dropped = l.Check("node-1", "target-a", batch[2:])
	require.Empty(t, allowed)
	require.Equal(t, 1, dropped)

	// Already-tracked series keep passing even at the limit.
	allowed, dropped = l.Check("node-1", "target-a", batch[:2])
	require.Len(t, allowed, 2)
	require.Equal(t, 0, dropped)
	require.Equal(t, 2, l.Count("node-1"))

	// Another target of the same node has its own per-target budget.
	allowed, dropped = l.Check("node-1", "target-b", batch[2:])
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	require.Equal(t, 3, l.Count("node-1"))
}

func TestSeriesLimitPerNode(t *testing.T) {
	l := NewSeriesLimiter(100, 2)

	allowed, dropped := l.Check("node-1", "target-a", []*prompb.TimeSeries{
		testSeries("m1", "node-1", limitTestTS, 1),
	})
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)

	allowed, dropped = l.Check("node-1", "target-b", []*prompb.TimeSeries{
		testSeries("m2", "node-1", limitTestTS, 2),
	})
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	require.Equal(t, 2, l.Count("node-1"))

	// The per-node total is exhausted across targets, even though each
	// individual target is far below perTarget.
	allowed, dropped = l.Check("node-1", "target-c", []*prompb.TimeSeries{
		testSeries("m3", "node-1", limitTestTS, 3),
	})
	require.Empty(t, allowed)
	require.Equal(t, 1, dropped)
	require.Equal(t, 2, l.Count("node-1"))

	// A different node has its own budget.
	allowed, dropped = l.Check("node-2", "target-a", []*prompb.TimeSeries{
		testSeries("m3", "node-2", limitTestTS, 3),
	})
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	require.Equal(t, 1, l.Count("node-2"))
}

func TestSeriesLimitSameSeriesNotCountedTwice(t *testing.T) {
	l := NewSeriesLimiter(2, 2)
	s := testSeries("m1", "node-1", limitTestTS, 1)

	for i := 0; i < 3; i++ {
		allowed, dropped := l.Check("node-1", "target-a", []*prompb.TimeSeries{s})
		require.Len(t, allowed, 1)
		require.Equal(t, 0, dropped)
	}
	require.Equal(t, 1, l.Count("node-1"))

	// The same labels in a different order identify the same series.
	reordered := &prompb.TimeSeries{
		Labels: []prompb.Label{
			{Name: "node_id", Value: "node-1"},
			{Name: "__name__", Value: "m1"},
		},
		Samples: []prompb.Sample{{Timestamp: limitTestTS.UnixMilli(), Value: 9}},
	}
	allowed, dropped := l.Check("node-1", "target-a", []*prompb.TimeSeries{reordered})
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	require.Equal(t, 1, l.Count("node-1"))

	// Duplicates inside a single batch are counted once as well.
	allowed, dropped = l.Check("node-1", "target-a", []*prompb.TimeSeries{s, s})
	require.Len(t, allowed, 2)
	require.Equal(t, 0, dropped)
	require.Equal(t, 1, l.Count("node-1"))
}

func TestSeriesLimitReset(t *testing.T) {
	l := NewSeriesLimiter(2, 2)
	batch := []*prompb.TimeSeries{
		testSeries("m1", "node-1", limitTestTS, 1),
		testSeries("m2", "node-1", limitTestTS, 2),
	}
	allowed, dropped := l.Check("node-1", "target-a", batch)
	require.Len(t, allowed, 2)
	require.Equal(t, 0, dropped)
	require.Equal(t, 2, l.Count("node-1"))

	// At the limit before the reset.
	allowed, dropped = l.Check("node-1", "target-a", []*prompb.TimeSeries{
		testSeries("m3", "node-1", limitTestTS, 3),
	})
	require.Empty(t, allowed)
	require.Equal(t, 1, dropped)

	l.Reset("node-1")
	require.Equal(t, 0, l.Count("node-1"))

	// After the reset the previously dropped series is accepted again.
	allowed, dropped = l.Check("node-1", "target-a", []*prompb.TimeSeries{
		testSeries("m3", "node-1", limitTestTS, 3),
	})
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	require.Equal(t, 1, l.Count("node-1"))

	// Resetting an unknown node is a no-op.
	l.Reset("node-unknown")
	require.Equal(t, 0, l.Count("node-unknown"))
}

func TestSeriesLimitEmptyBatchAndDefaults(t *testing.T) {
	l := NewSeriesLimiter(0, 0)
	require.Equal(t, DefaultSeriesLimitPerTarget, l.perTarget)
	require.Equal(t, DefaultSeriesLimitPerNode, l.perNode)

	allowed, dropped := l.Check("node-1", "target-a", nil)
	require.Nil(t, allowed)
	require.Equal(t, 0, dropped)
	require.Equal(t, 0, l.Count("node-1"))
}

func TestSeriesLimitConcurrentCheck(t *testing.T) {
	const workers, perWorker = 8, 100
	l := NewSeriesLimiter(workers*perWorker, workers*perWorker)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				s := testSeries(fmt.Sprintf("m_%d_%d", w, i), "node-1", limitTestTS, float64(i))
				allowed, dropped := l.Check("node-1", fmt.Sprintf("target-%d", w), []*prompb.TimeSeries{s})
				if len(allowed) != 1 || dropped != 0 {
					t.Errorf("worker %d series %d: allowed=%d dropped=%d", w, i, len(allowed), dropped)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	require.Equal(t, workers*perWorker, l.Count("node-1"))
}