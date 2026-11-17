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

package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/prometheus/promql"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// metricSeries builds one agentv1.TimeSeries with a single sample,
// mirroring the remote_write layout produced by the agent.
func metricSeries(name, nodeID string, ts time.Time, value float64) *agentv1.TimeSeries {
	return &agentv1.TimeSeries{
		Labels: []*agentv1.Label{
			{Name: "__name__", Value: name},
			{Name: "node_id", Value: nodeID},
		},
		Samples: []*agentv1.Sample{{
			Value:     value,
			Timestamp: ts.UnixMilli(),
		}},
	}
}

// pushBatch opens a PushMetrics stream, sends one batch and closes the
// stream, waiting for the server's Ack (which implies the batch has been
// fully processed).
func pushBatch(t *testing.T, ta *testAgent, batch *agentv1.MetricsBatch) {
	t.Helper()
	stream, err := ta.control.PushMetrics(context.Background())
	require.NoError(t, err)
	require.NoError(t, stream.Send(batch))
	_, err = stream.CloseAndRecv()
	require.NoError(t, err)
}

// queryVector runs an instant query and returns the resulting vector.
func queryVector(t *testing.T, srv *Server, query string, ts time.Time) promql.Vector {
	t.Helper()
	val, err := srv.TSDB().InstantQuery(context.Background(), query, ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	return vec
}

func TestPushMetricsWritesToTSDB(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	ts := time.Now().Truncate(time.Second)
	pushBatch(t, ta, &agentv1.MetricsBatch{
		Timeseries: []*agentv1.TimeSeries{
			metricSeries("opsx_test_cpu", ta.nodeID, ts, 42.5),
		},
	})

	vec := queryVector(t, srv, fmt.Sprintf(`opsx_test_cpu{node_id=%q}`, ta.nodeID), ts)
	require.Len(t, vec, 1)
	require.Equal(t, 42.5, vec[0].F)
	require.Equal(t, ts.UnixMilli(), vec[0].T)
	require.Equal(t, ta.nodeID, vec[0].Metric.Get("node_id"))
	require.Equal(t, uint64(1), srv.TSDB().ActiveSeries())
}

func TestPushMetricsRespectsSeriesLimit(t *testing.T) {
	o := testOptions(t)
	o.SeriesLimitPerTarget = 2
	srv := startTestServer(t, o)
	ta := testNode(t, srv)
	ta.connect(t, srv)

	ts := time.Now().Truncate(time.Second)
	pushBatch(t, ta, &agentv1.MetricsBatch{
		Timeseries: []*agentv1.TimeSeries{
			metricSeries("opsx_limit_a", ta.nodeID, ts, 1),
			metricSeries("opsx_limit_b", ta.nodeID, ts, 2),
			metricSeries("opsx_limit_c", ta.nodeID, ts, 3), // over the limit
		},
	})

	// Only the first two series reach the TSDB.
	require.Equal(t, uint64(2), srv.TSDB().ActiveSeries())
	require.Len(t, queryVector(t, srv, `opsx_limit_a`, ts), 1)
	require.Len(t, queryVector(t, srv, `opsx_limit_b`, ts), 1)
	require.Empty(t, queryVector(t, srv, `opsx_limit_c`, ts))

	// The limiter tracked exactly the two allowed series; a repeat of an
	// allowed series still passes, a new one is still dropped.
	require.Equal(t, 2, srv.limiter.Count(ta.nodeID))
	pushBatch(t, ta, &agentv1.MetricsBatch{
		Timeseries: []*agentv1.TimeSeries{
			metricSeries("opsx_limit_a", ta.nodeID, ts.Add(time.Second), 4),
			metricSeries("opsx_limit_d", ta.nodeID, ts.Add(time.Second), 5),
		},
	})
	require.Equal(t, uint64(2), srv.TSDB().ActiveSeries())
	vec := queryVector(t, srv, `opsx_limit_a`, ts.Add(time.Second))
	require.Len(t, vec, 1)
	require.Equal(t, 4.0, vec[0].F)
	require.Empty(t, queryVector(t, srv, `opsx_limit_d`, ts.Add(time.Second)))
}

func TestPushMetricsRecordsWALBacklog(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	// No backlog reported yet.
	_, ok := srv.WALBacklog(ta.nodeID)
	require.False(t, ok)

	oldest := time.Now().Add(-time.Hour).Truncate(time.Second)
	pushBatch(t, ta, &agentv1.MetricsBatch{
		WalBytes:    1024,
		WalOldestTs: oldest.UnixMilli(),
	})

	backlog, ok := srv.WALBacklog(ta.nodeID)
	require.True(t, ok, "server must record the reported WAL backlog")
	require.Equal(t, int64(1024), backlog.Bytes)
	require.Equal(t, oldest.UnixMilli(), backlog.OldestTS.UnixMilli())

	// A later report drains the backlog record.
	pushBatch(t, ta, &agentv1.MetricsBatch{})
	_, ok = srv.WALBacklog(ta.nodeID)
	require.False(t, ok, "a zero-byte report must clear the backlog record")
}