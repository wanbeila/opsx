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

package metrics

import (
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"
)

func TestToTimeSeriesAndBack(t *testing.T) {
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu_usage_idle", Labels: map[string]string{"cpu": "0", "hostname": "test-host"}, Timestamp: time.Unix(1000, 123000000), Value: 95.2},
			{Name: "mem_used_bytes", Labels: nil, Timestamp: time.Unix(1000, 0), Value: 1 << 30},
		},
	}
	ts := ToTimeSeries(b)
	require.Len(t, ts, 2)

	// 每条 TimeSeries 的 labels 含 __name__、用户标签（含 hostname）、node_id，按名称排序。
	require.Equal(t, []prompb.Label{
		{Name: "__name__", Value: "cpu_usage_idle"},
		{Name: "cpu", Value: "0"},
		{Name: "hostname", Value: "test-host"},
		{Name: "node_id", Value: "n1"},
	}, ts[0].Labels)
	require.Equal(t, []prompb.Sample{{Value: 95.2, Timestamp: 1000123}}, ts[0].Samples)
	require.Equal(t, []prompb.Label{
		{Name: "__name__", Value: "mem_used_bytes"},
		{Name: "node_id", Value: "n1"},
	}, ts[1].Labels)
	require.Equal(t, []prompb.Sample{{Value: 1 << 30, Timestamp: 1000000}}, ts[1].Samples)

	back := FromTimeSeries(ts)
	require.Equal(t, b.NodeID, back.NodeID)
	require.Len(t, back.Samples, 2)
	for i, want := range b.Samples {
		got := back.Samples[i]
		require.Equal(t, want.Name, got.Name)
		require.Equal(t, want.Labels, got.Labels)
		require.Equal(t, want.Value, got.Value)
		require.True(t, want.Timestamp.Equal(got.Timestamp),
			"sample %d timestamp: want %s, got %s", i, want.Timestamp, got.Timestamp)
	}

	// 空批次往返。
	require.Empty(t, ToTimeSeries(Batch{}))
	require.Equal(t, Batch{}, FromTimeSeries(nil))
}

func TestDownsampleAlignsToMinuteBoundary(t *testing.T) {
	now := time.Unix(7200, 0) // 2h
	old1 := now.Add(-3 * time.Hour)    // 3h ago, > 2h → downsample
	old2 := old1.Add(10 * time.Second) // same minute after truncation
	recent := now.Add(-30 * time.Minute)
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu", Timestamp: old1, Value: 1},
			{Name: "cpu", Timestamp: old2, Value: 2},
			{Name: "cpu", Timestamp: recent, Value: 3}, // 30m ago, < 2h → keep
		},
	}
	got := Downsample(b, 2*time.Hour, now)
	require.Equal(t, "n1", got.NodeID)
	require.Len(t, got.Samples, 2) // 1 downsampled (last of the two) + 1 kept

	// 超时样本保留同分钟最后一个，时间戳对齐到分钟边界。
	require.Equal(t, float64(2), got.Samples[0].Value)
	require.Equal(t, int64(-3600), got.Samples[0].Timestamp.Unix())
	require.Equal(t, int64(0), got.Samples[0].Timestamp.Unix()%60)

	// 未超时样本原样保留。
	require.Equal(t, float64(3), got.Samples[1].Value)
	require.True(t, recent.Equal(got.Samples[1].Timestamp))

	// 不修改输入批次。
	require.True(t, old2.Equal(b.Samples[1].Timestamp))
}

func TestDownsampleDedupsPerSeries(t *testing.T) {
	now := time.Unix(7200, 0)
	minute := now.Add(-3 * time.Hour).Truncate(time.Minute)
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu", Labels: map[string]string{"cpu": "0"}, Timestamp: minute.Add(5 * time.Second), Value: 1},
			{Name: "cpu", Labels: map[string]string{"cpu": "0"}, Timestamp: minute.Add(40 * time.Second), Value: 2},
			{Name: "cpu", Labels: map[string]string{"cpu": "1"}, Timestamp: minute.Add(20 * time.Second), Value: 3},
			{Name: "mem", Timestamp: minute.Add(30 * time.Second), Value: 4},
		},
	}
	got := Downsample(b, 2*time.Hour, now)
	// cpu{cpu="0"} 去重为最后一个；cpu{cpu="1"} 与 mem 是不同序列，各自保留。
	require.Len(t, got.Samples, 3)
	wantValues := []float64{2, 3, 4}
	for i, s := range got.Samples {
		require.Equal(t, wantValues[i], s.Value)
		require.Equal(t, minute.Unix(), s.Timestamp.Unix())
	}
}

func TestDownsampleBoundary(t *testing.T) {
	now := time.Unix(7267, 0)
	exact := now.Add(-2 * time.Hour) // age == minAge，未对齐（67s）→ 原样保留
	older := exact.Add(-time.Second) // age > minAge → 降精度
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu", Timestamp: exact, Value: 1},
			{Name: "cpu", Timestamp: older, Value: 2},
		},
	}
	got := Downsample(b, 2*time.Hour, now)
	require.Len(t, got.Samples, 2)
	require.True(t, exact.Equal(got.Samples[0].Timestamp))
	require.Equal(t, float64(2), got.Samples[1].Value)
	require.Equal(t, int64(60), got.Samples[1].Timestamp.Unix())
}
