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
	"context"
	"math"
	"runtime"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/stretchr/testify/require"
)

func requireCPUPercent(t *testing.T, value float64, metric string) {
	t.Helper()
	clamped := math.Min(100, math.Max(0, value))
	require.InDelta(t, clamped, value, 0, "metric %s", metric)
	require.GreaterOrEqual(t, value, 0.0, "metric %s", metric)
	require.LessOrEqual(t, value, 100.0, "metric %s", metric)
}

// coreMetrics 是所有平台都必须采集的指标。
var coreMetrics = []string{
	"cpu_usage_idle", "cpu_usage_user", "cpu_usage_system",
	"mem_total_bytes", "mem_free_bytes", "mem_available_bytes", "mem_used_bytes",
	"load1", "load5", "load15",
}

func samplesByName(b *Batch) map[string][]Sample {
	byName := make(map[string][]Sample)
	for _, s := range b.Samples {
		byName[s.Name] = append(byName[s.Name], s)
	}
	return byName
}

func TestHostCollectorReturnsSamples(t *testing.T) {
	c := NewHostCollector("n-test", "host-test")
	b, err := c.Collect(context.Background())
	require.NoError(t, err)
	require.Equal(t, "n-test", b.NodeID)
	require.NotEmpty(t, b.Samples)

	// 每个 Sample 都携带固定标签 node_id / hostname 与非零时间戳。
	for _, s := range b.Samples {
		require.Equal(t, "n-test", s.Labels["node_id"], "metric %s", s.Name)
		require.Equal(t, "host-test", s.Labels["hostname"], "metric %s", s.Name)
		require.False(t, s.Timestamp.IsZero(), "metric %s", s.Name)
	}

	byName := samplesByName(b)

	// 至少包含 cpu、mem、load 三组核心指标。
	for _, name := range coreMetrics {
		require.NotEmpty(t, byName[name], "missing metric %s", name)
	}

	// cpu 样本带 cpu 标签，百分比在 [0,100]。
	for _, name := range []string{"cpu_usage_idle", "cpu_usage_user", "cpu_usage_system"} {
		for _, s := range byName[name] {
			require.NotEmpty(t, s.Labels["cpu"], "metric %s", name)
			requireCPUPercent(t, s.Value, name)
		}
	}

	// 内存总量为正，load 非负。
	require.Positive(t, byName["mem_total_bytes"][0].Value)
	for _, name := range []string{"load1", "load5", "load15"} {
		require.GreaterOrEqual(t, byName[name][0].Value, 0.0, "metric %s", name)
	}

	// 非 Linux 平台不采集磁盘、网络、文件描述符指标。
	if runtime.GOOS != "linux" {
		for _, name := range []string{
			"disk_total_bytes", "disk_read_bytes_total",
			"net_bytes_sent_total", "fd_open", "fd_max",
		} {
			require.Empty(t, byName[name], "unexpected metric %s on %s", name, runtime.GOOS)
		}
	}
}

func TestHostCollectorRepeatedCollect(t *testing.T) {
	c := NewHostCollector("n-test", "host-test")
	first, err := c.Collect(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, first.Samples)

	// 间隔一小段时间，确保第二次采集能算出 CPU 时间增量。
	time.Sleep(100 * time.Millisecond)
	second, err := c.Collect(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, second.Samples)

	// 第二次采集仍包含全部核心指标，且时间戳不早于第一次。
	byName := samplesByName(second)
	for _, name := range coreMetrics {
		require.NotEmpty(t, byName[name], "missing metric %s on second collect", name)
	}
	require.False(t, second.Samples[0].Timestamp.Before(first.Samples[0].Timestamp))
}

func TestHostCollectorUnits(t *testing.T) {
	prev := cpu.TimesStat{CPU: "0", User: 100, System: 50, Idle: 850}
	cur := cpu.TimesStat{CPU: "0", User: 150, System: 70, Idle: 980}
	idle, user, system, ok := cpuPercents(prev, cur)
	require.True(t, ok)
	require.InDelta(t, 65.0, idle, 0.001)
	require.InDelta(t, 25.0, user, 0.001)
	require.InDelta(t, 10.0, system, 0.001)

	overPrev := cpu.TimesStat{CPU: "0", User: 50, System: 50, Idle: 100}
	overCur := cpu.TimesStat{CPU: "0", User: 40, System: 50, Idle: 160}
	overIdle, overUser, overSystem, overOK := cpuPercents(overPrev, overCur)
	require.True(t, overOK)
	require.InDelta(t, 100.0, overIdle, 0.001)
	require.InDelta(t, 0.0, overUser, 0.001)
	require.InDelta(t, 0.0, overSystem, 0.001)
	requireCPUPercent(t, overIdle, "cpu_usage_idle")
	requireCPUPercent(t, overUser, "cpu_usage_user")
	requireCPUPercent(t, overSystem, "cpu_usage_system")

	c := NewHostCollector("n-test", "host-test")
	first, err := c.Collect(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, first.Samples)

	time.Sleep(100 * time.Millisecond)
	second, err := c.Collect(context.Background())
	require.NoError(t, err)
	byName := samplesByName(second)

	// The first CPU sample is the since-boot average and is excluded.
	require.NotEmpty(t, byName["cpu_usage_idle"])
	for _, name := range []string{"cpu_usage_idle", "cpu_usage_user", "cpu_usage_system"} {
		for _, s := range byName[name] {
			require.Equal(t, "n-test", s.Labels["node_id"], "metric %s", name)
			require.Equal(t, "host-test", s.Labels["hostname"], "metric %s", name)
			require.NotEmpty(t, s.Labels["cpu"], "metric %s", name)
			requireCPUPercent(t, s.Value, name)
		}
	}

	require.NotEmpty(t, byName["mem_total_bytes"])
	require.Greater(t, byName["mem_total_bytes"][0].Value, 1e6, "memory must be reported in bytes")
	require.Equal(t, "n-test", byName["mem_total_bytes"][0].Labels["node_id"])
	require.Equal(t, "host-test", byName["mem_total_bytes"][0].Labels["hostname"])
	require.Greater(t, byName["mem_available_bytes"][0].Value, 0.0)
	require.LessOrEqual(t, byName["mem_available_bytes"][0].Value, byName["mem_total_bytes"][0].Value)

	if runtime.GOOS != "linux" {
		require.Empty(t, byName["disk_total_bytes"])
		return
	}
	require.NotEmpty(t, byName["disk_total_bytes"])
	for _, s := range byName["disk_total_bytes"] {
		require.NotEmpty(t, s.Labels["device"])
		require.NotEmpty(t, s.Labels["mountpoint"])
		require.Greater(t, s.Value, 0.0)
	}
	require.NotEmpty(t, byName["disk_used_bytes"])
	for _, s := range byName["disk_used_bytes"] {
		require.GreaterOrEqual(t, s.Value, 0.0)
	}
}
