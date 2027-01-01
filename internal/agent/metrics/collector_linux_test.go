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

//go:build linux

package metrics

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLinuxCollectorIncludesFileDescriptors(t *testing.T) {
	b, err := NewHostCollector("n-test", "host-test").Collect(context.Background())
	require.NoError(t, err)

	var fdOpen, fdMax *Sample
	for i := range b.Samples {
		switch b.Samples[i].Name {
		case "fd_open":
			fdOpen = &b.Samples[i]
		case "fd_max":
			fdMax = &b.Samples[i]
		}
	}
	require.NotNil(t, fdOpen, "fd_open missing")
	require.NotNil(t, fdMax, "fd_max missing")
	require.Positive(t, fdOpen.Value)
	require.Positive(t, fdMax.Value)
	require.GreaterOrEqual(t, fdMax.Value, fdOpen.Value)
}

func TestLinuxCollectorIncludesDiskAndNetwork(t *testing.T) {
	b, err := NewHostCollector("n-test", "host-test").Collect(context.Background())
	require.NoError(t, err)
	byName := samplesByName(b)

	// 磁盘容量指标带 device / mountpoint 标签。
	for _, name := range []string{"disk_total_bytes", "disk_used_bytes", "disk_free_bytes"} {
		require.NotEmpty(t, byName[name], "missing metric %s", name)
		for _, s := range byName[name] {
			require.NotEmpty(t, s.Labels["device"], "metric %s", name)
			require.NotEmpty(t, s.Labels["mountpoint"], "metric %s", name)
		}
	}

	// 磁盘 IO counter 带 device 标签。
	for _, name := range []string{"disk_read_bytes_total", "disk_write_bytes_total"} {
		require.NotEmpty(t, byName[name], "missing metric %s", name)
		for _, s := range byName[name] {
			require.NotEmpty(t, s.Labels["device"], "metric %s", name)
		}
	}

	// 网络 IO counter 带 interface 标签。
	for _, name := range []string{"net_bytes_sent_total", "net_bytes_recv_total"} {
		require.NotEmpty(t, byName[name], "missing metric %s", name)
		for _, s := range byName[name] {
			require.NotEmpty(t, s.Labels["interface"], "metric %s", name)
		}
	}

	for _, name := range []string{"disk_total_bytes", "disk_used_bytes", "disk_free_bytes"} {
		for _, s := range byName[name] {
			require.GreaterOrEqual(t, s.Value, 0.0, "metric %s must be bytes", name)
		}
	}
	require.Greater(t, byName["disk_total_bytes"][0].Value, 1e6, "disk capacity must be reported in bytes")
}
