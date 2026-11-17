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
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/net"
)

// newHostCollector returns the full Linux collector.
func newHostCollector(nodeID, hostname string) Collector {
	return &linuxCollector{baseCollector{nodeID: nodeID, hostname: hostname}}
}

type linuxCollector struct{ baseCollector }

// Collect samples all host metrics. CPU, memory and load failures abort
// the batch; disk, network and file-descriptor groups are best-effort and
// are skipped on error, so a partial view is still reported.
func (c *linuxCollector) Collect(ctx context.Context) (*Batch, error) {
	now := time.Now()
	b := &Batch{NodeID: c.nodeID}
	if err := c.collectCPU(ctx, b, now); err != nil {
		return nil, err
	}
	if err := c.collectMem(ctx, b, now); err != nil {
		return nil, err
	}
	if err := c.collectLoad(ctx, b, now); err != nil {
		return nil, err
	}
	c.collectDiskUsage(ctx, b, now)
	c.collectDiskIO(ctx, b, now)
	c.collectNetIO(ctx, b, now)
	c.collectFD(b, now)
	return b, nil
}

// collectDiskUsage samples filesystem capacity per mounted partition.
func (c *linuxCollector) collectDiskUsage(ctx context.Context, b *Batch, now time.Time) {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return
	}
	for _, p := range parts {
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil {
			continue // e.g. permission denied on a mountpoint
		}
		labels := map[string]string{"device": p.Device, "mountpoint": p.Mountpoint}
		c.add(b, "disk_total_bytes", float64(u.Total), labels, now)
		c.add(b, "disk_used_bytes", float64(u.Used), labels, now)
		c.add(b, "disk_free_bytes", float64(u.Free), labels, now)
	}
}

// collectDiskIO samples cumulative per-device read/write byte counters.
func (c *linuxCollector) collectDiskIO(ctx context.Context, b *Batch, now time.Time) {
	counters, err := disk.IOCountersWithContext(ctx)
	if err != nil {
		return
	}
	names := make([]string, 0, len(counters))
	for name := range counters {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic sample order
	for _, name := range names {
		io := counters[name]
		labels := map[string]string{"device": name}
		c.add(b, "disk_read_bytes_total", float64(io.ReadBytes), labels, now)
		c.add(b, "disk_write_bytes_total", float64(io.WriteBytes), labels, now)
	}
}

// collectNetIO samples cumulative per-interface sent/received byte
// counters.
func (c *linuxCollector) collectNetIO(ctx context.Context, b *Batch, now time.Time) {
	counters, err := net.IOCountersWithContext(ctx, true)
	if err != nil {
		return
	}
	for _, io := range counters {
		labels := map[string]string{"interface": io.Name}
		c.add(b, "net_bytes_sent_total", float64(io.BytesSent), labels, now)
		c.add(b, "net_bytes_recv_total", float64(io.BytesRecv), labels, now)
	}
}

// collectFD samples the system-wide file descriptor usage from
// /proc/sys/fs/file-nr, whose three fields are: allocated, unused, max.
func (c *linuxCollector) collectFD(b *Batch, now time.Time) {
	data, err := os.ReadFile("/proc/sys/fs/file-nr")
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) != 3 {
		return
	}
	fdOpen, errOpen := strconv.ParseFloat(fields[0], 64)
	fdMax, errMax := strconv.ParseFloat(fields[2], 64)
	if errOpen != nil || errMax != nil {
		return
	}
	c.add(b, "fd_open", fdOpen, nil, now)
	c.add(b, "fd_max", fdMax, nil, now)
}
