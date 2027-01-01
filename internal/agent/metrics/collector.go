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
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

// Collector gathers one batch of host metric samples. Implementations must
// be safe for sequential use: the collection loop calls Collect from a
// single goroutine, and the collector keeps the previous CPU snapshot
// between calls to compute usage deltas.
type Collector interface {
	Collect(ctx context.Context) (*Batch, error)
}

// NewHostCollector returns a host metrics Collector for the current
// platform. Every sample carries the fixed labels node_id and hostname.
// Linux collects CPU, memory, load, disk, network and file descriptors;
// other platforms collect CPU, memory and load only.
func NewHostCollector(nodeID, hostname string) Collector {
	return newHostCollector(nodeID, hostname)
}

// baseCollector implements the platform-independent part of host
// collection: identity labels plus CPU, memory and load sampling.
type baseCollector struct {
	nodeID   string
	hostname string
	prevCPU  []cpu.TimesStat
}

// add appends one sample, attaching the fixed node_id / hostname labels.
// node_id is also carried by Batch.NodeID; ToTimeSeries deduplicates it.
func (c *baseCollector) add(b *Batch, name string, value float64, labels map[string]string, now time.Time) {
	ls := make(map[string]string, len(labels)+2)
	ls["node_id"] = c.nodeID
	ls["hostname"] = c.hostname
	for k, v := range labels {
		ls[k] = v
	}
	b.Samples = append(b.Samples, Sample{
		Name:      name,
		Labels:    ls,
		Timestamp: now,
		Value:     value,
	})
}

// collectCPU samples per-CPU idle/user/system percentages. Percentages are
// computed from the delta to the previous Collect; the first call reports
// the average since boot. CPUs without an elapsed-time delta are skipped.
func (c *baseCollector) collectCPU(ctx context.Context, b *Batch, now time.Time) error {
	times, err := cpu.TimesWithContext(ctx, true)
	if err != nil {
		return fmt.Errorf("metrics: cpu times: %w", err)
	}
	prev := make(map[string]cpu.TimesStat, len(c.prevCPU))
	for _, t := range c.prevCPU {
		prev[t.CPU] = t
	}
	for _, t := range times {
		idle, user, system, ok := cpuPercents(prev[t.CPU], t)
		if !ok {
			continue
		}
		// Linux names CPUs "0", "1", ...; Windows "cpu0", "cpu1", ...
		// Normalize to the node_exporter style numeric label.
		labels := map[string]string{"cpu": strings.TrimPrefix(t.CPU, "cpu")}
		c.add(b, "cpu_usage_idle", idle, labels, now)
		c.add(b, "cpu_usage_user", user, labels, now)
		c.add(b, "cpu_usage_system", system, labels, now)
	}
	c.prevCPU = times
	return nil
}

// cpuPercents derives idle/user/system percentages from two per-CPU time
// snapshots. ok is false when no time elapsed between them, so no
// percentage can be derived. A zero prev means "since boot".
func cpuPercents(prev, cur cpu.TimesStat) (idle, user, system float64, ok bool) {
	total := cpuTotal(cur) - cpuTotal(prev)
	if total <= 0 {
		return 0, 0, 0, false
	}
	scale := 100 / total
	return clampPercent((cur.Idle - prev.Idle) * scale),
		clampPercent((cur.User - prev.User) * scale),
		clampPercent((cur.System - prev.System) * scale),
		true
}

// clampPercent keeps a derived CPU percentage inside [0, 100]. Host
// counters can disagree by a few ulps, which would otherwise report idle
// slightly above 100 and make busy CPU (100 - idle) negative.
func clampPercent(v float64) float64 {
	return math.Min(100, math.Max(0, v))
}

// cpuTotal sums the accounted CPU time components. Guest/GuestNice are
// excluded because Linux already includes them in User/Nice.
func cpuTotal(t cpu.TimesStat) float64 {
	return t.User + t.System + t.Idle + t.Nice + t.Iowait + t.Irq + t.Softirq + t.Steal
}

// collectMem samples memory sizes in bytes.
func (c *baseCollector) collectMem(ctx context.Context, b *Batch, now time.Time) error {
	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return fmt.Errorf("metrics: memory: %w", err)
	}
	c.add(b, "mem_total_bytes", float64(vm.Total), nil, now)
	c.add(b, "mem_free_bytes", float64(vm.Free), nil, now)
	c.add(b, "mem_available_bytes", float64(vm.Available), nil, now)
	c.add(b, "mem_used_bytes", float64(vm.Used), nil, now)
	return nil
}

// collectLoad samples the 1/5/15 minute load averages.
func (c *baseCollector) collectLoad(ctx context.Context, b *Batch, now time.Time) error {
	avg, err := load.AvgWithContext(ctx)
	if err != nil {
		return fmt.Errorf("metrics: load: %w", err)
	}
	c.add(b, "load1", avg.Load1, nil, now)
	c.add(b, "load5", avg.Load5, nil, now)
	c.add(b, "load15", avg.Load15, nil, now)
	return nil
}
