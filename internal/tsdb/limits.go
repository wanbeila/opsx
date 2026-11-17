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
	"cmp"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/prometheus/prometheus/prompb"
)

// Series-count ceilings (design decision D-20): at most 10k active series
// per scrape target and 50k per node. New series beyond a ceiling are
// dropped before they reach the TSDB.
const (
	DefaultSeriesLimitPerTarget = 10_000
	DefaultSeriesLimitPerNode   = 50_000
)

// SeriesLimiter tracks the active time series reported by each node and
// drops new series once the per-target or per-node ceiling is reached.
// Series already seen are always allowed through, so repeated writes of
// the same series never increase the count. All methods are safe for
// concurrent use.
type SeriesLimiter struct {
	mu        sync.Mutex
	perTarget int
	perNode   int
	nodes     map[string]*nodeSeries
}

// nodeSeries holds the active-series sets of one node, keyed by target.
type nodeSeries struct {
	total   int
	targets map[string]map[string]struct{}
}

// NewSeriesLimiter creates a limiter with the given ceilings. Non-positive
// values select DefaultSeriesLimitPerTarget and DefaultSeriesLimitPerNode
// respectively.
func NewSeriesLimiter(perTarget, perNode int) *SeriesLimiter {
	if perTarget <= 0 {
		perTarget = DefaultSeriesLimitPerTarget
	}
	if perNode <= 0 {
		perNode = DefaultSeriesLimitPerNode
	}
	return &SeriesLimiter{
		perTarget: perTarget,
		perNode:   perNode,
		nodes:     make(map[string]*nodeSeries),
	}
}

// Check filters a remote_write batch for nodeID/target, returning the
// series allowed to be written and the number dropped. A series is
// identified by its normalized label set; repeats of an already-tracked
// series are allowed without counting against the ceilings. New series
// are dropped when the target already holds perTarget series or the node
// already holds perNode series across all of its targets.
func (l *SeriesLimiter) Check(nodeID string, target string, series []*prompb.TimeSeries) (allowed []*prompb.TimeSeries, dropped int) {
	if len(series) == 0 {
		return nil, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	node := l.nodes[nodeID]
	if node == nil {
		node = &nodeSeries{targets: make(map[string]map[string]struct{})}
		l.nodes[nodeID] = node
	}
	seen := node.targets[target]
	if seen == nil {
		seen = make(map[string]struct{})
		node.targets[target] = seen
	}

	allowed = make([]*prompb.TimeSeries, 0, len(series))
	for _, s := range series {
		key := seriesKey(s.Labels)
		if _, ok := seen[key]; ok {
			allowed = append(allowed, s)
			continue
		}
		if len(seen) >= l.perTarget || node.total >= l.perNode {
			dropped++
			continue
		}
		seen[key] = struct{}{}
		node.total++
		allowed = append(allowed, s)
	}
	if dropped > 0 {
		slog.Warn("tsdb: series limit exceeded, dropping new series",
			"node_id", nodeID, "target", target, "dropped", dropped,
			"per_target", l.perTarget, "per_node", l.perNode)
	}
	return allowed, dropped
}

// Reset clears all tracked series of nodeID, e.g. when the node goes
// offline. A subsequent Check starts counting from zero again.
func (l *SeriesLimiter) Reset(nodeID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.nodes, nodeID)
}

// Count returns the number of active series currently tracked for nodeID
// across all of its targets.
func (l *SeriesLimiter) Count(nodeID string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if node := l.nodes[nodeID]; node != nil {
		return node.total
	}
	return 0
}

// seriesKey builds the canonical identity of a series: labels sorted by
// name (then value) joined as "name=value,...". Label order in the
// incoming batch therefore does not affect deduplication.
func seriesKey(ls []prompb.Label) string {
	sorted := slices.Clone(ls)
	slices.SortFunc(sorted, func(a, b prompb.Label) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
	var b strings.Builder
	for i, l := range sorted {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(l.Name)
		b.WriteByte('=')
		b.WriteString(l.Value)
	}
	return b.String()
}