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

// Package metrics defines the agent-side metric model and its conversion
// to the Prometheus remote_write wire format (prompb.TimeSeries).
package metrics

import (
	"sort"
	"strings"
	"time"

	"github.com/prometheus/prometheus/prompb"
)

// Defaults for the collection loop, the offline WAL and the control-plane
// TSDB retention / series limits.
const (
	DefaultInterval             = 15 * time.Second
	DefaultWALMaxBytes    int64 = 512 << 20 // 512 MB
	DefaultWALMaxDuration       = 24 * time.Hour
	DefaultRetention            = 15 * 24 * time.Hour // 15 天
	DefaultSeriesLimitPerTarget = 10_000
	DefaultSeriesLimitPerNode   = 50_000
)

// Label names managed by the conversion functions. hostname is carried as
// a regular user label attached by the collector.
const (
	metricNameLabel = "__name__"
	nodeIDLabel     = "node_id"
)

// Sample is one metric observation in the internal representation.
type Sample struct {
	Name      string
	Labels    map[string]string
	Timestamp time.Time
	Value     float64
}

// Batch is a group of samples reported by one node.
type Batch struct {
	NodeID  string
	Target  string
	Samples []Sample
}

// ToTimeSeries converts a Batch to Prometheus remote_write TimeSeries, one
// per Sample. Labels contain __name__, the user labels (including hostname
// when set by the collector) and node_id taken from the Batch; they are
// sorted by name as remote_write expects. Timestamps are millisecond Unix
// epochs.
func ToTimeSeries(b Batch) []*prompb.TimeSeries {
	out := make([]*prompb.TimeSeries, 0, len(b.Samples))
	for _, s := range b.Samples {
		ls := make([]prompb.Label, 0, len(s.Labels)+2)
		ls = append(ls, prompb.Label{Name: metricNameLabel, Value: s.Name})
		for k, v := range s.Labels {
			if k == metricNameLabel || k == nodeIDLabel {
				continue // managed by the batch, not by user labels
			}
			ls = append(ls, prompb.Label{Name: k, Value: v})
		}
		ls = append(ls, prompb.Label{Name: nodeIDLabel, Value: b.NodeID})
		sort.Slice(ls, func(i, j int) bool { return ls[i].Name < ls[j].Name })
		out = append(out, &prompb.TimeSeries{
			Labels: ls,
			Samples: []prompb.Sample{{
				Value:     s.Value,
				Timestamp: s.Timestamp.UnixMilli(),
			}},
		})
	}
	return out
}

// FromTimeSeries is the reverse conversion, used by tests and by the
// control plane to decode incoming batches. __name__ becomes Sample.Name,
// node_id becomes Batch.NodeID, and the remaining labels become
// Sample.Labels (nil when there are none).
func FromTimeSeries(ts []*prompb.TimeSeries) Batch {
	var b Batch
	for _, series := range ts {
		var name string
		var labels map[string]string
		for _, l := range series.Labels {
			switch l.Name {
			case metricNameLabel:
				name = l.Value
			case nodeIDLabel:
				b.NodeID = l.Value
			default:
				if labels == nil {
					labels = make(map[string]string)
				}
				labels[l.Name] = l.Value
			}
		}
		for _, ps := range series.Samples {
			b.Samples = append(b.Samples, Sample{
				Name:      name,
				Labels:    labels,
				Timestamp: time.UnixMilli(ps.Timestamp),
				Value:     ps.Value,
			})
		}
	}
	return b
}

// Downsample reduces the resolution of stale samples before replaying them
// after an outage. Samples with now-Timestamp > minAge are truncated to the
// minute boundary, and only the last sample per series per minute is kept
// (last in input order). Fresher samples are kept unchanged, in their
// original order. The input batch is not modified.
func Downsample(b Batch, minAge time.Duration, now time.Time) Batch {
	out := Batch{NodeID: b.NodeID, Target: b.Target}
	if len(b.Samples) == 0 {
		return out
	}

	type seriesMinute struct {
		series string
		minute int64
	}
	keyOf := func(s Sample) seriesMinute {
		return seriesMinute{
			series: seriesKey(s),
			minute: s.Timestamp.Truncate(time.Minute).Unix(),
		}
	}

	// 第一遍：记录每个（序列，分钟）最后出现的样本下标。
	last := make(map[seriesMinute]int)
	for i, s := range b.Samples {
		if now.Sub(s.Timestamp) > minAge {
			last[keyOf(s)] = i
		}
	}

	// 第二遍：按原顺序输出；超时样本仅保留每分钟的最后一个并对齐时间戳。
	out.Samples = make([]Sample, 0, len(b.Samples))
	for i, s := range b.Samples {
		if now.Sub(s.Timestamp) <= minAge {
			out.Samples = append(out.Samples, s)
			continue
		}
		if last[keyOf(s)] != i {
			continue
		}
		s.Timestamp = s.Timestamp.Truncate(time.Minute)
		out.Samples = append(out.Samples, s)
	}
	return out
}

// seriesKey builds a canonical identity for a series: the metric name plus
// its labels sorted by name. 0xff/0xfe separators cannot appear in valid
// UTF-8 label names or values, so distinct series never collide.
func seriesKey(s Sample) string {
	var sb strings.Builder
	sb.WriteString(s.Name)
	keys := make([]string, 0, len(s.Labels))
	for k := range s.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteByte(0xff)
		sb.WriteString(k)
		sb.WriteByte(0xfe)
		sb.WriteString(s.Labels[k])
	}
	return sb.String()
}
