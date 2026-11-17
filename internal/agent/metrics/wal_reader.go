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
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WALReader is the read side of the offline WAL: after an outage it
// decodes the buffered segments back into Batches, downsamples stale
// samples (D-17: data older than the threshold is reduced to one point
// per minute) and hands them to the backfill path. Once the replayed
// data has been accepted by the control plane, Drain deletes exactly the
// segments that were read. A WALReader is safe for concurrent use.
type WALReader struct {
	mu       sync.Mutex
	dir      string
	segments []string // segment file names at construction, epoch ascending
	read     []string // segments fully read by the last successful ReadAll
}

// NewWALReader scans dir for WAL segment files (<epoch_seconds>.jsonl)
// and sorts them by the epoch in their names. A missing directory is
// treated as an empty WAL; files that do not match the segment naming
// scheme are ignored.
func NewWALReader(dir string) (*WALReader, error) {
	r := &WALReader{dir: dir}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return nil, err
	}
	type seg struct {
		name  string
		epoch int64
	}
	segs := make([]seg, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		epoch, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".jsonl"), 10, 64)
		if err != nil {
			continue // not a WAL segment
		}
		segs = append(segs, seg{name: e.Name(), epoch: epoch})
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].epoch != segs[j].epoch {
			return segs[i].epoch < segs[j].epoch
		}
		return segs[i].name < segs[j].name
	})
	for _, s := range segs {
		r.segments = append(r.segments, s.name)
	}
	return r, nil
}

// ReadAll decodes every segment into Batches, one per JSONL line, and
// applies Downsample with the given threshold relative to now. The
// returned batches are sorted by their earliest sample timestamp;
// batches left empty after downsampling are omitted, and corrupt or
// truncated lines are skipped so a single bad line cannot wedge replay.
//
// Only a fully successful read marks segments as read. When ctx is
// cancelled, ReadAll returns ctx.Err() and nothing is marked, so a
// subsequent Drain never deletes data whose replay did not complete.
func (r *WALReader) ReadAll(ctx context.Context, now time.Time, downsampleAfter time.Duration) ([]Batch, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.read = nil
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var batches []Batch
	read := make([]string, 0, len(r.segments))
	for _, name := range r.segments {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.Open(filepath.Join(r.dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue // evicted by the WAL writer since the scan
			}
			return nil, err
		}
		segBatches, readErr := readSegment(ctx, f, now, downsampleAfter)
		closeErr := f.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		batches = append(batches, segBatches...)
		read = append(read, name)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 按批内最早样本时间稳定排序（段按写入时间排序，样本时间未必一致）。
	keys := make([]time.Time, len(batches))
	for i, b := range batches {
		keys[i] = earliestSample(b)
	}
	order := make([]int, len(batches))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return keys[order[a]].Before(keys[order[b]])
	})
	out := make([]Batch, len(batches))
	for i, j := range order {
		out[i] = batches[j]
	}

	r.read = read
	return out, nil
}

// Drain deletes the segment files fully read by the last successful
// ReadAll, after the replayed batches have been accepted by the control
// plane. It is a no-op when no read succeeded (in particular after a
// cancelled ReadAll), so unread data is never deleted. Segments already
// removed by the WAL writer's eviction are tolerated. On error or ctx
// cancellation the remaining files are kept for a later retry.
func (r *WALReader) Drain(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for i, name := range r.read {
		if err := ctx.Err(); err != nil {
			r.read = r.read[i:]
			return err
		}
		if err := os.Remove(filepath.Join(r.dir, name)); err != nil && !os.IsNotExist(err) {
			r.read = r.read[i:]
			return err
		}
	}
	r.read = nil
	return nil
}

// readSegment decodes one segment file line by line. The WAL writer
// always terminates records with '\n'; a trailing partial line (crash
// truncation) fails to unmarshal and is skipped like any corrupt line.
func readSegment(ctx context.Context, f *os.File, now time.Time, downsampleAfter time.Duration) ([]Batch, error) {
	var batches []Batch
	br := bufio.NewReader(f)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var rec walRecord
			if json.Unmarshal(line, &rec) == nil {
				b := Downsample(batchFromRecord(rec), downsampleAfter, now)
				if len(b.Samples) > 0 {
					batches = append(batches, b)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return batches, nil
			}
			return nil, err
		}
	}
}

// batchFromRecord converts one JSONL record to the internal Batch
// representation; sample timestamps are Unix milliseconds on the wire.
func batchFromRecord(rec walRecord) Batch {
	b := Batch{NodeID: rec.NodeID, Samples: make([]Sample, 0, len(rec.Samples))}
	for _, s := range rec.Samples {
		b.Samples = append(b.Samples, Sample{
			Name:      s.Name,
			Labels:    s.Labels,
			Timestamp: time.UnixMilli(s.Timestamp),
			Value:     s.Value,
		})
	}
	return b
}

// earliestSample returns the minimum sample timestamp of a non-empty
// batch, used as the batch's sort key.
func earliestSample(b Batch) time.Time {
	t := b.Samples[0].Timestamp
	for _, s := range b.Samples[1:] {
		if s.Timestamp.Before(t) {
			t = s.Timestamp
		}
	}
	return t
}
