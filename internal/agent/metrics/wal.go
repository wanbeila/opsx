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
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxSegmentBytes caps a single WAL segment: once the current segment
// grows past it, Write closes it and opens a new one.
const maxSegmentBytes int64 = 64 << 20 // 64 MB

// walRecord is the JSONL wire format of one Batch, one object per line:
//
//	{"ts":1700000000,"node_id":"n1","samples":[{"name":"cpu","labels":{"cpu":"0"},"ts_ms":1701111100123,"value":95.2}]}
//
// ts is the write time in Unix seconds; sample timestamps are Unix
// milliseconds, matching prompb.Sample. The read side (replay after an
// outage) decodes the same shape.
type walRecord struct {
	TS      int64       `json:"ts"`
	NodeID  string      `json:"node_id"`
	Target  string      `json:"target,omitempty"`
	Samples []walSample `json:"samples"`
}

type walSample struct {
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels,omitempty"`
	Timestamp int64             `json:"ts_ms"`
	Value     float64           `json:"value"`
}

// walSegment tracks one <epoch_seconds>.jsonl file. modTime is kept in
// memory for the active segment so age eviction does not depend on
// filesystem timestamp granularity or update delays.
type walSegment struct {
	name    string
	epoch   int64
	size    int64
	modTime time.Time
}

// WAL is the agent-side write-ahead log that buffers metric batches while
// the control plane is unreachable. Batches are appended as JSON lines to
// segment files named <epoch_seconds>.jsonl; segments are evicted
// oldest-first when the total size exceeds maxBytes or a segment's age
// exceeds maxDuration. The active segment is never evicted by the size
// limit, so the total may overshoot maxBytes by at most one segment.
// A WAL is safe for concurrent use.
type WAL struct {
	mu          sync.Mutex
	dir         string
	maxBytes    int64
	maxDuration time.Duration
	segments    []walSegment // sorted by epoch ascending
	cur         *os.File     // open handle of the last segment, nil when none
	closed      bool
	sealed      map[string]struct{} // segments pinned until backfill ACK
}

var errWALClosed = errors.New("metrics: WAL is closed")

// OpenWAL opens the WAL in dir, creating the directory if needed, and
// scans existing segment files (sorted by the epoch in their names).
// Segments left over from a previous run that already exceed maxBytes or
// maxDuration are evicted immediately. A limit <= 0 disables that limit.
func OpenWAL(dir string, maxBytes int64, maxDuration time.Duration) (*WAL, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	w := &WAL{dir: dir, maxBytes: maxBytes, maxDuration: maxDuration}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		name := e.Name()
		epoch, err := strconv.ParseInt(strings.TrimSuffix(name, ".jsonl"), 10, 64)
		if err != nil {
			continue // not a WAL segment
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		w.segments = append(w.segments, walSegment{
			name:    name,
			epoch:   epoch,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
	}
	sort.Slice(w.segments, func(i, j int) bool {
		if w.segments[i].epoch != w.segments[j].epoch {
			return w.segments[i].epoch < w.segments[j].epoch
		}
		return w.segments[i].name < w.segments[j].name
	})
	if err := w.evictLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// Write serializes b to JSON and appends it as one line to the current
// segment, opening a new segment when none is open or the current one
// exceeds maxSegmentBytes. Eviction runs before and after the append.
func (w *WAL) Write(b Batch) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errWALClosed
	}

	rec := walRecord{
		TS:      time.Now().Unix(),
		NodeID:  b.NodeID,
		Target:  b.Target,
		Samples: make([]walSample, 0, len(b.Samples)),
	}
	for _, s := range b.Samples {
		rec.Samples = append(rec.Samples, walSample{
			Name:      s.Name,
			Labels:    s.Labels,
			Timestamp: s.Timestamp.UnixMilli(),
			Value:     s.Value,
		})
	}
	data, err := json.Marshal(rec)
	if err != nil {
		slog.Error("metrics: WAL write failed",
			"time", time.Now().UTC(), "reason", err.Error(), "count", len(b.Samples))
		return err
	}
	data = append(data, '\n')

	if err := w.evictLocked(); err != nil {
		return err
	}

	// 当前段超过 64 MB 时轮转；新段名取当前秒，若与末段同名（同秒轮转
	// 或时钟回拨）则递增秒数，保证段名唯一。
	if w.cur != nil && w.segments[len(w.segments)-1].size > maxSegmentBytes {
		if err := w.cur.Close(); err != nil {
			return err
		}
		w.cur = nil
	}
	if w.cur == nil {
		if err := w.openSegmentLocked(time.Now()); err != nil {
			return err
		}
	}
	if _, err := w.cur.Write(data); err != nil {
		slog.Error("metrics: WAL write failed",
			"time", time.Now().UTC(), "reason", err.Error(), "count", len(b.Samples))
		return err
	}
	seg := &w.segments[len(w.segments)-1]
	seg.size += int64(len(data))
	seg.modTime = time.Now()

	return w.evictLocked()
}

// Close closes the current segment file. It is idempotent; subsequent
// Write calls return an error.
func (w *WAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.cur != nil {
		err := w.cur.Close()
		w.cur = nil
		return err
	}
	return nil
}

// rotate closes the active segment so the next Write opens a fresh
// one. Backfill calls it before replaying the backlog: batches buffered
// afterwards land in a new segment that WALReader.Drain never deletes,
// and the sealed files can be removed while the WAL stays open for
// writing (Windows forbids deleting open files).
func (w *WAL) rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rotateLocked()
}

func (w *WAL) rotateLocked() error {
	if w.closed {
		return errWALClosed
	}
	if w.cur != nil {
		err := w.cur.Close()
		w.cur = nil
		return err
	}
	return nil
}

// seal closes the active segment and pins every current segment until
// backfill receives an ACK. New writes open a separate segment that
// eviction and Drain will not mix with the sealed backlog.
func (w *WAL) seal() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.rotateLocked(); err != nil {
		return err
	}
	if w.sealed == nil {
		w.sealed = make(map[string]struct{}, len(w.segments))
	}
	for _, seg := range w.segments {
		w.sealed[seg.name] = struct{}{}
	}
	return nil
}

// unseal releases the pin placed by seal when a replay ends, whether
// or not Drain ran. Unacked segments stay on disk until a later ACK.
func (w *WAL) unseal() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sealed = nil
}

// syncAfterDrain drops bookkeeping for segment files deleted externally
// by WALReader.Drain, so TotalBytes, OldestTimestamp and eviction stay
// accurate after a successful backfill. The active segment, if any, is
// left untouched.
func (w *WAL) syncAfterDrain() {
	w.mu.Lock()
	defer w.mu.Unlock()
	kept := w.segments[:0]
	for _, seg := range w.segments {
		if _, err := os.Stat(filepath.Join(w.dir, seg.name)); err == nil {
			kept = append(kept, seg)
		}
	}
	w.segments = kept
}

// TotalBytes returns the sum of all segment file sizes.
func (w *WAL) TotalBytes() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.totalLocked()
}

// OldestTimestamp returns the timestamp of the first sample in the oldest
// segment, or the zero time when the WAL holds no data.
func (w *WAL) OldestTimestamp() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.segments) == 0 {
		return time.Time{}
	}
	f, err := os.Open(filepath.Join(w.dir, w.segments[0].name))
	if err != nil {
		return time.Time{}
	}
	defer f.Close()

	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			var rec walRecord
			if json.Unmarshal(line, &rec) == nil && len(rec.Samples) > 0 {
				return time.UnixMilli(rec.Samples[0].Timestamp)
			}
		}
		if err != nil {
			return time.Time{}
		}
	}
}

// openSegmentLocked opens a fresh segment as the current one. The caller
// must hold w.mu and have w.cur == nil.
func (w *WAL) openSegmentLocked(now time.Time) error {
	epoch := now.Unix()
	if n := len(w.segments); n > 0 && w.segments[n-1].epoch >= epoch {
		epoch = w.segments[n-1].epoch + 1
	}
	name := strconv.FormatInt(epoch, 10) + ".jsonl"
	path := filepath.Join(w.dir, name)

	var size int64
	if info, err := os.Stat(path); err == nil {
		size = info.Size() // 外部残留的同名文件：计入已有大小
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	w.segments = append(w.segments, walSegment{name: name, epoch: epoch, size: size, modTime: now})
	w.cur = f
	return nil
}

// evictLocked removes expired segments (age > maxDuration, including the
// active one) and then oldest segments while the total exceeds maxBytes.
// The size limit always keeps at least the newest segment. Segments
// pinned by seal are skipped so a replay cannot lose unacked samples,
// while later unsealed segments can still be retained to the limits.
func (w *WAL) evictLocked() error {
	now := time.Now()
	for i := 0; i < len(w.segments); {
		seg := w.segments[i]
		if w.pinnedLocked(seg.name) {
			i++
			continue
		}
		if w.maxDuration > 0 && now.Sub(seg.modTime) > w.maxDuration {
			if err := w.removeSegmentAtLocked(i, "age"); err != nil {
				return err
			}
			continue
		}
		i++
	}
	for w.maxBytes > 0 && len(w.segments) > 1 && w.totalLocked() > w.maxBytes {
		idx := w.oldestUnpinnedLocked(true)
		if idx < 0 {
			return nil
		}
		if err := w.removeSegmentAtLocked(idx, "size"); err != nil {
			return err
		}
	}
	return nil
}

func (w *WAL) pinnedLocked(name string) bool {
	_, pinned := w.sealed[name]
	return pinned
}

// oldestUnpinnedLocked returns the index of the oldest unpinned segment.
// When keepNewest is true the newest segment is never selected, matching
// the size-limit rule that the active file stays.
func (w *WAL) oldestUnpinnedLocked(keepNewest bool) int {
	limit := len(w.segments)
	if keepNewest && limit > 0 {
		limit--
	}
	for i := 0; i < limit; i++ {
		if !w.pinnedLocked(w.segments[i].name) {
			return i
		}
	}
	return -1
}

// removeSegmentAtLocked deletes the segment at idx, closing it first if
// it is the active one.
func (w *WAL) removeSegmentAtLocked(idx int, reason string) error {
	seg := w.segments[idx]
	if w.cur != nil && idx == len(w.segments)-1 {
		if err := w.cur.Close(); err != nil {
			return err
		}
		w.cur = nil
	}
	path := filepath.Join(w.dir, seg.name)
	count := countSegmentSamples(path)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	w.segments = append(w.segments[:idx], w.segments[idx+1:]...)
	slog.Info("metrics: WAL eviction",
		"time", time.Now().UTC(), "reason", reason, "count", count, "segment", seg.name)
	return nil
}

func countSegmentSamples(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	br := bufio.NewReader(f)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			var rec walRecord
			if json.Unmarshal(line, &rec) == nil {
				n += len(rec.Samples)
			}
		}
		if err != nil {
			return n
		}
	}
}

func (w *WAL) totalLocked() int64 {
	var total int64
	for _, seg := range w.segments {
		total += seg.size
	}
	return total
}
