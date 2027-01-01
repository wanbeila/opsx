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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// backfillBatch 构造 n 条新鲜样本（时间戳为 now，不触发两小时降采样），
// 每条带唯一 seq 标签，模拟断线期间积压在 WAL 中的数据。
func backfillBatch(now time.Time, n int) Batch {
	b := Batch{NodeID: "n1", Samples: make([]Sample, 0, n)}
	for i := 0; i < n; i++ {
		b.Samples = append(b.Samples, Sample{
			Name:      "backfill_load",
			Labels:    map[string]string{"seq": strconv.Itoa(i)},
			Timestamp: now,
			Value:     float64(i),
		})
	}
	return b
}

// TestBackfillThrottlesUnderLoad 验证默认限速：10000 条积压样本按
// 1000 samples/s 补传。固定窗口限速器首个窗口立即发送，其余 9 个窗口
// 各等待约 1 秒，总耗时约 9~12 秒（brief 标称值）。
func TestBackfillThrottlesUnderLoad(t *testing.T) {
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})
	p.BackfillRate = DefaultBackfillRate

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(backfillBatch(now, 10_000)))

	start := time.Now()
	require.NoError(t, p.Backfill(context.Background()))
	elapsed := time.Since(start)

	require.GreaterOrEqual(t, elapsed, 9*time.Second, "backfill was not throttled to 1000 samples/s")
	require.LessOrEqual(t, elapsed, 15*time.Second, "backfill far slower than the nominal 9~12s")

	// 全部样本送达，且每个分块不超过限速窗口容量。
	msgs := client.received()
	require.NotEmpty(t, msgs)
	total := 0
	for _, msg := range msgs {
		require.LessOrEqual(t, len(msg.GetTimeseries()), DefaultBackfillRate, "chunk exceeds the rate limit")
		total += len(msg.GetTimeseries())
	}
	require.Equal(t, 10_000, total)

	// 补传成功后 WAL 排空：段文件删除，簿记归零。
	require.Zero(t, wal.TotalBytes())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// TestBackfillRespectsContextCancel 验证补传途中取消 ctx：Backfill
// 及时返回 ctx.Err()，且未完成的积压数据保留在 WAL 中等待下次补传。
func TestBackfillRespectsContextCancel(t *testing.T) {
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})

	// 50000 条样本按默认 1000/s 需要约 50 秒，2 秒时取消必然落在补传途中。
	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(backfillBatch(now, 50_000)))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(2*time.Second, cancel)

	start := time.Now()
	err := p.Backfill(ctx)
	elapsed := time.Since(start)

	require.ErrorIs(t, err, context.Canceled)
	require.GreaterOrEqual(t, elapsed, 2*time.Second)
	require.Less(t, elapsed, 8*time.Second, "Backfill did not return promptly after cancellation")

	// 取消前补传已经开始（读取 WAL 远快于 2 秒）。
	require.NotEmpty(t, client.received())

	// 取消不得丢数据：段文件与簿记都保留，供下次补传重试。
	require.Positive(t, wal.TotalBytes())
	entries, rerr := os.ReadDir(dir)
	require.NoError(t, rerr)
	require.NotEmpty(t, entries)
}

// TestBackfillRateConfigurable 验证 BackfillRate 可配置：设为 2000 时
// 分块容量超过默认 1000，6000 条样本只需 3 个窗口（约 2 秒）。
func TestBackfillRateConfigurable(t *testing.T) {
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})
	p.BackfillRate = 2000

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(backfillBatch(now, 6000)))

	start := time.Now()
	require.NoError(t, p.Backfill(context.Background()))
	elapsed := time.Since(start)

	require.GreaterOrEqual(t, elapsed, 2*time.Second, "custom rate must still throttle")
	require.LessOrEqual(t, elapsed, 6*time.Second)

	msgs := client.received()
	total, maxChunk := 0, 0
	for _, msg := range msgs {
		n := len(msg.GetTimeseries())
		require.LessOrEqual(t, n, 2000, "chunk exceeds the configured rate")
		total += n
		if n > maxChunk {
			maxChunk = n
		}
	}
	require.Equal(t, 6000, total)
	require.Equal(t, 2000, maxChunk, "configured rate should allow chunks larger than the default")

	require.Zero(t, wal.TotalBytes())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func walJSONLNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		name := e.Name()
		if len(name) > 6 && name[len(name)-6:] == ".jsonl" {
			names = append(names, name)
		}
	}
	return names
}

func backfillSampleValues(msgs []*agentv1.MetricsBatch, target, name string) []float64 {
	var values []float64
	for _, msg := range msgs {
		if msg.GetTarget() != target {
			continue
		}
		for _, ts := range msg.GetTimeseries() {
			if labelValue(ts, "__name__") != name {
				continue
			}
			for _, s := range ts.GetSamples() {
				values = append(values, s.GetValue())
			}
		}
	}
	return values
}

// TestBackfillKeepsTargetAcrossSegments writes the same series 3 hours ago
// in one UTC minute across two WAL segments (values 11 then 12) and a
// second target with an independent value. Replay must keep target
// identity, emit only the last value of the minute, and mark the stream
// as backfill.
func TestBackfillKeepsTargetAcrossSegments(t *testing.T) {
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})
	p.BackfillRate = 100_000

	now := time.Now().Truncate(time.Millisecond)
	minute := now.Add(-3 * time.Hour).Truncate(time.Minute)
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "mysql",
		Samples: []Sample{{
			Name: "up", Labels: map[string]string{"job": "db"},
			Timestamp: minute.Add(10 * time.Second), Value: 11,
		}},
	}))
	require.NoError(t, wal.rotate())
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "mysql",
		Samples: []Sample{{
			Name: "up", Labels: map[string]string{"job": "db"},
			Timestamp: minute.Add(40 * time.Second), Value: 12,
		}},
	}))
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "redis",
		Samples: []Sample{{
			Name: "up", Labels: map[string]string{"job": "cache"},
			Timestamp: minute.Add(20 * time.Second), Value: 7,
		}},
	}))
	require.GreaterOrEqual(t, len(walJSONLNames(t, dir)), 2)

	require.NoError(t, p.Backfill(context.Background()))

	msgs := client.received()
	require.NotEmpty(t, msgs)
	require.Equal(t, []float64{12}, backfillSampleValues(msgs, "mysql", "up"))
	require.Equal(t, []float64{7}, backfillSampleValues(msgs, "redis", "up"))

	foundBackfill := false
	for _, md := range client.recordedMetadata() {
		if vals := md.Get("opsx-backfill"); len(vals) > 0 && vals[0] == "1" {
			foundBackfill = true
			break
		}
	}
	require.True(t, foundBackfill, "backfill stream must carry opsx-backfill=1")
}

// TestBackfillAckLoss keeps sealed segments when the ACK is lost, retries
// without leaving two values at the same timestamp, and does not delete a
// segment written while replay was in flight.
func TestBackfillAckLoss(t *testing.T) {
	client := &mockControlClient{failAck: true}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})
	p.BackfillRate = 100_000

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now, Value: 1}},
	}))
	before := walJSONLNames(t, dir)
	require.NotEmpty(t, before)

	var wroteNew bool
	client.onSend = func() {
		if wroteNew {
			return
		}
		wroteNew = true
		_ = wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{Name: "cpu", Timestamp: now.Add(time.Second), Value: 2}},
		})
	}

	err := p.Backfill(context.Background())
	require.Error(t, err)
	afterLoss := walJSONLNames(t, dir)
	require.NotEmpty(t, afterLoss, "ACK loss must keep sealed segments")
	for _, name := range before {
		require.Contains(t, afterLoss, name)
	}
	require.Greater(t, len(afterLoss), len(before), "segment written during replay must remain")

	client.mu.Lock()
	client.failAck = false
	client.onSend = nil
	client.batches = nil
	client.mu.Unlock()

	require.NoError(t, p.Backfill(context.Background()))
	values := backfillSampleValues(client.received(), "agent", "cpu")
	seen := map[float64]int{}
	for _, v := range values {
		seen[v]++
	}
	require.Equal(t, 1, seen[1], "retry must not emit two copies of the original timestamp in one successful replay")
	require.Equal(t, 1, seen[2], "the concurrently written sample must still be replayed")
}

// TestBackfillAckLossReleasesSealForRetention fails a replay ACK, then
// writes past a reduced byte cap. Retention must still evict the oldest
// unsealed segments, while the unacked samples remain until a retry.
func TestBackfillAckLossReleasesSealForRetention(t *testing.T) {
	const maxBytes int64 = 1200
	dir := t.TempDir()
	wal, err := OpenWAL(dir, maxBytes, time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { wal.Close() })

	client := &mockControlClient{failAck: true}
	p := NewPusher(client, fixedCollector{}, wal, pusherTestInterval, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.BackfillRate = 100_000

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now, Value: 1}},
	}))
	unacked := walJSONLNames(t, dir)
	require.NotEmpty(t, unacked)

	require.Error(t, p.Backfill(context.Background()))
	afterLoss := walJSONLNames(t, dir)
	for _, name := range unacked {
		require.Contains(t, afterLoss, name, "lost ACK must keep unacked samples for retry")
	}

	client.mu.Lock()
	client.failAck = false
	client.batches = nil
	client.mu.Unlock()
	require.NoError(t, p.Backfill(context.Background()))
	require.Contains(t, backfillSampleValues(client.received(), "agent", "cpu"), 1.0, "retry must still replay the unacked sample")

	client.mu.Lock()
	client.failAck = true
	client.batches = nil
	client.mu.Unlock()
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now.Add(time.Second), Value: 1}},
	}))
	unacked = walJSONLNames(t, dir)
	require.NotEmpty(t, unacked)
	require.Error(t, p.Backfill(context.Background()))
	afterLoss = walJSONLNames(t, dir)
	for _, name := range unacked {
		require.Contains(t, afterLoss, name, "lost ACK must keep unacked samples for retry")
	}

	pad := strings.Repeat("x", 400)
	var firstUnsealed string
	for i := 0; i < 6; i++ {
		require.NoError(t, wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{
				Name: "cpu", Labels: map[string]string{"pad": pad},
				Timestamp: now.Add(time.Duration(i+1) * time.Second), Value: float64(i + 2),
			}},
		}))
		require.NoError(t, wal.rotate())
		if i == 0 {
			for _, name := range walJSONLNames(t, dir) {
				found := false
				for _, sealed := range unacked {
					if name == sealed {
						found = true
						break
					}
				}
				if !found {
					firstUnsealed = name
					break
				}
			}
		}
	}
	require.NotEmpty(t, firstUnsealed)

	remaining := walJSONLNames(t, dir)
	require.NotEmpty(t, remaining)
	newest := remaining[len(remaining)-1]
	info, err := os.Stat(filepath.Join(dir, newest))
	require.NoError(t, err)
	require.LessOrEqual(t, wal.TotalBytes(), maxBytes+info.Size(), "retention must resume after a lost ACK")
	require.NotContains(t, remaining, firstUnsealed, "oldest unsealed segment must be evicted past the byte cap")

	client.mu.Lock()
	client.failAck = false
	client.batches = nil
	client.mu.Unlock()

	require.NoError(t, p.Backfill(context.Background()))
	require.NotEmpty(t, client.received(), "retry must still replay samples that retention kept")
}

// TestBackfillKeepsConcurrentWritesAfterRotation seals a near-cap WAL, then
// writes and rotates a concurrent segment while replay is in flight. Size
// eviction must not drop that unsealed segment; the WAL may overshoot until
// the replay unseals.
func TestBackfillKeepsConcurrentWritesAfterRotation(t *testing.T) {
	const maxBytes int64 = 1200
	dir := t.TempDir()
	wal, err := OpenWAL(dir, maxBytes, time.Hour)
	require.NoError(t, err)
	t.Cleanup(func() { wal.Close() })

	client := &mockControlClient{failAck: true}
	p := NewPusher(client, fixedCollector{}, wal, pusherTestInterval, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.BackfillRate = 100_000

	now := time.Now().Truncate(time.Millisecond)
	pad := strings.Repeat("x", 400)
	for i := 0; i < 3; i++ {
		require.NoError(t, wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{
				Name: "cpu", Labels: map[string]string{"pad": pad},
				Timestamp: now.Add(time.Duration(i) * time.Second), Value: float64(i + 1),
			}},
		}))
		require.NoError(t, wal.rotate())
	}
	sealed := walJSONLNames(t, dir)
	require.GreaterOrEqual(t, len(sealed), 2)
	require.Greater(t, wal.TotalBytes(), maxBytes/2, "WAL must be near the byte cap before replay")

	var concurrent string
	var writeErr error
	client.onSend = func() {
		if concurrent != "" || writeErr != nil {
			return
		}
		writeErr = wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{
				Name: "cpu", Labels: map[string]string{"pad": pad, "phase": "live"},
				Timestamp: now.Add(10 * time.Second), Value: 99,
			}},
		})
		if writeErr != nil {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			writeErr = err
			return
		}
		for _, e := range entries {
			name := e.Name()
			if len(name) <= 6 || name[len(name)-6:] != ".jsonl" {
				continue
			}
			found := false
			for _, sealedName := range sealed {
				if name == sealedName {
					found = true
					break
				}
			}
			if !found {
				concurrent = name
				break
			}
		}
		if concurrent == "" {
			writeErr = os.ErrNotExist
			return
		}
		if err := wal.rotate(); err != nil {
			writeErr = err
			return
		}
		writeErr = wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{
				Name: "cpu", Labels: map[string]string{"pad": pad, "phase": "rotated"},
				Timestamp: now.Add(11 * time.Second), Value: 100,
			}},
		})
	}

	require.Error(t, p.Backfill(context.Background()))
	require.NoError(t, writeErr)
	require.NotEmpty(t, concurrent, "replay must write a concurrent segment")

	remaining := walJSONLNames(t, dir)
	require.Contains(t, remaining, concurrent, "concurrent segment written during replay must remain after rotation")
	for _, name := range sealed {
		require.Contains(t, remaining, name, "sealed backlog must remain after a lost ACK")
	}
}

// TestBackfillSealScanWindowKeepsNewSegment writes a new segment after seal
// and before the reader scans. Replay must ignore that segment, Drain must
// not delete it, and a later backfill must still deliver the new sample.
func TestBackfillSealScanWindowKeepsNewSegment(t *testing.T) {
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})
	p.BackfillRate = 100_000

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, wal.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now, Value: 1}},
	}))
	before := walJSONLNames(t, dir)
	require.NotEmpty(t, before)

	testBackfillAfterSeal = func() {
		_ = wal.Write(Batch{
			NodeID: "n1", Target: "agent",
			Samples: []Sample{{Name: "cpu", Timestamp: now.Add(time.Second), Value: 2}},
		})
	}
	t.Cleanup(func() { testBackfillAfterSeal = nil })

	require.NoError(t, p.Backfill(context.Background()))
	require.Equal(t, []float64{1}, backfillSampleValues(client.received(), "agent", "cpu"))

	after := walJSONLNames(t, dir)
	require.NotEmpty(t, after, "segment written between seal and scan must remain")
	for _, name := range before {
		require.NotContains(t, after, name, "sealed segments must be drained after ACK")
	}

	testBackfillAfterSeal = nil
	client.mu.Lock()
	client.batches = nil
	client.mu.Unlock()
	require.NoError(t, p.Backfill(context.Background()))
	require.Equal(t, []float64{2}, backfillSampleValues(client.received(), "agent", "cpu"))
}
