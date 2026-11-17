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
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
