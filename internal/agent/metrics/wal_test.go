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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func walTestBatch(ts time.Time) Batch {
	return Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu_usage_idle", Labels: map[string]string{"cpu": "0"}, Timestamp: ts, Value: 95.2},
			{Name: "mem_used_bytes", Timestamp: ts.Add(time.Second), Value: 1 << 30},
		},
	}
}

// walTestLines 读取目录下所有段文件，返回总行数。
func walTestLines(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	n := 0
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		require.NoError(t, err)
		n += len(strings.Split(strings.TrimSpace(string(data)), "\n"))
	}
	return n
}

func TestWALWriteAndReadBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wal") // 目录不存在时应自动创建
	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)

	// 空 WAL。
	require.Equal(t, int64(0), w.TotalBytes())
	require.True(t, w.OldestTimestamp().IsZero())

	ts := time.Unix(1700000000, 123000000)
	b := walTestBatch(ts)
	require.NoError(t, w.Write(b))
	require.NoError(t, w.Write(b)) // 追加第二行
	require.Greater(t, w.TotalBytes(), int64(0))
	require.True(t, w.OldestTimestamp().Equal(ts))

	// 段文件存在，命名为 <epoch_seconds>.jsonl，每行一个 JSON 对象。
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	name := entries[0].Name()
	require.True(t, strings.HasSuffix(name, ".jsonl"))
	epoch, err := strconv.ParseInt(strings.TrimSuffix(name, ".jsonl"), 10, 64)
	require.NoError(t, err)
	require.InDelta(t, time.Now().Unix(), epoch, 2)

	data, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 2)
	for _, line := range lines {
		var rec walRecord
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		require.Equal(t, "n1", rec.NodeID)
		require.InDelta(t, time.Now().Unix(), rec.TS, 2)
		require.Len(t, rec.Samples, 2)
		require.Equal(t, "cpu_usage_idle", rec.Samples[0].Name)
		require.Equal(t, map[string]string{"cpu": "0"}, rec.Samples[0].Labels)
		require.Equal(t, ts.UnixMilli(), rec.Samples[0].Timestamp)
		require.Equal(t, 95.2, rec.Samples[0].Value)
		require.Equal(t, "mem_used_bytes", rec.Samples[1].Name)
		require.Equal(t, float64(1<<30), rec.Samples[1].Value)
	}
	require.Equal(t, int64(len(data)), w.TotalBytes())

	// Close 幂等；关闭后 Write 报错。
	require.NoError(t, w.Close())
	require.NoError(t, w.Close())
	require.Error(t, w.Write(b))

	// 重新打开能扫描已有段；新写入开启新段，旧数据仍可读出。
	w2, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	defer w2.Close()
	require.Equal(t, int64(len(data)), w2.TotalBytes())
	require.True(t, w2.OldestTimestamp().Equal(ts))
	require.NoError(t, w2.Write(b))
	require.Equal(t, 3, walTestLines(t, dir))
	require.True(t, w2.OldestTimestamp().Equal(ts))
}

func TestWALEvictsOldestWhenFull(t *testing.T) {
	dir := t.TempDir()
	const maxBytes int64 = 1024
	now := time.Now().Unix()

	// 预置 3 个旧段（各约 600B，总和 > 1KB），让大小淘汰有最旧段可删。
	seedNames := make([]string, 0, 3)
	for i := 3; i >= 1; i-- {
		rec := walRecord{
			TS:     now - int64(i),
			NodeID: "n1",
			Samples: []walSample{{
				Name:      "cpu",
				Labels:    map[string]string{"pad": strings.Repeat("x", 500)},
				Timestamp: (now - int64(i)) * 1000,
				Value:     1,
			}},
		}
		data, err := json.Marshal(rec)
		require.NoError(t, err)
		name := fmt.Sprintf("%d.jsonl", now-int64(i))
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644))
		seedNames = append(seedNames, name)
	}

	w, err := OpenWAL(dir, maxBytes, time.Hour)
	require.NoError(t, err)
	defer w.Close()
	// 打开时即淘汰：3 个旧段删到总大小不超过上限。
	require.LessOrEqual(t, w.TotalBytes(), maxBytes)

	b := walTestBatch(time.Unix(now, 0))
	for i := 0; i < 20; i++ {
		require.NoError(t, w.Write(b))
	}

	// 旧段全部被淘汰，只剩当前段；总大小不超过上限 + 一个段。
	// 先 Close：Windows 上未关闭文件的目录项大小不会更新。
	require.NoError(t, w.Close())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	for _, name := range seedNames {
		require.NoFileExists(t, filepath.Join(dir, name))
	}
	info, err := entries[0].Info()
	require.NoError(t, err)
	require.Equal(t, info.Size(), w.TotalBytes())
	require.LessOrEqual(t, w.TotalBytes(), maxBytes+info.Size())
	require.Equal(t, 20, walTestLines(t, dir))
}

func TestWALEvictsByAge(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWAL(dir, DefaultWALMaxBytes, time.Millisecond)
	require.NoError(t, err)
	b := walTestBatch(time.Unix(1000, 0))
	require.NoError(t, w.Write(b))
	require.Greater(t, w.TotalBytes(), int64(0))
	require.NoError(t, w.Close())

	time.Sleep(50 * time.Millisecond) // 远超 1ms 过期时间

	// 重新打开：过期的旧段应被清理。
	w2, err := OpenWAL(dir, DefaultWALMaxBytes, time.Millisecond)
	require.NoError(t, err)
	defer w2.Close()
	require.Equal(t, int64(0), w2.TotalBytes())
	require.True(t, w2.OldestTimestamp().IsZero())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)

	// 新写入产生新段。
	require.NoError(t, w2.Write(b))
	require.Greater(t, w2.TotalBytes(), int64(0))
	require.Equal(t, 1, walTestLines(t, dir))

	// 持续运行的 WAL：当前段过期后，下一次写入会将其清理并替换为新段。
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, w2.Write(b))
	require.Equal(t, 1, walTestLines(t, dir))
}

// TestWALRetentionBoundary covers the 24h age edge, a reduced byte cap,
// and readability of WAL lines written without a target field.
func TestWALRetentionBoundary(t *testing.T) {
	require.Equal(t, int64(512<<20), DefaultWALMaxBytes)
	require.Equal(t, 1000, DefaultBackfillRate)

	dir := t.TempDir()
	now := time.Now()
	keepEpoch := now.Add(-DefaultWALMaxDuration + time.Second).Unix()
	dropEpoch := now.Add(-DefaultWALMaxDuration - time.Second).Unix()

	writeSeg := func(epoch int64, value float64, mod time.Time) string {
		t.Helper()
		rec := walRecord{
			TS: epoch, NodeID: "n1",
			Samples: []walSample{{Name: "cpu", Timestamp: epoch * 1000, Value: value}},
		}
		data, err := json.Marshal(rec)
		require.NoError(t, err)
		name := fmt.Sprintf("%d.jsonl", epoch)
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, append(data, '\n'), 0o644))
		require.NoError(t, os.Chtimes(path, mod, mod))
		return name
	}

	keepName := writeSeg(keepEpoch, 1, now.Add(-DefaultWALMaxDuration+time.Second))
	dropName := writeSeg(dropEpoch, 2, now.Add(-DefaultWALMaxDuration-time.Second))

	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(dir, keepName), "segment younger than 24h must stay")
	require.NoFileExists(t, filepath.Join(dir, dropName), "segment older than 24h must be evicted")
	require.NoError(t, w.Close())

	// Reduced byte cap: oldest segments are dropped first.
	byteDir := t.TempDir()
	const maxBytes int64 = 800
	seedNow := time.Now().Unix()
	var oldest string
	for i := 3; i >= 1; i-- {
		rec := walRecord{
			TS: seedNow - int64(i), NodeID: "n1",
			Samples: []walSample{{
				Name: "cpu", Labels: map[string]string{"pad": strings.Repeat("x", 400)},
				Timestamp: (seedNow - int64(i)) * 1000, Value: float64(i),
			}},
		}
		data, err := json.Marshal(rec)
		require.NoError(t, err)
		name := fmt.Sprintf("%d.jsonl", seedNow-int64(i))
		require.NoError(t, os.WriteFile(filepath.Join(byteDir, name), append(data, '\n'), 0o644))
		if i == 3 {
			oldest = name
		}
	}
	bw, err := OpenWAL(byteDir, maxBytes, time.Hour)
	require.NoError(t, err)
	require.LessOrEqual(t, bw.TotalBytes(), maxBytes)
	require.NoFileExists(t, filepath.Join(byteDir, oldest))
	require.NoError(t, bw.Close())

	// Old format: no target field, still readable.
	legacyDir := t.TempDir()
	legacy := []byte(`{"ts":1700000000,"node_id":"n1","samples":[{"name":"cpu","ts_ms":1700000000000,"value":3}]}` + "\n")
	require.NoError(t, os.WriteFile(filepath.Join(legacyDir, "1700000000.jsonl"), legacy, 0o644))
	lw, err := OpenWAL(legacyDir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.Greater(t, lw.TotalBytes(), int64(0))
	require.NoError(t, lw.Close())

	r, err := NewWALReader(legacyDir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Unix(1700000000, 0), 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, 3.0, batches[0].Samples[0].Value)

	// Out-of-window samples must be dropped so a later batch can still replay.
	oooDir := t.TempDir()
	replayNow := time.Now().Truncate(time.Millisecond)
	walReaderSeedSegment(t, oooDir, replayNow.Unix(), walRecord{
		TS: replayNow.Unix(), NodeID: "n1", Target: "agent",
		Samples: []walSample{
			{Name: "cpu", Timestamp: replayNow.Add(-25 * time.Hour).UnixMilli(), Value: 1},
			{Name: "cpu", Timestamp: replayNow.Add(-time.Minute).UnixMilli(), Value: 2},
		},
	})
	or, err := NewWALReader(oooDir)
	require.NoError(t, err)
	kept, err := or.ReadAll(context.Background(), replayNow, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, kept, 1)
	require.Len(t, kept[0].Samples, 1)
	require.Equal(t, 2.0, kept[0].Samples[0].Value)
}
