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
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// walReaderSeedSegment 手工写入一个段文件，每行一个 walRecord。
func walReaderSeedSegment(t *testing.T, dir string, epoch int64, recs ...walRecord) string {
	t.Helper()
	var data []byte
	for _, rec := range recs {
		line, err := json.Marshal(rec)
		require.NoError(t, err)
		data = append(data, line...)
		data = append(data, '\n')
	}
	name := fmt.Sprintf("%d.jsonl", epoch)
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o644))
	return name
}

func TestWALReaderReadsAllSegments(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond) // JSONL 时间戳精度为毫秒

	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{
		{Name: "cpu", Labels: map[string]string{"cpu": "0"}, Timestamp: now.Add(-10 * time.Second), Value: 1},
	}}))
	require.NoError(t, w.Close())

	// 手工追加第二个段（更晚的 epoch），含两行；再放两个非段文件干扰扫描。
	epoch := time.Now().Unix() + 1
	walReaderSeedSegment(t, dir, epoch,
		walRecord{TS: epoch, NodeID: "n2", Samples: []walSample{
			{Name: "mem", Timestamp: now.Add(-5 * time.Second).UnixMilli(), Value: 2},
		}},
		walRecord{TS: epoch, NodeID: "n1", Samples: []walSample{
			{Name: "cpu", Labels: map[string]string{"cpu": "1"}, Timestamp: now.UnixMilli(), Value: 3},
		}},
	)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "abc.jsonl"), []byte("ignore me"), 0o644))

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 3)

	// 按样本时间升序：-10s、-5s、now；标签与值完整还原。
	require.Equal(t, "n1", batches[0].NodeID)
	require.Equal(t, 1.0, batches[0].Samples[0].Value)
	require.Equal(t, map[string]string{"cpu": "0"}, batches[0].Samples[0].Labels)
	require.True(t, batches[0].Samples[0].Timestamp.Equal(now.Add(-10*time.Second)))
	require.Equal(t, "n2", batches[1].NodeID)
	require.Equal(t, 2.0, batches[1].Samples[0].Value)
	require.True(t, batches[1].Samples[0].Timestamp.Equal(now.Add(-5*time.Second)))
	require.Equal(t, "n1", batches[2].NodeID)
	require.Equal(t, 3.0, batches[2].Samples[0].Value)
	require.Equal(t, map[string]string{"cpu": "1"}, batches[2].Samples[0].Labels)
	require.True(t, batches[2].Samples[0].Timestamp.Equal(now))

	// ReadAll 只读不删。
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 4)
}

func TestWALReaderDownsamplesOld(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0) // 固定基准（秒位 :20），便于分钟对齐断言
	old := now.Add(-3 * time.Hour)

	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{
		{Name: "cpu", Timestamp: old.Add(10 * time.Second), Value: 1}, // 与下一条同分钟，应被丢弃
		{Name: "cpu", Timestamp: old.Add(20 * time.Second), Value: 2}, // 同分钟最后一条，保留并对齐
		{Name: "cpu", Timestamp: old.Add(90 * time.Second), Value: 3}, // 下一分钟，保留并对齐
		{Name: "mem", Timestamp: old.Add(15 * time.Second), Value: 4}, // 不同序列，保留并对齐
		{Name: "cpu", Timestamp: now.Add(-time.Minute), Value: 5},     // 新鲜样本，原样保留
	}}))
	require.NoError(t, w.Close())

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	got := batches[0].Samples
	require.Len(t, got, 4)

	minute := old.Truncate(time.Minute)
	require.Equal(t, "cpu", got[0].Name)
	require.Equal(t, 2.0, got[0].Value)
	require.True(t, got[0].Timestamp.Equal(minute))
	require.Equal(t, "cpu", got[1].Name)
	require.Equal(t, 3.0, got[1].Value)
	require.True(t, got[1].Timestamp.Equal(minute.Add(time.Minute)))
	require.Equal(t, "mem", got[2].Name)
	require.Equal(t, 4.0, got[2].Value)
	require.True(t, got[2].Timestamp.Equal(minute))
	require.Equal(t, 5.0, got[3].Value)
	require.True(t, got[3].Timestamp.Equal(now.Add(-time.Minute)))

	// 超时样本全部对齐到分钟边界。
	for _, s := range got[:3] {
		require.Equal(t, int64(0), s.Timestamp.Unix()%60)
	}
}

func TestWALReaderDrainDeletesFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond)

	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{
		{Name: "cpu", Timestamp: now, Value: 1},
	}}))
	require.NoError(t, w.Close())

	r, err := NewWALReader(dir)
	require.NoError(t, err)

	// 未读取就 Drain：不删任何文件。
	require.NoError(t, r.Drain(context.Background()))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)

	// ReadAll 之后新写入的段不属于已读数据，Drain 不应删除。
	newName := walReaderSeedSegment(t, dir, time.Now().Unix()+10, walRecord{
		TS: time.Now().Unix(), NodeID: "n1",
		Samples: []walSample{{Name: "cpu", Timestamp: now.UnixMilli(), Value: 2}},
	})

	require.NoError(t, r.Drain(context.Background()))
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, newName, entries[0].Name())

	// 再次 Drain 幂等；新段仍可被新的 reader 读出并清理。
	require.NoError(t, r.Drain(context.Background()))
	r2, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err = r2.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, 2.0, batches[0].Samples[0].Value)
	require.NoError(t, r2.Drain(context.Background()))
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestWALReaderCancelKeepsData(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond)

	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{
		{Name: "cpu", Timestamp: now, Value: 1},
	}}))
	require.NoError(t, w.Close())

	r, err := NewWALReader(dir)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.ReadAll(ctx, now, 2*time.Hour)
	require.ErrorIs(t, err, context.Canceled)

	// 取消的读取不标记已读：Drain 不删数据。
	require.NoError(t, r.Drain(context.Background()))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	// 重新读取成功后可以正常 Drain。
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.NoError(t, r.Drain(context.Background()))
	entries, err = os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestWALReaderSortsBatchesBySampleTime(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond)

	// 段按 epoch 升序，但样本时间乱序：输出应按批内最早样本时间排序。
	walReaderSeedSegment(t, dir, 1000, walRecord{TS: 1000, NodeID: "n1", Samples: []walSample{
		{Name: "cpu", Timestamp: now.UnixMilli(), Value: 3},
	}})
	walReaderSeedSegment(t, dir, 1001, walRecord{TS: 1001, NodeID: "n1", Samples: []walSample{
		{Name: "cpu", Timestamp: now.Add(-2 * time.Minute).UnixMilli(), Value: 1},
	}})
	walReaderSeedSegment(t, dir, 1002, walRecord{TS: 1002, NodeID: "n1", Samples: []walSample{
		{Name: "cpu", Timestamp: now.Add(-time.Minute).UnixMilli(), Value: 2},
	}})

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 3)
	require.Equal(t, 1.0, batches[0].Samples[0].Value)
	require.Equal(t, 2.0, batches[1].Samples[0].Value)
	require.Equal(t, 3.0, batches[2].Samples[0].Value)
}

func TestWALReaderSkipsCorruptLines(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Millisecond)

	rec := walRecord{TS: now.Unix(), NodeID: "n1", Samples: []walSample{
		{Name: "cpu", Timestamp: now.UnixMilli(), Value: 1},
	}}
	line, err := json.Marshal(rec)
	require.NoError(t, err)
	data := append([]byte("{corrupt\n"), line...)
	data = append(data, '\n')
	data = append(data, []byte(`{"ts":123,"node_id":"n1","samples":[`)...) // 崩溃截断的末行
	require.NoError(t, os.WriteFile(filepath.Join(dir, "1000.jsonl"), data, 0o644))

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, 1.0, batches[0].Samples[0].Value)
}

func TestWALReaderEmptyAndMissingDir(t *testing.T) {
	// 目录不存在视为空 WAL。
	r, err := NewWALReader(filepath.Join(t.TempDir(), "missing"))
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	require.Empty(t, batches)
	require.NoError(t, r.Drain(context.Background()))

	// 空目录同样返回空。
	r, err = NewWALReader(t.TempDir())
	require.NoError(t, err)
	batches, err = r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	require.Empty(t, batches)
	require.NoError(t, r.Drain(context.Background()))
}

// TestWALReaderKeepsLastAcrossSegments merges the same series across two
// segments in one UTC minute older than two hours and keeps the last
// original-time value. A second target stays independent. Legacy rows
// recover target from a consistent sample label.
func TestWALReaderKeepsLastAcrossSegments(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)
	minute := now.Add(-3 * time.Hour).Truncate(time.Minute)

	walReaderSeedSegment(t, dir, 1000, walRecord{
		TS: 1000, NodeID: "n1", Target: "mysql",
		Samples: []walSample{{
			Name: "up", Labels: map[string]string{"job": "db"},
			Timestamp: minute.Add(10 * time.Second).UnixMilli(), Value: 11,
		}},
	})
	walReaderSeedSegment(t, dir, 1001, walRecord{
		TS: 1001, NodeID: "n1", Target: "mysql",
		Samples: []walSample{{
			Name: "up", Labels: map[string]string{"job": "db"},
			Timestamp: minute.Add(40 * time.Second).UnixMilli(), Value: 12,
		}},
	}, walRecord{
		TS: 1001, NodeID: "n1",
		Samples: []walSample{{
			Name: "up", Labels: map[string]string{"job": "cache", "target": "redis"},
			Timestamp: minute.Add(20 * time.Second).UnixMilli(), Value: 7,
		}},
	})

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now, 2*time.Hour)
	require.NoError(t, err)

	got := map[string][]float64{}
	for _, b := range batches {
		for _, s := range b.Samples {
			got[b.Target] = append(got[b.Target], s.Value)
			require.True(t, s.Timestamp.Equal(minute), "stale samples must align to the UTC minute")
		}
	}
	require.Equal(t, []float64{12}, got["mysql"])
	require.Equal(t, []float64{7}, got["redis"])
}

func TestWALReaderSealedIgnoresSegmentCreatedAfterSeal(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	t.Cleanup(func() { w.Close() })

	now := time.Now().Truncate(time.Millisecond)
	require.NoError(t, w.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now, Value: 1}},
	}))
	sealed, err := w.seal()
	require.NoError(t, err)
	require.NotEmpty(t, sealed)

	require.NoError(t, w.Write(Batch{
		NodeID: "n1", Target: "agent",
		Samples: []Sample{{Name: "cpu", Timestamp: now.Add(time.Second), Value: 2}},
	}))

	r, err := newWALReaderSealed(dir, sealed)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), now.Add(2*time.Second), 2*time.Hour)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, 1.0, batches[0].Samples[0].Value)
	require.NoError(t, r.Drain(context.Background()))

	remaining, err := os.ReadDir(dir)
	require.NoError(t, err)
	var leftover []string
	for _, e := range remaining {
		if strings.HasSuffix(e.Name(), ".jsonl") {
			leftover = append(leftover, e.Name())
		}
	}
	require.Len(t, leftover, 1, "drain must keep the segment written after seal")
	require.NotContains(t, sealed, leftover[0])
}
