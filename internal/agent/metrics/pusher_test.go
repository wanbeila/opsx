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
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// pusherTestInterval 是测试用采集间隔，足够短以便快速触发多轮。
const pusherTestInterval = 20 * time.Millisecond

// mockControlClient 记录 PushMetrics 收到的批次；fail 为 true 时打开
// 流即报错，模拟断线。只实现 PushMetrics，其余方法不会被 Pusher 调用。
type mockControlClient struct {
	agentv1.ControlServiceClient
	mu      sync.Mutex
	fail    bool
	failAck bool
	onSend  func()
	batches []*agentv1.MetricsBatch
	metas   []metadata.MD
}

func (m *mockControlClient) setFail(fail bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fail
}

func (m *mockControlClient) received() []*agentv1.MetricsBatch {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*agentv1.MetricsBatch(nil), m.batches...)
}

func (m *mockControlClient) recordedMetadata() []metadata.MD {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]metadata.MD(nil), m.metas...)
}

func (m *mockControlClient) PushMetrics(ctx context.Context, _ ...grpc.CallOption) (grpc.ClientStreamingClient[agentv1.MetricsBatch, agentv1.Ack], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		m.metas = append(m.metas, md.Copy())
	} else {
		m.metas = append(m.metas, metadata.MD{})
	}
	if m.fail {
		return nil, errors.New("mock: connection lost")
	}
	return &mockPushStream{client: m}, nil
}

// mockPushStream 把发送的批次记到 client；CloseAndRecv 返回 Ack。
type mockPushStream struct {
	grpc.ClientStreamingClient[agentv1.MetricsBatch, agentv1.Ack]
	client *mockControlClient
}

func (s *mockPushStream) Send(msg *agentv1.MetricsBatch) error {
	s.client.mu.Lock()
	hook := s.client.onSend
	fail := s.client.fail
	s.client.mu.Unlock()
	if hook != nil {
		hook()
	}
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	if fail || s.client.fail {
		return errors.New("mock: connection lost")
	}
	s.client.batches = append(s.client.batches, msg)
	return nil
}

func (s *mockPushStream) CloseAndRecv() (*agentv1.Ack, error) {
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	if s.client.fail || s.client.failAck {
		return nil, errors.New("mock: ack lost")
	}
	return &agentv1.Ack{}, nil
}

func (s *mockPushStream) CloseSend() error { return nil }

// fixedCollector 每次返回同一批样本。
type fixedCollector struct{ batch Batch }

func (c fixedCollector) Collect(context.Context) (*Batch, error) {
	b := c.batch
	return &b, nil
}

// pusherTestBatch 是两条样本的固定批次：一条带 cpu 标签的 CPU 空闲率
// 和一条内存总量。
func pusherTestBatch(now time.Time) Batch {
	return Batch{NodeID: "n1", Samples: []Sample{
		{Name: "cpu_usage_idle", Labels: map[string]string{"cpu": "0"}, Timestamp: now, Value: 95.2},
		{Name: "mem_total_bytes", Timestamp: now, Value: 1 << 30},
	}}
}

// newTestPusher 打开临时目录 WAL 并构造短间隔 Pusher。
func newTestPusher(t *testing.T, client *mockControlClient, col Collector) (*Pusher, *WAL, string) {
	t.Helper()
	dir := t.TempDir()
	wal, err := OpenWAL(dir, DefaultWALMaxBytes, DefaultWALMaxDuration)
	require.NoError(t, err)
	t.Cleanup(func() { wal.Close() })
	p := NewPusher(client, col, wal, pusherTestInterval, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return p, wal, dir
}

// runPusher 在 goroutine 中启动 Run 并返回结果通道。
func runPusher(ctx context.Context, p *Pusher) <-chan error {
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	return done
}

// stopPusher 取消 ctx 并等待 Run 返回 nil。
func stopPusher(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Pusher.Run did not stop within 3s of cancellation")
	}
}

// seriesByName 在批次中查找指定 __name__ 的序列。
func seriesByName(t *testing.T, msg *agentv1.MetricsBatch, name string) *agentv1.TimeSeries {
	t.Helper()
	for _, ts := range msg.GetTimeseries() {
		for _, l := range ts.GetLabels() {
			if l.GetName() == "__name__" && l.GetValue() == name {
				return ts
			}
		}
	}
	t.Fatalf("series %q not found in batch", name)
	return nil
}

func labelValue(ts *agentv1.TimeSeries, name string) string {
	for _, l := range ts.GetLabels() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

// requireBatchContent 断言批次完整携带固定批次的两条序列。
func requireBatchContent(t *testing.T, msg *agentv1.MetricsBatch, now time.Time) {
	t.Helper()
	require.Len(t, msg.GetTimeseries(), 2)
	cpu := seriesByName(t, msg, "cpu_usage_idle")
	require.Equal(t, "n1", labelValue(cpu, "node_id"))
	require.Equal(t, "0", labelValue(cpu, "cpu"))
	require.Len(t, cpu.GetSamples(), 1)
	require.Equal(t, 95.2, cpu.GetSamples()[0].GetValue())
	require.Equal(t, now.UnixMilli(), cpu.GetSamples()[0].GetTimestamp())
	mem := seriesByName(t, msg, "mem_total_bytes")
	require.Equal(t, "n1", labelValue(mem, "node_id"))
	require.Len(t, mem.GetSamples(), 1)
	require.Equal(t, float64(1<<30), mem.GetSamples()[0].GetValue())
}

func TestPusherSendsMetrics(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client := &mockControlClient{}
	p, wal, dir := newTestPusher(t, client, fixedCollector{batch: pusherTestBatch(now)})

	ctx, cancel := context.WithCancel(context.Background())
	done := runPusher(ctx, p)

	// 跑至少 2 个 interval，mock 收到至少 2 个批次。
	require.Eventually(t, func() bool {
		return len(client.received()) >= 2
	}, 3*time.Second, 5*time.Millisecond, "pusher did not send 2 batches")
	stopPusher(t, cancel, done)

	for _, msg := range client.received() {
		requireBatchContent(t, msg, now)
		require.Zero(t, msg.GetWalBytes(), "no backlog expected")
	}

	// 推送成功且无积压：WAL 保持为空。
	require.Zero(t, wal.TotalBytes())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestPusherWritesWALOnFailure(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client := &mockControlClient{fail: true}
	p, wal, dir := newTestPusher(t, client, fixedCollector{batch: pusherTestBatch(now)})

	ctx, cancel := context.WithCancel(context.Background())
	done := runPusher(ctx, p)

	// 断线时每个 interval 的批次都应落入 WAL 段文件。
	require.Eventually(t, func() bool {
		entries, err := os.ReadDir(dir)
		return err == nil && len(entries) > 0 && wal.TotalBytes() > 0
	}, 3*time.Second, 5*time.Millisecond, "no WAL segment appeared")
	stopPusher(t, cancel, done)

	// 断线期间没有批次到达控制面。
	require.Empty(t, client.received())

	// WAL 中的批次可完整读回。
	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, batches)
	for _, b := range batches {
		require.Equal(t, "n1", b.NodeID)
		require.Len(t, b.Samples, 2)
	}
}

func TestPusherBackfillsAfterReconnect(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client := &mockControlClient{fail: true}
	p, wal, dir := newTestPusher(t, client, fixedCollector{batch: pusherTestBatch(now)})

	// 先让 Pusher 在断线状态下写入 WAL。
	ctx, cancel := context.WithCancel(context.Background())
	done := runPusher(ctx, p)
	require.Eventually(t, func() bool { return wal.TotalBytes() > 0 },
		3*time.Second, 5*time.Millisecond, "no backlog written")
	stopPusher(t, cancel, done)
	require.Positive(t, wal.TotalBytes())

	// mock 恢复成功后补传。
	client.setFail(false)
	require.NoError(t, p.Backfill(context.Background()))

	// WAL 目录清空，簿记归零。
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.Zero(t, wal.TotalBytes())

	// mock 收到积压样本，且补传流量携带积压描述。
	msgs := client.received()
	require.NotEmpty(t, msgs)
	for _, msg := range msgs {
		requireBatchContent(t, msg, now)
		require.Positive(t, msg.GetWalBytes())
		require.Equal(t, now.UnixMilli(), msg.GetWalOldestTs())
	}

	// 再次补传是空操作：没有积压也没有新流量。
	require.NoError(t, p.Backfill(context.Background()))
	require.Len(t, client.received(), len(msgs))
}

func TestPusherRunBackfillsOnRecovery(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client := &mockControlClient{fail: true}
	p, wal, dir := newTestPusher(t, client, fixedCollector{batch: pusherTestBatch(now)})

	ctx, cancel := context.WithCancel(context.Background())
	done := runPusher(ctx, p)
	require.Eventually(t, func() bool { return wal.TotalBytes() > 0 },
		3*time.Second, 5*time.Millisecond, "no backlog written")

	// 恢复后 Run 的成功推送应自动触发补传，无需显式调用 Backfill。
	client.setFail(false)
	require.Eventually(t, func() bool {
		entries, err := os.ReadDir(dir)
		return err == nil && len(entries) == 0 && wal.TotalBytes() == 0
	}, 5*time.Second, 10*time.Millisecond, "backlog was not backfilled automatically")
	stopPusher(t, cancel, done)

	require.NotEmpty(t, client.received())
}

// TestPusherWALKeepsTarget writes a failed scrape batch and asserts the
// WAL round-trip preserves the scrape target for later replay.
func TestPusherWALKeepsTarget(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client := &mockControlClient{fail: true}
	p, wal, dir := newTestPusher(t, client, fixedCollector{})

	require.Error(t, p.PushTarget(context.Background(), Batch{
		NodeID: "n1",
		Samples: []Sample{{
			Name: "up", Labels: map[string]string{"job": "db", "target": "mysql"},
			Timestamp: now, Value: 1,
		}},
	}, "mysql"))
	require.Positive(t, wal.TotalBytes())

	r, err := NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, batches)
	require.Equal(t, "mysql", batches[0].Target)
}

// TestPusherStaleDetach attaches two sessions in turn and checks that
// tearing down the first session cannot detach the second. After the
// live session is detached, collection continues into the WAL.
func TestPusherStaleDetach(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	client1 := &mockControlClient{}
	client2 := &mockControlClient{}
	p, wal, _ := newTestPusher(t, client1, fixedCollector{batch: pusherTestBatch(now)})

	ctx, cancel := context.WithCancel(context.Background())
	done := runPusher(ctx, p)

	detach1 := p.Attach(ctx, client1)
	require.Eventually(t, func() bool {
		return len(client1.received()) >= 1
	}, 3*time.Second, 5*time.Millisecond, "first session did not receive live samples")

	detach2 := p.Attach(ctx, client2)
	require.Eventually(t, func() bool {
		return len(client2.received()) >= 1
	}, 3*time.Second, 5*time.Millisecond, "second session did not receive live samples")

	beforeStale := len(client2.received())
	detach1()
	require.Eventually(t, func() bool {
		return len(client2.received()) > beforeStale
	}, 3*time.Second, 5*time.Millisecond, "stale detach removed the live session")

	afterLive := len(client2.received())
	detach2()
	require.Eventually(t, func() bool {
		return wal.TotalBytes() > 0
	}, 3*time.Second, 5*time.Millisecond, "offline pusher did not buffer samples in the WAL")
	require.Equal(t, afterLive, len(client2.received()), "detached session kept receiving samples")

	stopPusher(t, cancel, done)
}
