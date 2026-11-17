# M1-P2 主机监控 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出 agent 侧主机指标采集与控制面侧内嵌时序库的最小闭环：agent 采集 CPU、内存、磁盘、网络等主机指标，经 `PushMetrics` 流式上报（Prometheus remote_write 格式），控制面内嵌 TSDB 存储并提供 PromQL 查询接口；断线期间 agent 本地缓存，恢复后限速补传。

**Architecture:** agent 端新增 `internal/agent/metrics` 包，用 gopsutil 采集主机指标，转换为 Prometheus remote_write 的 `TimeSeries` 格式，经 `PushMetrics` 客户端流式 RPC 上报；断线时写入本地 WAL 文件（`/var/lib/opsx/wal/`），上限 24 小时或 512 MB。控制面新增 `internal/tsdb` 包内嵌 Prometheus TSDB，接收 `PushMetrics` 写入，开放 PromQL 查询；`internal/server` 扩展 `ControlService` 实现 `PushMetrics` 服务端。序列数上限在写入前检查，超限丢弃并告警。

**Tech Stack:** Go 1.26、`github.com/prometheus/prometheus`（tsdb、promql、model 子包）、`github.com/prometheus/client_golang`（指标采集辅助）、`github.com/shirou/gopsutil/v4`（已在 P1 引入）、`google.golang.org/grpc`（P1 已有）

**Spec:** `docs/specs/`，主要依据 [01-architecture.md](../../specs/01-architecture.md) 第 3、7 节，[02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 4、7 节，[07-operations.md](../../specs/07-operations.md) 第 3 节，决策 D-02、D-17、D-20、D-25。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26`；所有构建 `CGO_ENABLED=0`，必须能交叉编译 `linux/amd64`、`linux/arm64`、`linux/loong64`。
- 许可证 Apache-2.0。依赖只用 Apache、MIT、BSD、ISC、zlib 许可证；Prometheus 系列包均为 Apache-2.0。
- 指标格式直接使用 Prometheus remote_write 的 protobuf 格式（`prompb.WriteRequest`），不自定义格式。
- agent 采集间隔默认 15 秒，可配置；控制面 TSDB 默认保留 15 天，可配置。
- 乱序写入窗口 24 小时（与断线缓存时长一致，D-17）。
- 序列数上限（D-20）：每个抓取目标最多 1 万条活跃时间序列，每台服务器最多 5 万条；超过时丢弃新序列并记一条告警日志。两个数值可配置。
- 断线缓存上限：24 小时或 512 MB，哪个先到丢弃最旧数据（D-17）。
- 恢复后补传：实时数据优先，积压数据走低优先级流；2 小时以前的积压数据先降为每分钟一个点再补传。
- 所有加解密、签名、摘要操作集中在 `internal/crypto/...` 下（D-51）；本计划不涉及加密，但指标数据入库前不做任何变换。
- 目录约定：agent WAL 目录 `/var/lib/opsx/wal/`；控制面数据目录 `/var/lib/opsx/server/`，TSDB 放在 `<DataDir>/tsdb/`。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。
- 仓库里不出现任何真实密钥或口令；测试密钥都在测试运行时生成。

## Review Focus

1. **全部 agent 断线 24 小时后同时恢复补传**：控制面不能被打垮。补传必须走低优先级流，限速生效；TSDB 乱序写入窗口内的样本不丢失。测试：Task 9 `TestBackfillThrottlesUnderLoad`。
2. **序列数爆炸**：某台 agent 上报超过 5 万条序列时，控制面只丢弃新序列，已有序列的写入不受影响，并记一条告警。测试：Task 7 `TestSeriesLimitDropsNewSeries`。
3. **WAL 文件写满磁盘**：agent 缓存达到 512 MB 上限时，丢弃最旧的段文件，不写满磁盘。测试：Task 4 `TestWALEvictsOldestWhenFull`。
4. **降精度补传的数据质量**：2 小时以前的积压数据降为每分钟一个点后，时间戳对齐到分钟边界，不出现同一分钟多个样本。测试：Task 5 `TestDownsampleAlignsToMinuteBoundary`。
5. **控制面重启后 TSDB 数据不丢失**：TSDB 数据持久化到磁盘，重启后 PromQL 能查到重启前写入的样本。测试：Task 6 `TestTSDBSurvivesRestart`。

---

## 本计划在 M1 中的位置

M1 按依赖顺序拆成 4 份计划，每份做完都能独立运行和测试：

| 计划 | 内容 | 依赖 |
|---|---|---|
| M1-P1 agent 加入与在线连接 | 仓库骨架、主密钥、CA、加入、mTLS 长连、吊销、续期、主机信息上报、命令行 | 无 |
| **M1-P2（本计划）** | agent 主机指标采集、`PushMetrics`、内嵌 TSDB、PromQL 查询、序列数上限、断线缓存与限速补传 | P1 |
| M1-P3 管理界面 | 管理员登录、REST API、React + antd 界面（服务器列表、加入令牌、主机看板） | P1；看板依赖 P2 |
| M1-P4 安装与灾备 | 安装命令与 systemd 单元、同机模式检查、主密钥托管导出、每日备份与恢复 | P1、P3 |

本计划**不做**：Web 界面、告警规则执行、看板渲染（M1-P3）；业务指标抓取（M3）；外部时序库 remote_write 转发（M5）。

## 文件结构

```text
internal/agent/metrics/
  collector.go              # 主机指标采集（gopsutil）
  collector_linux.go        # Linux 特定采集（文件句柄、SELinux 等）
  collector_other.go        # 非 Linux stub
  labels.go                 # 固定标签附加（site、node_id、hostname）
  wal.go                    # 断线 WAL：写段文件、按大小/时间淘汰
  wal_reader.go             # 重连后读 WAL、降精度、补传
internal/agent/
  run.go                    # （修改）集成 metrics：启动采集循环、PushMetrics 流
proto/opsx/agent/v1/
  agent.proto               # （修改）补全 MetricsBatch、TimeSeries 等消息字段
gen/opsx/agent/v1/
  agent.pb.go               # （重新生成）
internal/tsdb/
  tsdb.go                   # 封装 Prometheus TSDB：Open、Close、Appender、Query
  query.go                  # PromQL 引擎封装：InstantQuery、RangeQuery
  limits.go                 # 序列数跟踪与限流
internal/server/
  control.go                # （修改）实现 PushMetrics 服务端
  server.go                 # （修改）启动时打开 TSDB
internal/store/
  migrations/0002_metrics.sql  # 新增 metrics_targets 表（抓取目标注册）
internal/cli/
  server.go                 # （修改）增加 --tsdb-retention 参数
  agent.go                  # （修改）增加 --metrics-interval 参数
```

---

### Task 1: Prometheus 依赖引入与指标模型定义

**Files:**
- Modify: `go.mod`（新增 `github.com/prometheus/prometheus`、`github.com/prometheus/client_golang`）
- Create: `internal/agent/metrics/model.go`
- Test: `internal/agent/metrics/model_test.go`

**Interfaces:**
- Consumes：P1 的 `internal/version`
- Produces:
  - `metrics.DefaultInterval = 15 * time.Second`
  - `metrics.DefaultWALMaxBytes int64 = 512 << 20`（512 MB）
  - `metrics.DefaultWALMaxDuration = 24 * time.Hour`
  - `metrics.DefaultRetention = 15 * 24 * time.Hour`（15 天）
  - `metrics.DefaultSeriesLimitPerTarget = 10_000`
  - `metrics.DefaultSeriesLimitPerNode = 50_000`
  - `type metrics.Sample struct { Name string; Labels map[string]string; Timestamp time.Time; Value float64 }`
  - `type metrics.Batch struct { NodeID string; Samples []Sample }`
  - `metrics.ToTimeSeries(b Batch) []*prompb.TimeSeries`：将 Batch 转换为 Prometheus remote_write 的 `TimeSeries` 列表，每个 Sample 变成一条 `TimeSeries`（labels 含 `__name__` + 用户标签 + `node_id` + `hostname`）
  - `metrics.FromTimeSeries(ts []*prompb.TimeSeries) Batch`：反向转换，用于测试和控制面侧解码
  - `metrics.Downsample(b Batch, minAge time.Duration, now time.Time) Batch`：对 `now - sample.Timestamp > minAge` 的样本，将时间戳向下取整到分钟边界；同一分钟同一序列只保留最后一个样本

- [ ] **Step 1: 引入 Prometheus 依赖**

Run: `go get github.com/prometheus/prometheus/model/labels github.com/prometheus/prometheus/prompb github.com/prometheus/prometheus/tsdb github.com/prometheus/prometheus/promql github.com/prometheus/client_golang/prometheus`
Expected: `go.mod` 中出现上述模块

- [ ] **Step 2: 写失败测试 `model_test.go`**

```go
func TestToTimeSeriesAndBack(t *testing.T) {
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu_usage_idle", Labels: map[string]string{"cpu": "0"}, Timestamp: time.Unix(1000, 0), Value: 95.2},
			{Name: "mem_used_bytes", Labels: nil, Timestamp: time.Unix(1000, 0), Value: 1 << 30},
		},
	}
	ts := ToTimeSeries(b)
	require.Len(t, ts, 2)
	// 每条 TimeSeries 的 labels 含 __name__、node_id
	back := FromTimeSeries(ts)
	require.Equal(t, b.NodeID, back.NodeID)
	require.Len(t, back.Samples, 2)
}

func TestDownsampleAlignsToMinuteBoundary(t *testing.T) {
	now := time.Unix(7200, 0) // 2h
	b := Batch{
		NodeID: "n1",
		Samples: []Sample{
			{Name: "cpu", Timestamp: now.Add(-3 * time.Hour), Value: 1}, // 3h ago, > 2h → downsample
			{Name: "cpu", Timestamp: now.Add(-3 * time.Hour).Add(10 * time.Second), Value: 2}, // same minute after truncation
			{Name: "cpu", Timestamp: now.Add(-30 * time.Minute), Value: 3}, // 30m ago, < 2h → keep
		},
	}
	got := Downsample(b, 2*time.Hour, now)
	require.Len(t, got.Samples, 2) // 1 downsampled (last of the two) + 1 kept
	for _, s := range got.Samples {
		if s.Timestamp.Before(now.Add(-2 * time.Hour)) {
			require.Equal(t, int64(0), s.Timestamp.Unix()%60) // aligned to minute
		}
	}
}
```

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/agent/metrics/...`
Expected: 编译失败

- [ ] **Step 4: 实现 `internal/agent/metrics/model.go`**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/agent/metrics/... -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add go.mod go.sum internal/agent/metrics/model.go internal/agent/metrics/model_test.go
git commit -m "feat: 新增指标模型与 Prometheus remote_write 格式转换" -m "Sample/Batch 为内部表示，ToTimeSeries/FromTimeSeries 与 prompb 互转；Downsample 对超时样本按分钟对齐并去重。"
```

---

### Task 2: 主机指标采集

**Files:**
- Create: `internal/agent/metrics/collector.go`、`internal/agent/metrics/collector_linux.go`、`internal/agent/metrics/collector_other.go`
- Test: `internal/agent/metrics/collector_test.go`、`internal/agent/metrics/collector_linux_test.go`

**Interfaces:**
- Consumes：`metrics.Sample`、`metrics.Batch`（Task 1）；`github.com/shirou/gopsutil/v4`（cpu、mem、disk、net、load、host）
- Produces:
  - `type metrics.Collector interface { Collect(ctx context.Context) (*Batch, error) }`
  - `metrics.NewHostCollector(nodeID, hostname string) Collector`
  - 采集的指标名称（与 Prometheus node_exporter 对齐，便于以后看板复用）：
    - `cpu_usage_idle`（labels: `cpu`）、`cpu_usage_user`、`cpu_usage_system`
    - `mem_total_bytes`、`mem_free_bytes`、`mem_available_bytes`、`mem_used_bytes`
    - `disk_total_bytes`、`disk_used_bytes`、`disk_free_bytes`（labels: `device`、`mountpoint`）
    - `disk_read_bytes_total`、`disk_write_bytes_total`（labels: `device`，counter）
    - `net_bytes_sent_total`、`net_bytes_recv_total`（labels: `interface`，counter）
    - `load1`、`load5`、`load15`
    - `fd_open`、`fd_max`（Linux only，读 `/proc/sys/fs/file-nr`）
  - 每次采集附加固定标签：`node_id`、`hostname`
  - 非 Linux 构建只采集 cpu、mem、load，其余指标留空

- [ ] **Step 1: 写失败测试 `collector_test.go`**

```go
func TestHostCollectorReturnsSamples(t *testing.T) {
	c := NewHostCollector("n1", "test-host")
	b, err := c.Collect(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, b.Samples)
	// 至少有 cpu、mem、load
	names := map[string]bool{}
	for _, s := range b.Samples {
		names[s.Name] = true
		require.Equal(t, "n1", s.Labels["node_id"])
		require.Equal(t, "test-host", s.Labels["hostname"])
	}
	for _, must := range []string{"cpu_usage_idle", "mem_total_bytes", "load1"} {
		require.True(t, names[must], "missing %s", must)
	}
}
```

- [ ] **Step 2: 写 Linux 采集测试 `collector_linux_test.go`**

```go
//go:build linux

func TestLinuxCollectorIncludesFileDescriptors(t *testing.T) {
	c := NewHostCollector("n1", "test-host")
	b, err := c.Collect(context.Background())
	require.NoError(t, err)
	names := map[string]bool{}
	for _, s := range b.Samples {
		names[s.Name] = true
	}
	require.True(t, names["fd_open"])
	require.True(t, names["fd_max"])
}
```

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/agent/metrics/...`
Expected: 编译失败，`NewHostCollector` 未定义

- [ ] **Step 4: 实现 `collector.go`、`collector_linux.go`、`collector_other.go`**

`collector.go` 定义接口和公共逻辑（附加固定标签）；`collector_linux.go`（`//go:build linux`）用 gopsutil 采集全部指标；`collector_other.go`（`//go:build !linux`）只采集 cpu、mem、load。

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/agent/metrics/... -race`
Expected: PASS

- [ ] **Step 6: Linux 构建检查**

Run: `$env:GOOS='linux'; go vet ./internal/agent/metrics/...; Remove-Item Env:GOOS`
Expected: 无输出

- [ ] **Step 7: 提交**

```bash
git add internal/agent/metrics
git commit -m "feat: 新增主机指标采集（CPU、内存、磁盘、网络、负载）" -m "Linux 额外采集文件句柄；非 Linux 只采集 cpu/mem/load 供开发调试；指标名与 node_exporter 对齐。"
```

---

### Task 3: 断线 WAL（写端）

**Files:**
- Create: `internal/agent/metrics/wal.go`
- Test: `internal/agent/metrics/wal_test.go`

**Interfaces:**
- Consumes：`metrics.Batch`（Task 1）
- Produces:
  - `type metrics.WAL struct`
  - `metrics.OpenWAL(dir string, maxBytes int64, maxDuration time.Duration) (*WAL, error)`：目录不存在时创建；扫描已有段文件，按文件名中的时间戳排序
  - `(*WAL).Write(b Batch) error`：将 Batch 序列化为 JSON，追加到当前段文件 `<dir>/<epoch_seconds>.jsonl`；每行一个 JSON 对象（`{"ts":..., "samples":[...]}`）
  - `(*WAL).Close() error`：关闭当前段文件
  - 写入后检查：当前段文件大小超过 64 MB 时，关闭并开启新段；所有段文件总大小超过 `maxBytes` 时，删除最旧的段文件直到低于上限；段文件修改时间超过 `maxDuration` 时同样删除
  - `(*WAL).TotalBytes() int64`：当前所有段文件总大小
  - `(*WAL).OldestTimestamp() time.Time`：最旧段文件中第一条样本的时间戳；无数据时返回零值

- [ ] **Step 1: 写失败测试**

```go
func TestWALWriteAndReadBack(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWAL(dir, 512<<20, 24*time.Hour)
	require.NoError(t, err)
	b := Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: 1.0}}}
	require.NoError(t, w.Write(b))
	require.NoError(t, w.Close())
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1) // 一个段文件
}

func TestWALEvictsOldestWhenFull(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWAL(dir, 1024, 24*time.Hour) // 1 KB 上限
	require.NoError(t, err)
	for i := 0; i < 20; i++ {
		require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: float64(i)}}}))
	}
	require.LessOrEqual(t, w.TotalBytes(), int64(1024+4096)) // 允许一个段文件超出
	require.NoError(t, w.Close())
	entries, _ := os.ReadDir(dir)
	require.LessOrEqual(t, len(entries), 2) // 只保留了最新的段
}

func TestWALEvictsByAge(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWAL(dir, 512<<20, time.Millisecond) // 立即过期
	require.NoError(t, err)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: 1}}}))
	time.Sleep(10 * time.Millisecond)
	require.NoError(t, w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: 2}}}))
	require.NoError(t, w.Close())
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1) // 旧段被清理
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/agent/metrics/... -run WAL`
Expected: 编译失败

- [ ] **Step 3: 实现 `wal.go`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/agent/metrics/... -run WAL -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/agent/metrics/wal.go internal/agent/metrics/wal_test.go
git commit -m "feat: 新增 agent 断线 WAL 写端" -m "指标按 JSONL 追加到段文件，按大小和时间淘汰最旧段，避免写满磁盘。"
```

---

### Task 4: 断线 WAL（读端与降精度补传）

**Files:**
- Create: `internal/agent/metrics/wal_reader.go`
- Test: `internal/agent/metrics/wal_reader_test.go`

**Interfaces:**
- Consumes：`metrics.WAL`（Task 3）、`metrics.Downsample`（Task 1）
- Produces:
  - `type metrics.WALReader struct`
  - `metrics.NewWALReader(dir string) (*WALReader, error)`：扫描段文件，按时间戳排序
  - `(*WALReader).ReadAll(ctx context.Context, now time.Time, downsampleAfter time.Duration) ([]Batch, error)`：读取所有段文件，每行反序列化为 Batch；对 `now - sample.Timestamp > downsampleAfter` 的样本调用 `Downsample`；返回按时间排序的 Batch 列表
  - `(*WALReader).Drain(ctx context.Context) error`：读取成功后删除所有已读段文件
  - 读取过程中如果 ctx 被取消，返回 `ctx.Err()`，已读数据不删除

- [ ] **Step 1: 写失败测试**

```go
func TestWALReaderReadsAllSegments(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWAL(dir, 512<<20, 24*time.Hour)
	w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: 1}}})
	w.Close()
	// 手工创建第二个段文件
	f, _ := os.Create(filepath.Join(dir, fmt.Sprintf("%d.jsonl", time.Now().Unix()+1)))
	fmt.Fprintf(f, `{"ts":%d,"node_id":"n1","samples":[{"name":"cpu","ts":%d,"value":2}]}`, time.Now().Unix(), time.Now().Unix())
	f.Close()
	r, _ := NewWALReader(dir)
	batches, _ := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.GreaterOrEqual(t, len(batches), 2)
}

func TestWALReaderDownsamplesOld(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWAL(dir, 512<<20, 24*time.Hour)
	old := time.Now().Add(-3 * time.Hour)
	w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: old, Value: 1}}})
	w.Close()
	r, _ := NewWALReader(dir)
	batches, _ := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	for _, b := range batches {
		for _, s := range b.Samples {
			require.Equal(t, int64(0), s.Timestamp.Unix()%60)
		}
	}
}

func TestWALReaderDrainDeletesFiles(t *testing.T) {
	dir := t.TempDir()
	w, _ := OpenWAL(dir, 512<<20, 24*time.Hour)
	w.Write(Batch{NodeID: "n1", Samples: []Sample{{Name: "cpu", Timestamp: time.Now(), Value: 1}}})
	w.Close()
	r, _ := NewWALReader(dir)
	r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	r.Drain(context.Background())
	entries, _ := os.ReadDir(dir)
	require.Empty(t, entries)
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/agent/metrics/... -run WALReader`
Expected: 编译失败

- [ ] **Step 3: 实现 `wal_reader.go`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/agent/metrics/... -run WALReader -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/agent/metrics/wal_reader.go internal/agent/metrics/wal_reader_test.go
git commit -m "feat: 新增 agent 断线 WAL 读端与降精度补传" -m "读取所有段文件，对超过 2 小时的积压样本按分钟对齐降精度，补传成功后删除段文件。"
```

---

### Task 5: 内嵌 TSDB

**Files:**
- Create: `internal/tsdb/tsdb.go`
- Test: `internal/tsdb/tsdb_test.go`

**Interfaces:**
- Consumes：`prompb.TimeSeries`（P1 proto 已有）、`github.com/prometheus/prometheus/tsdb`
- Produces:
  - `type tsdb.DB struct`
  - `tsdb.Open(dir string, retention time.Duration, oooWindow time.Duration) (*DB, error)`：打开或创建 Prometheus TSDB；`oooWindow` 为乱序写入窗口（默认 24h）；retention 为数据保留时间（默认 15 天）
  - `(*DB).Close() error`
  - `(*DB).Write(series []*prompb.TimeSeries) error`：将 TimeSeries 写入 TSDB；使用 `Appender` 批量写入，每条样本调用 `app.Append(ref, labels, timestampMillis, value)`
  - `(*DB).InstantQuery(ctx context.Context, promql string, ts time.Time) (promql.Value, error)`：在指定时间点执行 PromQL 即时查询
  - `(*DB).RangeQuery(ctx context.Context, promql string, start, end time.Time, step time.Duration) (promql.Value, error)`：在时间范围内执行 PromQL 范围查询
  - `(*DB).ActiveSeries() uint64`：返回当前活跃时间序列数（用于监控和告警）

- [ ] **Step 1: 写失败测试**

```go
func TestTSDBWriteAndQuery(t *testing.T) {
	dir := t.TempDir()
	db, err := tsdb.Open(dir, 15*24*time.Hour, 24*time.Hour)
	require.NoError(t, err)
	defer db.Close()
	now := time.Now()
	ts := []*prompb.TimeSeries{{
		Labels:  []prompb.Label{{Name: "__name__", Value: "cpu_idle"}, {Name: "node_id", Value: "n1"}},
		Samples: []prompb.Sample{{Value: 95.2, Timestamp: now.UnixMilli()}},
	}}
	require.NoError(t, db.Write(ts))
	val, err := db.InstantQuery(context.Background(), `cpu_idle{node_id="n1"}`, now)
	require.NoError(t, err)
	// val 应包含 95.2
}

func TestTSDBSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ts := []*prompb.TimeSeries{{
		Labels:  []prompb.Label{{Name: "__name__", Value: "cpu_idle"}, {Name: "node_id", Value: "n1"}},
		Samples: []prompb.Sample{{Value: 42, Timestamp: now.UnixMilli()}},
	}}
	db, _ := tsdb.Open(dir, 15*24*time.Hour, 24*time.Hour)
	db.Write(ts)
	db.Close()
	db2, _ := tsdb.Open(dir, 15*24*time.Hour, 24*time.Hour)
	defer db2.Close()
	val, _ := db2.InstantQuery(context.Background(), `cpu_idle{node_id="n1"}`, now)
	// val 应包含 42
}

func TestTSDBRangeQuery(t *testing.T) {
	dir := t.TempDir()
	db, _ := tsdb.Open(dir, 15*24*time.Hour, 24*time.Hour)
	defer db.Close()
	now := time.Now()
	for i := 0; i < 5; i++ {
		ts := []*prompb.TimeSeries{{
			Labels:  []prompb.Label{{Name: "__name__", Value: "cpu_idle"}, {Name: "node_id", Value: "n1"}},
			Samples: []prompb.Sample{{Value: float64(i), Timestamp: now.Add(time.Duration(i) * time.Minute).UnixMilli()}},
		}}
		db.Write(ts)
	}
	val, err := db.RangeQuery(context.Background(), `cpu_idle{node_id="n1"}`, now, now.Add(5*time.Minute), time.Minute)
	require.NoError(t, err)
	// val 应包含 5 个点
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/tsdb/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/tsdb/tsdb.go`**

使用 `github.com/prometheus/prometheus/tsdb.Open` 打开数据库，设置 `OutOfOrderTimeWindow` 为 `oooWindow`；使用 `promql.NewEngine` 创建查询引擎。

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/tsdb/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add go.mod go.sum internal/tsdb
git commit -m "feat: 新增控制面内嵌 Prometheus TSDB" -m "支持 PromQL 即时查询和范围查询；开启 24 小时乱序写入窗口以配合断线补传。"
```

---

### Task 6: 序列数限流

**Files:**
- Create: `internal/tsdb/limits.go`
- Test: `internal/tsdb/limits_test.go`

**Interfaces:**
- Consumes：`tsdb.DB`（Task 5）、`prompb.TimeSeries`
- Produces:
  - `type tsdb.SeriesLimiter struct`
  - `tsdb.NewSeriesLimiter(perTarget, perNode int) *SeriesLimiter`
  - `(*SeriesLimiter).Check(nodeID string, target string, series []*prompb.TimeSeries) (allowed []*prompb.TimeSeries, dropped int)`：跟踪每个 (nodeID, target) 组合的活跃序列数；超过 `perTarget` 时丢弃新序列；同一 nodeID 所有 target 合计超过 `perNode` 时也丢弃；返回允许写入的子集和被丢弃的数量
  - `(*SeriesLimiter).Reset(nodeID string)`：节点下线时清除计数
  - `(*SeriesLimiter).Count(nodeID string) int`：当前 nodeID 的活跃序列数（用于监控）
  - 序列标识：按 labels 的规范化字符串（排序后拼接 `name=value,...`）去重；同一序列重复写入不增加计数

- [ ] **Step 1: 写失败测试**

```go
func TestSeriesLimitDropsNewSeries(t *testing.T) {
	l := NewSeriesLimiter(2, 5) // perTarget=2, perNode=5
	ts1 := []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "a"}}}}
	ts2 := []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "b"}}}}
	ts3 := []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "c"}}}} // 第 3 条，应被丢弃
	allowed, dropped := l.Check("n1", "target1", ts1)
	require.Len(t, allowed, 1)
	require.Equal(t, 0, dropped)
	allowed, dropped = l.Check("n1", "target1", ts2)
	require.Len(t, allowed, 1)
	allowed, dropped = l.Check("n1", "target1", ts3)
	require.Empty(t, allowed)
	require.Equal(t, 1, dropped)
}

func TestSeriesLimitPerNode(t *testing.T) {
	l := NewSeriesLimiter(10, 2) // perTarget=10, perNode=2
	l.Check("n1", "t1", []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "a"}}}})
	l.Check("n1", "t2", []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "b"}}}})
	allowed, dropped := l.Check("n1", "t3", []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "c"}}}})
	require.Empty(t, allowed)
	require.Equal(t, 1, dropped)
}

func TestSeriesLimitSameSeriesNotCountedTwice(t *testing.T) {
	l := NewSeriesLimiter(2, 10)
	ts := []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "a"}}}}
	l.Check("n1", "t1", ts)
	l.Check("n1", "t1", ts) // 同一条序列，不增加计数
	require.Equal(t, 1, l.Count("n1"))
}

func TestSeriesLimitReset(t *testing.T) {
	l := NewSeriesLimiter(1, 1)
	l.Check("n1", "t1", []*prompb.TimeSeries{{Labels: []prompb.Label{{Name: "__name__", Value: "a"}}}})
	l.Reset("n1")
	require.Equal(t, 0, l.Count("n1"))
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/tsdb/... -run SeriesLimit`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/tsdb/limits.go`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/tsdb/... -run SeriesLimit -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/tsdb/limits.go internal/tsdb/limits_test.go
git commit -m "feat: 新增时间序列数限流" -m "按每目标 1 万、每节点 5 万上限丢弃新序列，同一序列重复写入不重复计数。"
```

---

### Task 7: `PushMetrics` 服务端实现

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`（补全 `MetricsBatch`、`TimeSeries` 等消息字段）
- Create: `gen/opsx/agent/v1/agent.pb.go`（重新生成）
- Modify: `internal/server/control.go`（实现 `PushMetrics` 服务端）
- Modify: `internal/server/server.go`（启动时打开 TSDB）
- Test: `internal/server/metrics_test.go`

**Interfaces:**
- Consumes：`tsdb.DB`（Task 5）、`tsdb.SeriesLimiter`（Task 6）、P1 的 `server.Session`
- Produces:
  - proto 补全：`MetricsBatch { repeated prompb.TimeSeries timeseries = 1; int64 wal_bytes = 2; int64 wal_oldest_ts = 3; }`（`prompb.TimeSeries` 在 proto 中手工定义为 `message TimeSeries { repeated Label labels = 1; repeated Sample samples = 2; }`，与 Prometheus remote_write 格式对齐）
  - `(*ControlService).PushMetrics(stream MetricsBatch) error`：
    1. 从 stream 读取 `MetricsBatch`；
    2. 对每个 batch 调用 `SeriesLimiter.Check(nodeID, "agent", batch.TimeSeries)`，丢弃超限序列并记告警日志；
    3. 调用 `tsdb.DB.Write(allowed)`；
    4. 如果 `batch.WalBytes > 0`，记录该 agent 有积压数据（用于补传调度）
  - `server.Options` 新增字段：`TSDBDir string`（默认 `<DataDir>/tsdb`）、`TSDBRetention time.Duration`（默认 15 天）、`OOOWindow time.Duration`（默认 24h）、`SeriesLimitPerTarget int`（默认 10000）、`SeriesLimitPerNode int`（默认 50000）
  - `server.New` 启动时打开 TSDB 和 SeriesLimiter；`Close` 时关闭

- [ ] **Step 1: 补全 proto 定义**

在 `proto/opsx/agent/v1/agent.proto` 中补全 `MetricsBatch` 消息，以及辅助的 `Label`、`Sample`、`TimeSeries` 消息（与 prompb 对齐）。

- [ ] **Step 2: 重新生成代码**

Run: `go tool buf generate`
Expected: `gen/opsx/agent/v1/agent.pb.go` 更新

- [ ] **Step 3: 写失败测试 `metrics_test.go`**

```go
func TestPushMetricsWritesToTSDB(t *testing.T) {
	// 起 server.New，用 P1 的 testNode 辅助建一个连接
	// 客户端调用 PushMetrics 发送一条 TimeSeries
	// 用 server.TSDB().InstantQuery 查到该样本
}

func TestPushMetricsRespectsSeriesLimit(t *testing.T) {
	// SeriesLimitPerTarget=2
	// 发送 3 条不同 __name__ 的 TimeSeries
	// 第 3 条被丢弃；TSDB 中只有 2 条
}

func TestPushMetricsRecordsWALBacklog(t *testing.T) {
	// 发送 MetricsBatch{WalBytes: 1024}
	// server 记录该 agent 有积压
}
```

- [ ] **Step 4: 运行测试确认失败**

Run: `go test ./internal/server/... -run PushMetrics`
Expected: 编译失败

- [ ] **Step 5: 实现 `PushMetrics` 服务端**

- [ ] **Step 6: 运行测试确认通过**

Run: `go test ./internal/server/... -run PushMetrics -race`
Expected: PASS

- [ ] **Step 7: 提交**

```bash
git add proto gen internal/server
git commit -m "feat: 新增 PushMetrics 服务端与 TSDB 集成" -m "控制面接收 agent 流式上报的指标，经序列数限流后写入内嵌 TSDB；记录 agent 积压量用于补传调度。"
```

---

### Task 8: agent 端 `PushMetrics` 客户端与采集循环

**Files:**
- Modify: `internal/agent/run.go`（集成 metrics 采集循环）
- Create: `internal/agent/metrics/pusher.go`
- Test: `internal/agent/metrics/pusher_test.go`

**Interfaces:**
- Consumes：`metrics.Collector`（Task 2）、`metrics.WAL`（Task 3）、`metrics.WALReader`（Task 4）、`agentv1.ControlServiceClient`（P1 proto）
- Produces:
  - `type metrics.Pusher struct`
  - `metrics.NewPusher(client agentv1.ControlServiceClient, collector Collector, wal *WAL, interval time.Duration, logger *slog.Logger) *Pusher`
  - `(*Pusher).Run(ctx context.Context) error`：
    1. 每 `interval` 调用 `collector.Collect`，得到 Batch；
    2. 调用 `client.PushMetrics(ctx)` 打开 stream，发送 `ToTimeSeries(batch)`；
    3. 如果 stream 发送失败（断线），将 batch 写入 WAL；
    4. stream 成功后，检查 WAL 是否有积压，有则启动补传 goroutine
  - `(*Pusher).Backfill(ctx context.Context) error`：
    1. 用 `WALReader.ReadAll` 读取积压数据；
    2. 开一条新的 `PushMetrics` stream，按批次发送；
    3. 发送速率限制：每秒最多 1000 个样本（可配置）；
    4. 成功后调用 `WALReader.Drain` 删除已读段
  - `agent.Options` 新增字段：`MetricsInterval time.Duration`（默认 15s）、`WALDir string`（默认 `<StateDir>/wal`）、`WALMaxBytes int64`（默认 512MB）、`WALMaxDuration time.Duration`（默认 24h）

- [ ] **Step 1: 写失败测试 `pusher_test.go`**

```go
func TestPusherSendsMetrics(t *testing.T) {
	// mock ControlServiceClient，记录 PushMetrics 收到的 TimeSeries
	// 用固定 collector 返回 2 条样本
	// Pusher.Run 跑 2 个 interval
	// mock 收到至少 2 条
}

func TestPusherWritesWALOnFailure(t *testing.T) {
	// mock PushMetrics 返回错误
	// Pusher.Run 跑 1 个 interval
	// WAL 目录出现段文件
}

func TestPusherBackfillsAfterReconnect(t *testing.T) {
	// 先让 Pusher 写入 WAL（mock 失败）
	// 然后 mock 恢复成功
	// 调用 Pusher.Backfill
	// WAL 目录被清空；mock 收到积压的样本
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/agent/metrics/... -run Pusher`
Expected: 编译失败

- [ ] **Step 3: 实现 `pusher.go`**

- [ ] **Step 4: 修改 `internal/agent/run.go`**

在 agent 连接成功后，启动 `metrics.NewPusher(...).Run(ctx)` goroutine；断线重连后调用 `Pusher.Backfill`。

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/agent/... -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/agent
git commit -m "feat: 新增 agent 指标采集循环与断线补传" -m "每 15 秒采集一次主机指标并推送；断线时写入 WAL，恢复后限速补传积压数据。"
```

---

### Task 9: PromQL 查询接口与 CLI

**Files:**
- Modify: `internal/cli/server.go`（增加 `query` 子命令）
- Modify: `internal/cli/agent.go`（增加 `--metrics-interval` 参数）
- Test: `test/e2e/metrics_test.go`

**Interfaces:**
- Consumes：`tsdb.DB`（Task 5）、`server.Server`（P1）
- Produces:
  - `opsx query --data-dir ... [--instant <promql>] [--range <promql> --start <time> --end <time> --step <duration>]`：
    - `--instant`：执行即时查询，输出 JSON 格式结果
    - `--range`：执行范围查询，`--start`/`--end` 为 RFC3339 格式，`--step` 为 Go duration（如 `1m`）
    - 输出格式：`{"status":"success","data":{"resultType":"vector","result":[...]}}`
  - `opsx server` 新增参数：`--tsdb-retention 15d`（默认 15 天）、`--series-limit-per-target 10000`、`--series-limit-per-node 50000`
  - `opsx-agent run` 新增参数：`--metrics-interval 15s`（默认 15 秒）、`--wal-dir /var/lib/opsx/wal`

- [ ] **Step 1: 写失败测试 `test/e2e/metrics_test.go`**

```go
func TestEndToEndMetrics(t *testing.T) {
	// 1. 起 opsx server（临时目录、短 Timing）
	// 2. 建令牌，opsx-agent join
	// 3. 起 opsx-agent run --metrics-interval 1s
	// 4. 等 5 秒，让 agent 上报至少 3 个样本
	// 5. opsx query --instant 'cpu_usage_idle{node_id="<id>"}'
	// 6. 输出 status == "success"，result 非空
	// 7. 取消 agent 和 server ctx
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./test/e2e/... -run Metrics`
Expected: 编译失败或查询命令不存在

- [ ] **Step 3: 实现 `opsx query` 命令**

- [ ] **Step 4: 修改 `opsx server` 和 `opsx-agent run` 参数**

- [ ] **Step 5: 运行全部测试**

Run: `go test ./... -race`
Expected: PASS

- [ ] **Step 6: 交叉编译检查**

Run（PowerShell）：

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='linux'
foreach ($arch in 'amd64','arm64','loong64') { $env:GOARCH=$arch; go build -o "bin/linux-$arch/" ./cmd/... }
Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH
```

Expected: 三个架构均编译成功

- [ ] **Step 7: 提交**

```bash
git add internal/cli test/e2e
git commit -m "feat: 新增 PromQL 查询命令与指标采集端到端测试" -m "控制面支持即时查询和范围查询；agent 支持配置采集间隔；端到端测试覆盖采集→上报→查询全链路。"
```

---

### Task 10: 补传限速与压力测试

**Files:**
- Create: `internal/tsdb/backfill_test.go`
- Test: `internal/tsdb/backfill_test.go`、`internal/agent/metrics/backfill_test.go`

**Interfaces:**
- Consumes：`tsdb.DB`（Task 5）、`metrics.Pusher.Backfill`（Task 8）
- Produces:
  - 补传限速：agent 端 `Pusher.Backfill` 每秒最多发送 1000 个样本（可配置 `BackfillRate int`）；控制面不做额外限速（由 agent 端控制）
  - 并发写入安全：多个 agent 同时补传时，TSDB 的 `Appender` 必须并发安全（Prometheus TSDB 本身保证）

- [ ] **Step 1: 写失败测试 `backfill_test.go`（agent 端）**

```go
func TestBackfillThrottlesUnderLoad(t *testing.T) {
	// 构造 10000 条样本的 WAL
	// 调用 Backfill，记录耗时
	// 按 1000 samples/s 限速，应至少耗时 10 秒
	// 实际耗时应在 9～12 秒之间
}

func TestBackfillRespectsContextCancel(t *testing.T) {
	// 构造大量 WAL 数据
	// 2 秒后 cancel ctx
	// Backfill 返回 ctx.Err()
}
```

- [ ] **Step 2: 写失败测试 `backfill_test.go`（控制面端）**

```go
func TestTSDBConcurrentWrites(t *testing.T) {
	// 起 10 个 goroutine，每个写 1000 条 TimeSeries
	// 全部成功，无 panic
	// InstantQuery 能查到所有写入的样本
}
```

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/tsdb/... ./internal/agent/metrics/... -run Backfill`
Expected: 测试失败（限速未实现或并发写 panic）

- [ ] **Step 4: 实现补传限速**

在 `Pusher.Backfill` 中加入 `time.Ticker` 控制发送速率。

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/tsdb/... ./internal/agent/metrics/... -run Backfill -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/agent/metrics internal/tsdb
git commit -m "feat: 新增补传限速与并发写入测试" -m "agent 端补传按每秒 1000 样本限速，避免恢复时压垮控制面；TSDB 并发写入安全。"
```
