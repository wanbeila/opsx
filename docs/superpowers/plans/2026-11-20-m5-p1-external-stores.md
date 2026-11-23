# M5-P1 外部存储 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 元数据可以改用外部 PostgreSQL，监控可以经 remote_write 写到外部时序库。默认仍是内嵌的 SQLite 和本地时序库。

**Architecture:** `github.com/jackc/pgx/v5` 已经在 go.mod。空的 `OPSX_META_DSN` 继续打开现在的 SQLite 文件。PostgreSQL 只在环境变量给出 `postgres://` 时使用。指标侧增加一个向外的 remote_write；本地时序库默认照写。没有外部数据库时，现有测试一个不改地通过。

**Tech Stack:** Go 1.26、pgx、现有 Prometheus remote_write。零新增 Go module。

**Spec:** `docs/specs/01-architecture.md` 第 2、6、8 节，决策 D-25、D-54 的前半（元数据换外部 PostgreSQL）。主备选主不在本计划。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 不设置 `OPSX_META_DSN` 时，数据文件、迁移和行为与现在一致。
- DSN 不是 `postgres://` 或 `postgresql://` 时返回 `元数据存储只接受 PostgreSQL`，不打开连接。
- `OPSX_TEST_POSTGRES` 为空时，PostgreSQL 往返测试跳过，不算失败。
- `metrics_remote_write` 为空时不向外发。默认本地时序库继续写入。只有 `metrics_local=false` 才停写本地。
- 向外的写入失败要记日志并在下一轮重试，不丢掉本地已写入的样本。

本计划明确不做：

- 两个控制面抢主。
- 把 SQLite 的历史数据自动搬到 PostgreSQL。切换时由操作人自行迁移。

## Review Focus

1. **默认仍是 SQLite**：不设环境变量时打开的是文件库——`TestDefaultStoreIsSQLite`（Task 1）。
2. **错误的 DSN 不连接**——`TestRejectsNonPostgresDSN`（Task 1）。
3. **外部写入失败仍留下本地样本**——`TestRemoteWriteFailureKeepsLocal`（Task 2）。
4. **关闭本地是显式的**：`metrics_local=false` 且地址为空时返回 `关闭本地时序库必须配置外部地址`——`TestLocalOffNeedsRemote`（Task 2）。

---

## 文件结构

```text
internal/store/open.go
internal/store/postgres_test.go
internal/tsdb/remotewrite.go
internal/tsdb/remotewrite_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M5-P1 外部存储实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
func Open(ctx context.Context, sqlitePath, dsn string) (*Store, error)

func Forward(ctx context.Context, endpoint string, body []byte) error
```

`Open` 的 `dsn` 为空时忽略它，行为等于今天的 `store.Open(sqlitePath)`。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 元数据 DSN

**Files:**
- Modify: `internal/store` 的打开入口
- Create: `internal/store/postgres_test.go`

**Interfaces:**
- Produces: `Open(ctx, sqlitePath, dsn)`。现有的单参数调用改成空 DSN，行为不变。

- [ ] **Step 1: 写失败测试**

`TestDefaultStoreIsSQLite`：DSN 为空。写入一行设置，从同一个 SQLite 文件读回。

`TestRejectsNonPostgresDSN`：DSN 是 `mysql://localhost/x`。错误是 `元数据存储只接受 PostgreSQL`。

`TestPostgresRoundTrip`：`OPSX_TEST_POSTGRES` 为空则跳过。否则用该 DSN 跑一次设置的写入和读回，并确认迁移能建表。

- [ ] **Step 2: 运行确认失败** `go test ./internal/store/ -count=1 -timeout 180s -run "TestDefaultStoreIsSQLite|TestRejectsNonPostgresDSN|TestPostgresRoundTrip"`。

- [ ] **Step 3: 实现。** SQLite 与 PostgreSQL 的占位符差异放在打开时选定的一个小方言里。先改到现有 `go test ./internal/store` 在 SQLite 下通过；PostgreSQL 的语句差异以 `TestPostgresRoundTrip` 能跑通为准，不在本计划里逐条列出 SQL。

- [ ] **Step 4: 运行确认通过** 同上，外加 `go test ./internal/store/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 元数据可以改用外部 PostgreSQL`

### Task 2: 向外的 remote_write

**Files:**
- Create: `internal/tsdb/remotewrite.go`、`internal/tsdb/remotewrite_test.go`
- Modify: 指标维护循环，在本地写入之后调用 `Forward`

**Interfaces:**
- Produces: `Forward`。

- [ ] **Step 1: 写失败测试**

`TestRemoteWriteFailureKeepsLocal`：对端返回 500。本地查询仍能读到刚才的样本。

`TestLocalOffNeedsRemote`：`metrics_local=false` 且地址为空。错误是 `关闭本地时序库必须配置外部地址`。

`TestEmptyEndpointDoesNotDial`：地址为空。拨号计数为 0。

- [ ] **Step 2: 运行确认失败** `go test ./internal/tsdb/ -count=1 -timeout 120s -run "TestRemoteWriteFailureKeepsLocal|TestLocalOffNeedsRemote|TestEmptyEndpointDoesNotDial"`。

- [ ] **Step 3: 实现。** 请求体用仓库里已经在用的 remote_write 编码。设置项是 `metrics_remote_write` 和 `metrics_local`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/store/ ./internal/tsdb/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 指标可以写到外部时序库`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
