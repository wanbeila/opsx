# M5-P4 控制面主备 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 两个控制面一主一备。只有主接受写入和 agent 连接。agent 按已有的多地址规则连接，并会周期性回到首选地址，但不拆掉已经建立的会话。

**Architecture:** agent 的 `servers` 列表和中继用的 `relay.DialOrder` 已经存在。直连控制面时今天只是按顺序试，不会回到第一个。本计划让直连也用 `DialOrder`。主备身份放在外部 PostgreSQL 的一行租约里。元数据仍是 SQLite 时，第二套实例拒绝启动。

**Tech Stack:** Go 1.26、`internal/relay.DialOrder`、M5-P1 的 PostgreSQL 打开方式。零新增 Go module。

**Spec:** `docs/specs/00-decisions.md` 的 D-54，`docs/specs/02-agent-protocol.md` 第 8、9 节。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 元数据不是外部 PostgreSQL 时，带 `--standby` 的启动返回 `主备需要外部 PostgreSQL`，不监听业务端口。
- 备机对会改数据的请求返回 `控制面处于备机`。健康检查仍返回成功，便于看它还活着。
- 租约到期时间是 15 秒，刷新间隔 5 秒。测试注入时钟，不睡眠。
- agent 回到首选地址的间隔沿用 `relay.PreferredRelayInterval`（30 秒）。已经连上的会话不因为这个间隔被主动断开。
- 不做两个主同时写。拿不到租约的一方保持备机。

本计划明确不做：

- 多活。
- 自动把 SQLite 文件复制到另一台机器。

## Review Focus

1. **SQLite 不能当主备**——`TestStandbyRejectsSQLite`（Task 1）。
2. **备机拒绝写入**——`TestStandbyRejectsWrites`（Task 1）。
3. **租约过期后另一侧成为主**——`TestLeaseMoves`（Task 1）。
4. **活会话不被拆掉**——`TestPreferredRetryDoesNotDropSession`（Task 2）。

---

## 文件结构

```text
internal/ha/lease.go
internal/ha/lease_test.go
internal/agent/run.go
internal/agent/servers_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M5-P4 控制面主备实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
func Acquire(ctx context.Context, db *sql.DB, id string, now time.Time) (leader bool, err error)
```

`id` 是本实例的稳定 id。`leader` 为 false 时，调用方只保留健康检查。

## 并行批次

A: Task 1。B: Task 2。Task 2 不依赖 Task 1 的租约，只依赖已有的 `DialOrder`。

---

### Task 1: 租约

**Files:**
- Create: `internal/ha/lease.go`、`internal/ha/lease_test.go`
- Modify: `opsx server` 的启动，在监听之前调用 `Acquire`

**Interfaces:**
- Consumes: M5-P1 的 PostgreSQL 连接。测试用一个最小的 SQL 替身记录哪一行租约被写入，不要求本机有 PostgreSQL。
- Produces: `Acquire`。

- [ ] **Step 1: 写失败测试**

`TestStandbyRejectsSQLite`：DSN 为空且参数要求主备。错误是 `主备需要外部 PostgreSQL`。

`TestStandbyRejectsWrites`：`Acquire` 返回 false。一个会改设置的请求得到 `控制面处于备机`。`/health` 仍成功。

`TestLeaseMoves`：第一实例在 `now` 拿到主。第二实例在同一时刻拿不到。把 `now` 推进 15 秒之后，第二实例拿到主，第一实例的下一次 `Acquire` 返回 false。

- [ ] **Step 2: 运行确认失败** `go test ./internal/ha/ -count=1 -timeout 120s -run "TestStandbyRejectsSQLite|TestStandbyRejectsWrites|TestLeaseMoves"`。

- [ ] **Step 3: 实现租约表的单行更新。** 只有 `expires_at` 早于 `now` 或者持有者就是自己时才能写下自己的 id。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 用租约决定控制面主备`

### Task 2: 直连也回到首选地址

**Files:**
- Modify: `internal/agent/run.go` 的 `dialAny`
- Create: `internal/agent/servers_test.go`

**Interfaces:**
- Consumes: `relay.DialOrder`。

- [ ] **Step 1: 写失败测试**

`TestServerDialUsesPreferredOrder`：两个地址，当前活跃是第二个，距离上次尝试首选已超过 30 秒。下一次拨号先试第一个。

`TestPreferredRetryDoesNotDropSession`：会话已经建立。只推进时钟并触发「该试首选了」的判断。现有会话的关闭计数仍是 0。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/ -count=1 -timeout 120s -run "TestServerDialUsesPreferredOrder|TestPreferredRetryDoesNotDropSession"`。

- [ ] **Step 3: 实现。** 有中继时仍走现在的中继顺序，不叠加控制面地址顺序。没有中继时，把 `Config.Servers` 交给 `DialOrder`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/ha/ ./internal/agent/ ./internal/relay/ -count=1 -timeout 20m -run "Standby|Lease|ServerDial|Preferred|DialOrder"`。

- [ ] **Step 5: 提交** `feat: agent 会回到首选控制面`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。Task 1 依赖 M5-P1 的外部 PostgreSQL 打开方式；那份计划还没落地时，先做 Task 2。
