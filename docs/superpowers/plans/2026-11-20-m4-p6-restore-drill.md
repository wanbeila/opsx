# M4-P6 恢复演练 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把一份控制面备份还原到隔离目录里并校验完整性，不启动服务、不监听、不连接真实 agent，再把演练结果写进正在使用的那份审计日志。

**Architecture:** `backup.Restore` 已经在替换数据前校验清单。演练复用它，但目标目录必须是空的，并且不能是正在使用的数据目录。还原成功后立刻写入 `drill-mode` 标记。`opsx server` 在创建监听之前看到这个标记就退出。演练本身不调用 `server.New`。审计写到另一份已经存在的库，不消耗 `backup.restore` 批准。

**Tech Stack:** Go 1.26、现有 `internal/backup`、`internal/audit`、`internal/cli`。零新增 Go module。不改前端。

**Spec:** `docs/specs/`，主要依据 [04-security-model.md](../../specs/04-security-model.md) 第 10.3 节。定时备份调度、OIDC、LDAP、终端录像、厂商远程协助不在本计划。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交，PowerShell here-string 传提交说明。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。Go module `github.com/suaniao-tech/opsx`。许可证白名单不变。零新增 Go module，前端不改。
- 不重做备份打包、清单校验、`Restore` 的替换规则、哈希链、两人审批、审计留底。
- 演练不调用 `server.New`，不监听端口。
- 隔离目录和正在使用的数据目录用 `filepath.Clean` 比较，相同就拒绝，错误字符串是 `drill data dir is the live data dir`。
- 隔离目录不存在时可以创建。已经存在且非空（含隐藏文件）就拒绝，错误字符串是 `drill data dir is not empty`。不删除里面的东西。
- 标记文件是隔离目录下的 `drill-mode`，内容是一行 `isolated\n`。还原一成功就写，写在打开库校验之前。
- 正在使用的数据目录里必须已经有 `opsx.db`。没有就返回 `drill audit database is missing`，不新建库。
- 审计动作是 `backup.drill`。成功和失败都写。参数只有备份文件名和隔离目录，不含密钥。演员是 `cli`。
- `--drill` 不读取、不消耗 `backup.restore` 批准。
- `opsx server` 在 `server.New` 之前检查标记。标记存在就返回 `这是恢复演练目录，不会监听，也不会连接 agent`。
- 提交 Conventional Commits，英文前缀，中文说明。
- 不新增迁移。

本计划明确不做：

- 定时备份，或每季度自动跑演练。命令说明里写一句建议每季度演练一次。
- 把演练目录启动成只监听本机的控制面。
- 演练副本上的主密钥导入。主密钥本来就不在备份里。
- 改 `backup.Restore` 的覆盖语义。普通 `opsx restore` 不加 `--drill` 时行为不变。

## Review Focus

1. **演练写进正在使用的库**：隔离目录里出现还原后的数据和 `drill-mode`，正在使用的库里原有设置还在，并多一条 `backup.drill` 成功记录——`TestDrillRestoresAside`（Task 1）。
2. **目标就是正在使用的目录**：返回 `drill data dir is the live data dir`，该目录的库不被替换——`TestDrillRefusesLiveDir`（Task 1）。
3. **备份被改过**：返回 `ErrBackupTampered`，隔离目录里没有 `opsx.db`，正在使用的库多一条失败记录——`TestDrillTamperedBackup`（Task 2）。
4. **拿演练目录启动服务**：`opsx server` 在监听前退出，错误含 `这是恢复演练目录`——`TestServerRefusesDrillDir`（Task 3）。

---

## 文件结构

```text
internal/backup/drill.go          # Drill
internal/backup/drill_test.go
internal/cli/server.go            # （修改）--drill、拒绝带标记的数据目录
internal/cli/drill_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M4-P6 恢复演练实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
const DrillMarker = "drill-mode"

type DrillOptions struct {
    BackupFile  string
    DataDir     string // 隔离目录
    LiveDataDir string // 正在使用的数据目录，只用于写审计
}

func Drill(ctx context.Context, opts DrillOptions) error
```

`Drill` 的顺序固定：检查两个目录不同且隔离目录为空，`Restore` 到隔离目录，写标记，打开隔离库并 `audit.VerifyChain`，再往正在使用的库写 `backup.drill`。`Restore` 失败时不写标记，仍然把失败记到正在使用的库。校验失败时标记留着，审计结果是 `failure`。

## 并行批次

A: Task 1。B: Task 2。C: Task 3。

---

### Task 1: 还原到隔离目录并记下成功

**Files:**
- Create: `internal/backup/drill.go`、`internal/backup/drill_test.go`

**Interfaces:**
- Consumes: `backup.Create`、`backup.Restore`、`audit.VerifyChain`、`audit.Log`。
- Produces: `Drill`。

- [ ] **Step 1: 写失败测试**

`TestDrillRestoresAside`：建一个正在使用的目录，写入设置 `marker=live`，再 `Create` 出备份。另建一份只含 `marker=live` 的库当作审计目标，确认它和备份来源可以是同一个目录。隔离目录用一个不存在的子路径。`Drill` 返回 nil。隔离目录里能打开 `opsx.db`，`marker` 仍是 `live`，`drill-mode` 的内容是 `isolated\n`。正在使用的目录里 `marker` 仍是 `live`。`audit.ListAction(..., "backup.drill", ...)` 有一条 `success`。

`TestDrillRefusesLiveDir`：`DataDir` 与 `LiveDataDir` 相同。错误包含 `drill data dir is the live data dir`。该目录的 `marker` 不变，没有 `drill-mode`。

`TestDrillRefusesNonEmptyDir`：隔离目录里先放一个文件。错误包含 `drill data dir is not empty`。那个文件还在，没有 `opsx.db`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/backup/ -count=1 -timeout 120s -run "TestDrillRestoresAside|TestDrillRefusesLiveDir|TestDrillRefusesNonEmptyDir"`。预期是未定义 `Drill`。

- [ ] **Step 3: 实现 `Drill`。** 不监听。不调用 `server`。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 在隔离目录里演练恢复`

### Task 2: 坏备份记失败且不留下库

**Files:**
- Modify: `internal/backup/drill.go`、`internal/backup/drill_test.go`

- [ ] **Step 1: 写失败测试** `TestDrillTamperedBackup`。用现有的 `repackArchive` 改掉归档里某个文件的内容，使清单对不上。`Drill` 返回 `ErrBackupTampered`。隔离目录不存在，或者存在但没有 `opsx.db` 和 `drill-mode`。正在使用的库有一条 `backup.drill`，结果是 `failure`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/backup/ -count=1 -timeout 120s -run TestDrillTamperedBackup`。预期是没有这条失败审计，或隔离目录留下了库。

- [ ] **Step 3: 补上失败路径。** `Restore` 的错误原样返回，但在返回前写失败审计。写审计本身失败时返回审计错误。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 演练失败也记入审计`

### Task 3: 命令接线，并拒绝启动演练目录

**Files:**
- Modify: `internal/cli/server.go`
- Test: `internal/cli/drill_test.go`

**Interfaces:**
- Consumes: `backup.Drill`。
- Produces: `opsx restore --drill`。`opsx server` 拒绝带 `drill-mode` 的数据目录。

- [ ] **Step 1: 写失败测试**

`TestRestoreDrillCommand`：用现有的命令构造方式执行 `restore --drill --backup-file <归档> --data-dir <空目录> --live-data-dir <已有库>`。退出成功。空目录里有 `drill-mode`。已有库的原设置还在。不加 `--approval` 也能成功；把 `approval_operations` 设成含 `backup.restore` 后再演练，批准表仍是空的。

`TestServerRefusesDrillDir`：数据目录里放好 `drill-mode`，执行 `server` 子命令并带上它必填的 `--advertise`。错误包含 `这是恢复演练目录`。用一个很短的超时证明它没有停在 `<-ctx.Done()`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/cli/ -count=1 -timeout 120s -run "TestRestoreDrillCommand|TestServerRefusesDrillDir"`。预期是不认识 `--drill` 或 `--live-data-dir`。

- [ ] **Step 3: 实现。** `--drill` 为真时忽略普通恢复的覆盖警告和批准消耗，改调用 `Drill`。`--live-data-dir` 默认仍是 `/var/lib/opsx/server`。帮助文字包含「建议每季度至少演练一次」。`server` 的 `RunE` 在 `server.New` 之前拒绝标记目录。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/backup/ ./internal/cli/ ./test/e2e/ -count=1 -timeout 20m -run "TestDrill|TestRestore|TestBackup"`。

- [ ] **Step 5: 提交** `feat: 增加恢复演练命令`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
