# M4-P7 定时备份 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按计划备份实例数据，校验完整性后按份数保留，并能在两人批准后恢复；恢复前先自动再备一份。

**Architecture:** 控制面备份已经在 `internal/backup`。本计划不碰它。实例备份走包里已声明的 `hooks.backup` / `hooks.restore`（例如 `postgres.dump`），由任务引擎下发到实例所在节点。调度、保留和存放位置在控制面。NFS 就是一个本机挂载路径。MinIO 和 S3 兼容存储用标准库 `net/http` 发 PUT/GET/HEAD，不新增 Go module。

**Tech Stack:** Go 1.26、现有任务引擎、`internal/pkgformat`、`internal/approval`、React 页面。迁移号写作时下一号是 `0026`；若当时已有更大号，改用最大号加一。

**Spec:** `docs/specs/07-operations.md` 第 6 节，以及 [03-package-format.md](../../specs/03-package-format.md) 第 4、15、16、17.2 节。控制面自身的备份与演练不在本计划。外部数据库的升级前确认（D-35）不在本计划。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。Go module `github.com/suaniao-tech/opsx`。零新增 Go module。
- 提交 Conventional Commits，英文前缀，中文说明。
- 不重做 `internal/backup` 的打包、恢复、演练，也不重做 `product.ConfirmBackup`。
- 实例恢复的批准操作名是 `instance.restore`，载荷是备份记录 id。不占用已有的 `backup.restore`。
- 新备份的 sha256 对不上时，这次记失败，不删除任何一份旧的成功备份。
- 保留份数只在新备份校验成功之后才裁剪。
- 恢复前的自动备份失败时返回 `恢复前备份失败`，不替换实例数据。
- 存放位置和业务数据在同一块磁盘时，未确认就返回 `备份位置与业务数据同盘，需要确认`；确认后仍保存，并在界面上保留提示「建议不要和业务数据放在同一块磁盘」。
- 校验只比较归档 sha256。恢复验证写到临时目录，不启动实例，不连接 agent。

本计划明确不做：

- 控制面 `opsx.db` 的定时备份。
- 把恢复验证启动成一套临时控制面。
- 代替客户备份外部服务里的库（仍走 D-35 的人工确认）。

## Review Focus

1. **新备份校验失败**：旧的成功备份还在，份数不减少——`TestFailedBackupKeepsPrevious`（Task 1）。
2. **同盘未确认**：返回 `备份位置与业务数据同盘，需要确认`，不创建调度——`TestSameDiskNeedsAck`（Task 2）。
3. **恢复前备份失败**：实例数据目录的标记文件不变——`TestRestoreStopsWhenPreBackupFails`（Task 3）。
4. **恢复验证**：临时目录里有还原出的文件，实例目录没有被替换，也没有监听——`TestVerifyRestoresAside`（Task 4）。

---

## 文件结构

```text
internal/store/migrations/0026_instance_backups.sql
internal/instancebackup/schedule.go
internal/instancebackup/store.go          # local / s3
internal/instancebackup/restore.go
internal/instancebackup/*_test.go
internal/agent/task/backup.go             # 模块 backup.run、backup.restore
internal/approval/ops.go                  # 增加 instance.restore
web/src/pages/InstanceBackups.tsx
```

执行开始时先单独提交本文件：`docs: 新增 M4-P7 定时备份实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Schedule struct {
    ID         string
    Deployment string
    Every      time.Duration // 不小于 time.Minute
    Keep       int           // 至少 1
    Dest       Dest
    Verify     bool
}

type Dest struct {
    Kind   string // local|s3
    Path   string // local 目录，或 s3 的 bucket/prefix
    Endpoint string
}

func (s *Service) SaveSchedule(ctx context.Context, sch Schedule, sameDiskAck bool) error
func (s *Service) Run(ctx context.Context, scheduleID string, now time.Time) (Backup, error)
func (s *Service) Restore(ctx context.Context, backupID, approvalID, actor string) error
func (s *Service) Verify(ctx context.Context, backupID string) error
```

`hooks.backup` 的 `builtin` 由 agent 模块执行。没有 hook 的包，只复制包参数里 `backup: required` 的文件型参数所在目录。两种都没有的实例，`Run` 返回 `这个实例没有可备份的内容`。

## 并行批次

A: Task 1。B: Task 2。C: Task 3。D: Task 4。

---

### Task 1: 调度、本地存放、校验和保留

**Files:**
- Create: `internal/store/migrations/0026_instance_backups.sql`、`internal/instancebackup/schedule.go`、`internal/instancebackup/schedule_test.go`、`internal/agent/task/backup.go`
- Modify: `internal/pkgformat/package.go`（读出 `hooks.backup` / `hooks.restore` 的 builtin 名）

**Interfaces:**
- Produces: `SaveSchedule`、`Run`、`Backup`。

- [ ] **Step 1: 写失败测试**

`TestRunKeepsNamedCopies`：Keep 为 2。连续三次成功。只剩最新两份，每份记录的 sha256 等于文件内容。

`TestFailedBackupKeepsPrevious`：第二次写入时把归档改短。`Run` 返回错误，第一次的文件还在，记录仍是一份。

`TestNothingToBackup`：包没有 hook、也没有 `backup: required`。错误是 `这个实例没有可备份的内容`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/instancebackup/ -count=1 -timeout 120s -run "TestRunKeepsNamedCopies|TestFailedBackupKeepsPrevious|TestNothingToBackup"`。预期是包不存在。

- [ ] **Step 3: 实现调度与本地 `Run`。** agent 模块名是 `backup.run`。间隔小于一分钟返回 `备份间隔不能小于 1 分钟`。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 按计划备份实例数据`

### Task 2: S3 与同盘确认

**Files:**
- Create: `internal/instancebackup/s3.go`、`internal/instancebackup/s3_test.go`
- Modify: `internal/instancebackup/schedule.go`

- [ ] **Step 1: 写失败测试**

`TestS3PutAndGet`：用 `httptest` 扮演 MinIO。PUT 的对象再 GET 回来，字节相同。

`TestSameDiskNeedsAck`：`sameDiskAck` 为 false，且注入的设备号与数据目录相同。错误是 `备份位置与业务数据同盘，需要确认`，表里没有调度。true 时保存成功。

- [ ] **Step 2: 运行确认失败** `go test ./internal/instancebackup/ -count=1 -timeout 120s -run "TestS3PutAndGet|TestSameDiskNeedsAck"`。

- [ ] **Step 3: 实现。** 签名用 AWS SigV4，区域取 `us-east-1`，路径样式。密钥来自环境变量 `OPSX_BACKUP_S3_KEY` 和 `OPSX_BACKUP_S3_SECRET`，不进审计参数。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 实例备份可以存到对象存储`

### Task 3: 批准后恢复，并先自动再备一次

**Files:**
- Modify: `internal/approval/ops.go`、`internal/instancebackup/restore.go`、`internal/instancebackup/restore_test.go`
- Create: `web/src/pages/InstanceBackups.tsx`（列表、保留份数、恢复按钮走已有的批准重试）

**Interfaces:**
- Consumes: `Run`、现有 `ConsumeApproval`。
- Produces: `Restore`。

- [ ] **Step 1: 写失败测试**

`TestRestoreNeedsApproval`：没有批准时数据不变。

`TestRestoreStopsWhenPreBackupFails`：预备份的存储返回错误。错误是 `恢复前备份失败`。实例目录里的标记文件仍是原来的内容。

`TestRestoreReplacesAfterPreBackup`：预备份成功且批准匹配 `instance.restore`。标记文件变成备份里的内容。

- [ ] **Step 2: 运行确认失败** `go test ./internal/instancebackup/ -count=1 -timeout 120s -run "TestRestoreNeedsApproval|TestRestoreStopsWhenPreBackupFails|TestRestoreReplacesAfterPreBackup"`。

- [ ] **Step 3: 实现 `Restore`。** 先 `Run` 一次同调度的备份，成功后再执行 `hooks.restore`。

- [ ] **Step 4: 运行确认通过** 同上。前端只加页面和路由，文案包含「建议不要和业务数据放在同一块磁盘」。

- [ ] **Step 5: 提交** `feat: 恢复实例前先自动再备一份`

### Task 4: 在临时目录做恢复验证

**Files:**
- Modify: `internal/instancebackup/restore.go`、`internal/instancebackup/restore_test.go`

- [ ] **Step 1: 写失败测试** `TestVerifyRestoresAside`。`Verify` 返回 nil。临时目录里有备份中的标记文件。实例目录的标记文件不变。测试进程没有新的监听套接字（不调用 `server.New`）。

- [ ] **Step 2: 运行确认失败** `go test ./internal/instancebackup/ -count=1 -timeout 120s -run TestVerifyRestoresAside`。

- [ ] **Step 3: 实现。** `Schedule.Verify` 为 true 时，每次成功备份之后调用 `Verify`。验证失败只记这条备份的校验结果，不删除备份。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/instancebackup/ ./internal/approval/ ./internal/product/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 备份完成后可以在临时目录校验`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
