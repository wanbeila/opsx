# M4-P11 文件分发 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把一个文件推到选定服务器的指定目录，目录必须落在 agent 本地策略允许写入的路径里。

**Architecture:** 已有文件模块和 `Policy.Paths.Writable`。本计划加一个只做分发的任务：控制面提交内容的 sha256 和目标路径，agent 先 `filepath.Clean`，再判断清理后的路径是否在某个可写目录之下。策略文件仍只能在本机改。

**Tech Stack:** Go 1.26、`internal/agent/task`。零新增 Go module，不新增迁移。

**Spec:** `docs/specs/07-operations.md` 第 13 节第二段，`docs/specs/04-security-model.md` 第 6 节的 `paths.writable`。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 目标路径先 `filepath.Clean`。清理后不在任一可写目录之下，返回 `路径不在允许写入的目录内`，不创建文件。
- 可写目录列表为空时，同样拒绝。
- 写入前核对 sha256。不一致就删除刚写的临时文件，不留下半份目标文件。
- 审计动作 `file.distribute`。参数是目标路径和 sha256，不含文件内容。

本计划明确不做：

- 临时命令和定时任务。
- 从控制面修改 `policy.yaml`。

## Review Focus

1. **路径逃出可写目录**：`/opt/opsx/../../etc/passwd` 清理后被拒绝，`/etc/passwd` 不存在——`TestDistributeCleansPath`（Task 1）。
2. **校验失败不留文件**：目标路径上没有文件——`TestDistributeDropsBadHash`（Task 1）。
3. **可写目录为空**：拒绝——`TestDistributeRejectsEmptyWritable`（Task 1）。

---

## 文件结构

```text
internal/agent/task/distribute.go
internal/agent/task/distribute_test.go
internal/api/distribute.go
internal/api/distribute_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M4-P11 文件分发实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type DistributeArgs struct {
    Path   string `json:"path"`
    SHA256 string `json:"sha256"`
    Content []byte `json:"content"`
}

func (m *distributeModule) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error)
```

模块名 `file.distribute`。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 只写在允许的目录里

**Files:**
- Create: `internal/agent/task/distribute.go`、`internal/agent/task/distribute_test.go`

**Interfaces:**
- Consumes: `Policy.Paths.Writable`。
- Produces: 模块 `file.distribute`。

- [ ] **Step 1: 写失败测试**

`TestDistributeCleansPath`：可写目录是临时目录下的 `opt`。路径是 `opt/../../outside`。错误是 `路径不在允许写入的目录内`。`outside` 不存在。

`TestDistributeWritesInside`：路径在 `opt` 下。文件内容与提交的字节相同。

`TestDistributeDropsBadHash`：sha256 与内容不符。目标路径不存在。

`TestDistributeRejectsEmptyWritable`：可写列表为空。错误同上。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/task/ -count=1 -timeout 120s -run "TestDistributeCleansPath|TestDistributeWritesInside|TestDistributeDropsBadHash|TestDistributeRejectsEmptyWritable"`。

- [ ] **Step 3: 实现。** 先写同目录临时文件，校验后再换名。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 只把文件分发到允许写入的目录`

### Task 2: 接口与审计

**Files:**
- Create: `internal/api/distribute.go`、`internal/api/distribute_test.go`

- [ ] **Step 1: 写失败测试** `TestDistributeAuditsPathAndHash`。成功后审计 `file.distribute` 的参数含目标路径和 sha256，不含内容里的标记字符串。

- [ ] **Step 2: 运行确认失败** `go test ./internal/api/ -count=1 -timeout 180s -run TestDistributeAuditsPathAndHash`。

- [ ] **Step 3: 实现 `POST /api/v1/files`。** 权限动作用已有的 `node.exec`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/agent/task/ ./internal/api/ -count=1 -timeout 20m -run TestDistribute`。

- [ ] **Step 5: 提交** `feat: 记录文件分发的路径和校验值`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
