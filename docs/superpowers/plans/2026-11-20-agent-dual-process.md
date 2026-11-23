# 开源 1.0 前 agent 双进程 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 agent 拆成两个进程。网络进程不以 root 执行任务。执行进程以 root 听一个本机套接字，并再次检查本地策略。

**Architecture:** 今天的 `opsx-agent` 一个进程既连控制面又执行模块。本计划把执行留在 `opsx-agent exec`，网络进程只通过本机套接字把已经解析好的步骤交过去。套接字权限是 0600。测试用 `net.Pipe`，不要求 Windows 上有 Unix 套接字。

**Tech Stack:** Go 1.26、`internal/agent/task`。零新增 Go module。

**Spec:** `docs/specs/04-security-model.md` 第 6 节「后续加固」，决策 D-50。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 网络进程里没有模块执行函数。它收到的任务只能写到套接字。
- 套接字文件模式是 `0600`。权限更大时执行进程拒绝监听，错误是 `执行套接字权限过宽`。
- 执行进程对每个步骤再查一次本地策略。策略不允许时返回现有的拒绝，不执行模块。
- 套接字连不上时，网络进程返回 `执行进程不可用`，不在自己的进程里补执行。
- 生产路径的地址是 `/run/opsx/exec.sock`。测试可以传入别的监听器。

本计划明确不做：

- 改变模块本身的行为。
- 让网络进程在执行进程缺席时降级成今天的单进程。

## Review Focus

1. **网络进程不执行模块**——`TestNetProcessDoesNotExecute`（Task 1）。
2. **套接字权限过宽就拒绝监听**——`TestExecSocketPerm`（Task 2）。
3. **执行进程再查策略**——`TestExecChecksPolicyAgain`（Task 2）。
4. **执行进程不在时不降级**——`TestMissingExecDoesNotRunLocally`（Task 1）。

---

## 文件结构

```text
internal/agent/execd/server.go
internal/agent/execd/client.go
internal/agent/execd/execd_test.go
cmd/opsx-agent/exec.go
```

执行开始时先单独提交本文件：`docs: 新增 agent 双进程实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
func Serve(ctx context.Context, ln net.Listener, reg *task.Registry, policyPath string) error
func Dispatch(ctx context.Context, conn net.Conn, spec *agentv1.TaskSpec) error
```

步骤编码用现有的 `TaskSpec`。`Serve` 每一步调用 `Registry.Must` 之前先做策略检查。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 网络进程只转发

**Files:**
- Create: `internal/agent/execd/client.go`、`internal/agent/execd/execd_test.go`
- Modify: agent 收到 `RunTask` 的路径，改为 `Dispatch`

**Interfaces:**
- Produces: `Dispatch`。

- [ ] **Step 1: 写失败测试**

`TestNetProcessDoesNotExecute`：模块的执行计数在 `Dispatch` 之前是 0，`Dispatch` 只把字节写进管道。计数仍是 0。

`TestMissingExecDoesNotRunLocally`：对端立刻关闭。错误是 `执行进程不可用`。模块执行计数仍是 0。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/execd/ -count=1 -timeout 120s -run "TestNetProcessDoesNotExecute|TestMissingExecDoesNotRunLocally"`。

- [ ] **Step 3: 实现 `Dispatch`。** 删掉网络进程路径上对模块 `Execute` 的直接调用。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 网络进程不再直接执行任务`

### Task 2: 执行进程再查策略

**Files:**
- Create: `internal/agent/execd/server.go`、`cmd/opsx-agent/exec.go`
- Modify: `internal/agent/execd/execd_test.go`

**Interfaces:**
- Consumes: `Dispatch` 写入的字节。
- Produces: `Serve`、`opsx-agent exec`。

- [ ] **Step 1: 写失败测试**

`TestExecChecksPolicyAgain`：步骤的模块不在策略允许列表里。`Serve` 返回拒绝，模块执行计数是 0。允许时计数是 1。

`TestExecSocketPerm`：在支持 Unix 权限的系统上，套接字模式不是 `0600` 时返回 `执行套接字权限过宽`。Windows 上这个断言改为：监听器不是由 `Serve` 自己把权限放宽的，调用方传入的监听器被原样使用。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/execd/ -count=1 -timeout 120s -run "TestExecChecksPolicyAgain|TestExecSocketPerm"`。

- [ ] **Step 3: 实现 `Serve` 和子命令。** 子命令默认监听 `/run/opsx/exec.sock`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/agent/... -count=1 -timeout 20m -run "Exec|Dispatch|NetProcess"`。

- [ ] **Step 5: 提交** `feat: 执行进程单独监听并再查策略`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。按 D-50，这份计划排在 M5 之后。
