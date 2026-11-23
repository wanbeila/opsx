# M4-P10 临时批量命令 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在选定的服务器上执行一条命令。本地策略默认关闭；开启后，白名单外的命令要两人批准，白名单内的命令免批准，两种都完整记入审计。

**Architecture:** `Policy.AdhocCommand` 已经存在，默认零值就是关闭。控制面把 argv 下发给新的任务模块 `command.exec`。agent 不用 shell 解释参数。批准操作名 `command.exec` 已经在默认列表里。

**Tech Stack:** Go 1.26、`internal/agent`、`internal/approval`、现有任务引擎。零新增 Go module，不新增迁移。

**Spec:** `docs/specs/07-operations.md` 第 13 节第一段，`docs/specs/04-security-model.md` 第 6、7.4 节，决策 D-45。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 不通过 `sh`、`bash`、`cmd` 或 `powershell` 执行。argv[0] 的基名是这四个之一时返回 `不通过 shell 执行`，即使写进了白名单。
- 白名单匹配 argv[0] 的基名。额外参数仍算白名单内。不在白名单里的命令必须先消耗 `command.exec` 批准。
- 策略 `enabled: false` 或字段缺失时，agent 拒绝并上报策略拒绝，错误是 `临时命令已关闭`。不执行进程。
- 审计动作 `command.exec`。参数是完整 argv 和节点 id。白名单命令的结果同样是一条审计，不只记拒绝。
- 控制面没有修改 `policy.yaml` 的接口。本计划不加。

本计划明确不做：

- 文件分发和定时任务。
- 交互式终端。

## Review Focus

1. **默认关闭**：不执行，错误是 `临时命令已关闭`——`TestAdhocDisabledByDefault`（Task 1）。
2. **白名单免批准仍审计**：`df -h` 没有批准也能跑，审计里有完整 argv——`TestAllowlistSkipsApproval`（Task 2）。
3. **白名单外没有批准**：进程没有启动——`TestOtherCommandNeedsApproval`（Task 2）。
4. **shell 被拒绝**：白名单里写了 `bash` 也返回 `不通过 shell 执行`——`TestShellNeverRuns`（Task 1）。

---

## 文件结构

```text
internal/agent/task/command.go
internal/agent/task/command_test.go
internal/api/commands.go
internal/api/commands_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M4-P10 临时命令实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type CommandArgs struct {
    Argv []string `json:"argv"`
}

func (m *commandModule) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error)
```

模块名 `command.exec`。`Execute` 先问本地策略，再 `exec.CommandContext`。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: agent 按策略执行 argv

**Files:**
- Create: `internal/agent/task/command.go`、`internal/agent/task/command_test.go`
- Modify: agent 模块注册处（与现有模块同一处）

**Interfaces:**
- Consumes: `Policy.AdhocCommand`。
- Produces: 模块 `command.exec`。

- [ ] **Step 1: 写失败测试**

`TestAdhocDisabledByDefault`：零值策略。错误是 `临时命令已关闭`。假的执行器没有被调用。

`TestShellNeverRuns`：`enabled: true`，白名单含 `bash`，argv 是 `bash -c id`。错误是 `不通过 shell 执行`。

`TestAllowlistRunsArgv`：白名单含 `df`，argv 是 `df -h`。执行器收到的 argv 就是这两段，中间没有拼成一个字符串。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/task/ -count=1 -timeout 120s -run "TestAdhocDisabledByDefault|TestShellNeverRuns|TestAllowlistRunsArgv"`。

- [ ] **Step 3: 实现模块。** 拒绝时走现有的 `ReportPolicyDenial` 路径。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 按本地策略执行临时命令`

### Task 2: 批准与审计

**Files:**
- Create: `internal/api/commands.go`、`internal/api/commands_test.go`

**Interfaces:**
- Consumes: 模块 `command.exec`、`approval.ActionFor("command.exec")`。
- Produces: `POST /api/v1/commands`。

- [ ] **Step 1: 写失败测试**

`TestAllowlistSkipsApproval`：节点策略白名单含 `df`。请求不带批准。任务被接受。审计 `command.exec` 的参数含 `df -h`。

`TestOtherCommandNeedsApproval`：argv 是 `ls`。没有批准时不创建任务。带上匹配的 `command.exec` 批准后创建任务，批准被消耗。

- [ ] **Step 2: 运行确认失败** `go test ./internal/api/ -count=1 -timeout 180s -run "TestAllowlistSkipsApproval|TestOtherCommandNeedsApproval"`。

- [ ] **Step 3: 实现接口。** 白名单判断只看控制面保存的策略摘要里的只读列表；真正能不能跑仍由 agent 再查一次本地文件。摘要缺失时一律要求批准。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/agent/task/ ./internal/api/ ./internal/approval/ -count=1 -timeout 20m -run "TestAdhoc|TestAllowlist|TestOtherCommand|TestShell|TestDefaultOperations"`。

- [ ] **Step 5: 提交** `feat: 临时命令走批准并记入审计`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
