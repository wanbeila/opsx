# M5-P2 agent 升级 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 由人发起，分批把新版本 agent 推到服务器上。新版本验签后替换并重启；五分钟内连不上控制面就自动退回旧版本。

**Architecture:** 升级用现有的分批和失败阈值。agent 侧保留上一份二进制。时钟由调用方传入，测试不真的等五分钟。验签失败时不替换、不重启。

**Tech Stack:** Go 1.26、现有制品验签和任务分批。零新增 Go module。

**Spec:** `docs/specs/00-decisions.md` 的 D-55，`docs/specs/01-architecture.md` 第 8 节。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 没有人调用发起接口时，不自动升级。
- 签名验证失败返回 `agent 升级包签名无效`，当前二进制的字节不变。
- 回退时限是 5 分钟。测试通过传入 `now` 覆盖，不睡眠。
- 回退成功后，下一次连上控制面时上报的原因是 `新版本在 5 分钟内没有连上控制面`。
- 一批里的失败数超过该批的 `max_failures` 时，后续批次不开始。

本计划明确不做：

- 控制面自己的升级。
- 到点自动升级。

## Review Focus

1. **签名无效不替换**——`TestBadSignatureKeepsBinary`（Task 1）。
2. **五分钟连不上就退回**，并带上规定的原因——`TestRollbackAfterFiveMinutes`（Task 1）。
3. **没有发起就不跑**——`TestUpgradeDoesNotStartItself`（Task 2）。
4. **一批失败过多就停**——`TestUpgradeStopsLaterBatches`（Task 2）。

---

## 文件结构

```text
internal/agent/upgrade.go
internal/agent/upgrade_test.go
internal/api/agentupgrade.go
internal/api/agentupgrade_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M5-P2 agent 升级实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
func Stage(ctx context.Context, currentPath, nextPath string, sigOK bool, now time.Time) (staged Staged, err error)

func RollbackIfUnconnected(staged Staged, connected bool, now time.Time) (reason string, err error)
```

`Staged` 记下旧二进制路径、新二进制路径和替换时刻。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 验签、替换和回退

**Files:**
- Create: `internal/agent/upgrade.go`、`internal/agent/upgrade_test.go`

**Interfaces:**
- Produces: `Stage`、`RollbackIfUnconnected`。

- [ ] **Step 1: 写失败测试**

`TestBadSignatureKeepsBinary`：`sigOK` 为 false。错误是 `agent 升级包签名无效`。当前文件内容不变，没有 `.prev` 文件。

`TestStageSwapsAndKeepsPrevious`：`sigOK` 为 true。当前路径的内容变成新版本，旁边留下旧内容。

`TestRollbackAfterFiveMinutes`：`connected` 为 false，`now` 比替换时刻晚 5 分钟加 1 毫秒。当前路径恢复旧内容。原因是 `新版本在 5 分钟内没有连上控制面`。早 1 毫秒则不回退。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/ -count=1 -timeout 120s -run "TestBadSignatureKeepsBinary|TestStageSwapsAndKeepsPrevious|TestRollbackAfterFiveMinutes"`。

- [ ] **Step 3: 实现。** 替换用同一目录里的临时文件再换名。回退同样换名。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: agent 升级失败时退回旧版本`

### Task 2: 人工发起和分批

**Files:**
- Create: `internal/api/agentupgrade.go`、`internal/api/agentupgrade_test.go`

**Interfaces:**
- Consumes: `Stage`。
- Produces: `POST /api/v1/agents/upgrade`。

- [ ] **Step 1: 写失败测试**

`TestUpgradeDoesNotStartItself`：只推进时钟，不调用发起接口。没有节点进入升级状态。

`TestUpgradeStopsLaterBatches`：两批，`max_failures` 是 0。第一批的节点验签失败。第二批的节点二进制不变。

- [ ] **Step 2: 运行确认失败** `go test ./internal/api/ -count=1 -timeout 180s -run "TestUpgradeDoesNotStartItself|TestUpgradeStopsLaterBatches"`。

- [ ] **Step 3: 实现发起接口。** 请求体包含制品 id、批次大小和 `max_failures`。权限用已有的 `node.write`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/agent/ ./internal/api/ -count=1 -timeout 20m -run Upgrade`。

- [ ] **Step 5: 提交** `feat: 由人分批发起 agent 升级`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
