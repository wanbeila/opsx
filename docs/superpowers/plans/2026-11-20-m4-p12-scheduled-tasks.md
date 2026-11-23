# M4-P12 定时任务 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按包里声明的间隔，在服务器上执行已注册的内置操作。不提供任意 crontab。

**Architecture:** 包清单今天会忽略 `jobs`。本计划把它解析成名字、间隔和 builtin。调度器只下发已经在 agent 模块表里的名字。操作人不能在界面上填写 cron 表达式。

**Tech Stack:** Go 1.26、`internal/pkgformat`、现有任务引擎。零新增 Go module。迁移号写作时下一号是 `0029`；若当时已有更大号，改用最大号加一。

**Spec:** `docs/specs/07-operations.md` 第 13 节第三段。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 间隔小于一分钟返回 `定时任务间隔不能小于 1 分钟`。
- 请求里出现 cron 表达式字段时返回 `不提供任意 crontab`，不保存。
- builtin 不在模块表里时返回 `未知模块`，不下发任务。
- 一次触发失败不改变下一轮的计划时间，也不自动改间隔。

本计划明确不做：

- 临时命令和文件分发。
- 让操作人在界面上新增包里没有的任务。

## Review Focus

1. **cron 被拒绝**：不产生调度行——`TestRejectsCrontab`（Task 1）。
2. **未知模块**：不创建任务——`TestUnknownBuiltinDoesNotRun`（Task 2）。
3. **失败不把间隔改成立刻重试**：下一次仍按原间隔——`TestFailureKeepsInterval`（Task 2）。

---

## 文件结构

```text
internal/pkgformat/jobs.go
internal/schedule/jobs.go
internal/schedule/jobs_test.go
internal/store/migrations/0029_package_jobs.sql
```

执行开始时先单独提交本文件：`docs: 新增 M4-P12 定时任务实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Job struct {
    Name     string
    Every    time.Duration
    Builtin  string
}

func ParseJobs(node yaml.Node) ([]Job, error)
func (s *Runner) Due(ctx context.Context, now time.Time) ([]Job, error)
```

包字段：

```yaml
jobs:
  - name: cleanup
    every: 24h
    builtin: file.prune
```

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 解析包里的任务

**Files:**
- Create: `internal/pkgformat/jobs.go`、`internal/pkgformat/jobs_test.go`
- Modify: `internal/pkgformat/package.go`（增加 `Jobs yaml.Node`）

**Interfaces:**
- Produces: `ParseJobs`。

- [ ] **Step 1: 写失败测试**

`TestParseJobs`：上面的 YAML 得到一项，间隔 24 小时，builtin `file.prune`。

`TestParseJobsRejectsShortInterval`：`every: 30s` 返回 `定时任务间隔不能小于 1 分钟`。

`TestRejectsCrontab`：字段 `cron: "0 * * * *"` 返回 `不提供任意 crontab`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/pkgformat/ -count=1 -timeout 120s -run "TestParseJobs|TestParseJobsRejectsShortInterval|TestRejectsCrontab"`。

- [ ] **Step 3: 实现解析。** 只接受 `name`、`every`、`builtin` 三个字段。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 解析包里声明的定时任务`

### Task 2: 到点只跑已注册的模块

**Files:**
- Create: `internal/schedule/jobs.go`、`internal/schedule/jobs_test.go`、迁移

**Interfaces:**
- Consumes: `ParseJobs`、模块表的名字集合。
- Produces: `Runner.Due`。

- [ ] **Step 1: 写失败测试**

`TestUnknownBuiltinDoesNotRun`：builtin 不在给定的名字集合里。错误是 `未知模块`。任务表不增加行。

`TestFailureKeepsInterval`：第一次执行返回错误。`next_run` 仍是这次计划时间加上原间隔，而不是现在。

- [ ] **Step 2: 运行确认失败** `go test ./internal/schedule/ -count=1 -timeout 120s -run "TestUnknownBuiltinDoesNotRun|TestFailureKeepsInterval"`。

- [ ] **Step 3: 实现调度。** 界面只展示包里声明的任务和下一次时间，没有 cron 输入框。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/pkgformat/ ./internal/schedule/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 到点执行包里声明的内置操作`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
