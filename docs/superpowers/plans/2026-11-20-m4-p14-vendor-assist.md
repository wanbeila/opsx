# M4-P14 厂商远程协助 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 客户创建一个限时厂商账号。开通要两人批准，登录强制 TOTP，会话必须有录像，到期自动不能再登录。平台不提供连回厂商的通道。

**Architecture:** 批准操作 `vendor.assist` 和 TOTP 已经存在。本计划给用户加到期时间，并在登录与终端两条路上检查它。录像器是一个接口；终端计划落地后传入真正的录像器。没有录像器时，厂商账号不能开通。请求体里如果出现回调地址，直接拒绝。

**Tech Stack:** Go 1.26、`internal/auth`、`internal/approval`。零新增 Go module。迁移号写作时下一号是 `0031`；若当时已有更大号，改用最大号加一。

**Spec:** `docs/specs/04-security-model.md` 第 12 节，决策 D-48。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 没有 `expires_at` 就返回 `厂商账号必须有到期时间`。
- 没有匹配的 `vendor.assist` 批准就不创建用户。
- 未完成 TOTP 登记的厂商账号，登录返回已有的二次验证错误，不发会话。
- `expires_at` 已过，登录返回 `厂商协助账号已到期`，已有会话作废。
- 请求体含 `callback_url` 或任何 URL 字段时返回 `不提供连回厂商的通道`。开通函数的签名里没有地址参数，测试断言它不会拨号。
- 未配置录像器时返回 `厂商协助需要会话录像`。

本计划明确不做：

- 反向隧道、遥测、向厂商查更新。
- 实现伪终端。它只调用录像器接口。

## Review Focus

1. **到期不能登录**：错误是 `厂商协助账号已到期`——`TestVendorAccountExpires`（Task 1）。
2. **没有批准不创建**——`TestVendorAssistNeedsApproval`（Task 1）。
3. **回调地址被拒绝**，且替身拨号器计数为 0——`TestVendorAssistDoesNotDial`（Task 2）。
4. **没有录像器不能开通**——`TestVendorAssistNeedsRecorder`（Task 2）。

---

## 文件结构

```text
internal/store/migrations/0031_vendor_accounts.sql
internal/auth/vendor.go
internal/auth/vendor_test.go
web/src/pages/Users.tsx
```

执行开始时先单独提交本文件：`docs: 新增 M4-P14 厂商协助实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Recorder interface {
    Open(sessionID, nodeID, actor string) error
    Append(sessionID string, p []byte) error
    Close(sessionID string) error
}

func CreateVendorAccount(ctx context.Context, st Store, rec Recorder, approvalID, actor, username string, expires time.Time) error
```

`rec` 为 nil 时返回 `厂商协助需要会话录像`。

## 并行批次

A: Task 1。B: Task 2。

---

### Task 1: 限时账号

**Files:**
- Create: 迁移、`internal/auth/vendor.go`、`internal/auth/vendor_test.go`
- Modify: 登录路径，在发会话之前检查到期

**Interfaces:**
- Produces: `CreateVendorAccount`。

- [ ] **Step 1: 写失败测试**

`TestVendorAccountExpires`：到期时间是一纳秒前。登录错误是 `厂商协助账号已到期`。把该用户已有的会话再拿去访问接口，会话无效。

`TestVendorAssistNeedsApproval`：批准 id 为空。用户表没有新行。

`TestVendorRequiresExpiry`：零值时间返回 `厂商账号必须有到期时间`。

`TestVendorNeedsTOTP`：账号已创建但没有完成 TOTP 登记。登录返回现有的二次验证错误，不发完整会话。

- [ ] **Step 2: 运行确认失败** `go test ./internal/auth/ -count=1 -timeout 120s -run "TestVendorAccountExpires|TestVendorAssistNeedsApproval|TestVendorRequiresExpiry|TestVendorNeedsTOTP"`。

- [ ] **Step 3: 实现。** 用户页增加「厂商协助」表单：用户名、到期时间、批准号。不提供地址输入框。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 开通限时的厂商协助账号`

### Task 2: 必须录像，并且不向外拨号

**Files:**
- Modify: `internal/auth/vendor.go`、`internal/auth/vendor_test.go`

**Interfaces:**
- Consumes: `Recorder`。

- [ ] **Step 1: 写失败测试**

`TestVendorAssistNeedsRecorder`：`rec` 为 nil。错误是 `厂商协助需要会话录像`。

`TestVendorAssistDoesNotDial`：请求解码出 `callback_url`。错误是 `不提供连回厂商的通道`。注入的 `net.Dialer` 计数为 0。

`TestVendorSessionIsRecorded`：内存录像器。该用户打开会话后，`Open` 被调用，参数里的 actor 是这个用户。

- [ ] **Step 2: 运行确认失败** `go test ./internal/auth/ -count=1 -timeout 120s -run "TestVendorAssistNeedsRecorder|TestVendorAssistDoesNotDial|TestVendorSessionIsRecorded"`。

- [ ] **Step 3: 实现检查。** 厂商用户的后续终端会话把同一个录像器传给终端层；终端层尚未链接时，本任务只保证接口被调用。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/auth/ ./internal/approval/ -count=1 -timeout 20m -run "Vendor|DefaultOperations"`。

- [ ] **Step 5: 提交** `feat: 厂商协助必须录像且不向外连接`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。终端计划落地后，把真正的 `Recorder` 接到 `CreateVendorAccount`。
