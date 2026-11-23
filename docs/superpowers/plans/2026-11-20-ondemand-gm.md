# 按需 国密 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把哈希、签名和 TLS 收进一个可替换的套件。没有客户点名时，套件只有标准算法；点名之后按 Web 入口、agent 通信、内部签名的顺序接入国密。

**Architecture:** 加密已经集中在 `internal/crypto`。本计划加一个套件接口，默认实现就是现在的标准库调用。名字 `gm` 在 Task 1 里明确返回未接入。Task 2 及以后只有在某次对话里点名了具体客户要求时才执行。

**Tech Stack:** Go 1.26、`internal/crypto`。Task 1 零新增 Go module。Task 2 若需要国密库，先停下来把库名和许可证写进本计划，再执行。

**Spec:** `docs/specs/04-security-model.md` 第 14.2 节，决策 D-51。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。提交 Conventional Commits，英文前缀，中文说明。
- 默认套件名是 `std`。空配置等于 `std`。
- `gm` 在 Task 1 完成、Task 2 未做时返回 `国密套件尚未接入`，服务器仍用标准 TLS 启动。
- 不在 Task 1 里写入 SM2、SM3、SM4 的实现。
- Task 2、Task 3、Task 4 没有客户点名就不执行。

本计划明确不做：

- 在没有客户要求时替换现有证书算法。
- 自己设计一套国密协议。

## Review Focus

1. **默认仍是标准算法**：现有的 TLS 测试继续通过——`TestDefaultSuiteIsStd`（Task 1）。
2. **未接入时不装成国密**：错误是 `国密套件尚未接入`——`TestGMNotWired`（Task 1）。
3. **Web 入口是第一处替换**：Task 2 的测试只检查控制面监听，不检查 agent——`TestWebUsesGMSuite`（Task 2）。

---

## 文件结构

```text
internal/crypto/suite/suite.go
internal/crypto/suite/suite_test.go
internal/crypto/suite/std.go
```

Task 2 及以后才新增 `internal/crypto/suite/gm.go`。

执行开始时先单独提交本文件：`docs: 新增国密套件实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Suite interface {
    Name() string
    ServerTLS(cert tls.Certificate) (*tls.Config, error)
    Hash(data []byte) []byte
    Sign(key ed25519.PrivateKey, data []byte) []byte
}

func Open(name string) (Suite, error)
```

## 并行批次

只有 Task 1 可以现在做。Task 2 依赖客户点名和 Task 1。Task 3 依赖 Task 2。Task 4 依赖 Task 3。

---

### Task 1: 套件接口

**Files:**
- Create: `internal/crypto/suite/suite.go`、`std.go`、`suite_test.go`
- Modify: 控制面和 agent 构造 `tls.Config` 的地方，改为 `Open("std")`

**Interfaces:**
- Produces: `Suite`、`Open`。

- [ ] **Step 1: 写失败测试**

`TestDefaultSuiteIsStd`：`Open("")` 的名字是 `std`。`Hash` 等于 SHA-256。`ServerTLS` 能完成一次标准库客户端握手。

`TestGMNotWired`：`Open("gm")` 返回 `国密套件尚未接入`。

`TestUnknownSuite`：`Open("other")` 返回 `未知加密套件`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/crypto/suite/ -count=1 -timeout 120s -run "TestDefaultSuiteIsStd|TestGMNotWired|TestUnknownSuite"`。

- [ ] **Step 3: 实现 `std`。** 行为与替换前的标准库调用一致。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/crypto/... -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 把加密操作收进可替换的套件`

### Task 2: 控制面 Web 的国密 TLS

只有客户已经点名要求时才做。

**Files:**
- Create: `internal/crypto/suite/gm.go`
- Modify: 控制面 Web 监听使用 `Open(configuredName)`

- [ ] **Step 1: 写失败测试** `TestWebUsesGMSuite`。配置名是 `gm`。标准库 TLS 客户端握手失败。套件提供的国密客户端握手成功。agent 的拨号仍使用 `std`，这个测试里 agent 拨号的套件名是 `std`。

- [ ] **Step 2: 运行确认失败。**

- [ ] **Step 3: 接入国密 TLS。** 先把选定的库和许可证补进本计划，再写代码。

- [ ] **Step 4: 运行确认通过。**

- [ ] **Step 5: 提交** `feat: 控制面 Web 入口支持国密 TLS`

### Task 3: agent 与控制面的通信

依赖 Task 2。

**Files:**
- Modify: agent 拨号和控制面 agent 入口，两边都调用 `Open(configuredName)`

- [ ] **Step 1: 写失败测试** `TestSuiteMismatchRefusesHandshake`。两端都是 `std` 时，现有的 mTLS 测试仍通过。一端 `std`、一端 `gm` 时，握手失败，错误含 `加密套件不一致`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/ ./internal/server/ -count=1 -timeout 180s -run TestSuiteMismatchRefusesHandshake`。

- [ ] **Step 3: 两边使用同一个已配置的套件名。**

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: agent 通信使用同一加密套件`

### Task 4: 包签名与审计摘要

依赖 Task 3。

**Files:**
- Modify: 包签名与 `internal/audit` 的哈希计算，改为调用套件的 `Sign` 和 `Hash`

- [ ] **Step 1: 写失败测试** `TestStdSuiteVerifiesOldSignatures`。套件是 `std` 时，Task 1 之前产生的包签名和审计链仍验证通过。`Hash` 的结果与直接 SHA-256 相同。

- [ ] **Step 2: 运行确认失败** `go test ./internal/audit/ ./internal/pkgformat/ -count=1 -timeout 180s -run TestStdSuiteVerifiesOldSignatures`。

- [ ] **Step 3: 把这两处改成调用套件。** 不改变 `std` 的算法。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 签名和审计摘要走加密套件`

---

## 执行说明

没有客户点名时，只执行 Task 1。Task 2 及以后先停下来确认库和许可证。确认后按 executing-plans 在本会话里逐项做。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
