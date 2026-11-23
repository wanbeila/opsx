# 按需 外部 KMS 与主密钥分片 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 主密钥仍默认来自本机文件或环境变量。在此之外，可以把它拆成若干份，也可以改从外部 KMS 解出。

**Architecture:** 现有托管是口令加密导出，主密钥不进数据库。本计划先把来源收成一个接口，文件和环境变量是两个实现。分片用门限：凑够份数才能还原，少一份就失败。外部 KMS 是一个只在配置了地址时才拨号的 HTTP 解包，令牌不进日志。

**Tech Stack:** Go 1.26、`internal/crypto/seal`。零新增 Go module。分片用标准库实现 Shamir 门限，不引入新的秘密共享库。

**Spec:** `docs/specs/04-security-model.md` 第 8、10.2 节，以及第 15 节「按需：外部 KMS；主密钥分片」。口令导出（D-19）保持不变。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 不配置分片和 KMS 时，现有的文件、环境变量和口令导出行为不变。
- 份数小于门限，或门限小于 2，返回 `门限至少为 2 且不能大于份数`。
- 还原时少一份就返回 `主密钥分片不足`，不输出部分密钥。
- KMS 地址为空时不拨号。令牌只从环境变量 `OPSX_KMS_TOKEN` 读取，不出现在审计、日志和错误字符串里。
- KMS 返回非 200 时返回 `外部 KMS 解包失败`，不回退到空密钥。

本计划明确不做：

- 替换 D-19 的口令导出。
- 把主密钥写进数据库或普通备份。

## Review Focus

1. **默认来源不变**：不配置时读到的仍是文件里的密钥——`TestFileSourceUnchanged`（Task 1）。
2. **少一份不能还原**——`TestSplitNeedsThreshold`（Task 2）。
3. **令牌不进错误文本**——`TestKMSTokenStaysOutOfErrors`（Task 3）。
4. **地址为空不拨号**——`TestKMSEmptyDoesNotDial`（Task 3）。

---

## 文件结构

```text
internal/crypto/seal/source.go
internal/crypto/seal/split.go
internal/crypto/seal/kms.go
internal/crypto/seal/source_test.go
```

执行开始时先单独提交本文件：`docs: 新增主密钥来源实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Source interface {
    Unwrap(ctx context.Context) ([]byte, error)
}

func FileSource(path string) Source
func EnvSource(name string) Source
func Split(key []byte, threshold, shares int) ([][]byte, error)
func Combine(parts [][]byte) ([]byte, error)
func KMSSource(endpoint, tokenEnv string) Source
```

## 并行批次

A: Task 1。B: Task 2。C: Task 3。

---

### Task 1: 来源接口

**Files:**
- Create: `internal/crypto/seal/source.go`、`internal/crypto/seal/source_test.go`
- Modify: 读取主密钥的现有入口，改为 `Source`

**Interfaces:**
- Produces: `Source`、`FileSource`、`EnvSource`。

- [ ] **Step 1: 写失败测试**

`TestFileSourceUnchanged`：文件里是 32 字节。`Unwrap` 返回这 32 字节。

`TestEnvSource`：环境变量有值时用它。文件同时存在时，显式选择了环境变量就不用文件。

- [ ] **Step 2: 运行确认失败** `go test ./internal/crypto/seal/ -count=1 -timeout 120s -run "TestFileSourceUnchanged|TestEnvSource"`。

- [ ] **Step 3: 实现。** 未选择时的默认来源与现在的查找顺序相同。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 把主密钥来源收成接口`

### Task 2: 门限分片

**Files:**
- Create: `internal/crypto/seal/split.go`
- Modify: `internal/crypto/seal/source_test.go`、`opsx` 的 key 子命令

**Interfaces:**
- Produces: `Split`、`Combine`。命令是 `opsx key split` 和 `opsx key combine`。

- [ ] **Step 1: 写失败测试**

`TestSplitNeedsThreshold`：3 份、门限 2。任意 2 份 `Combine` 得到原密钥。只给 1 份时错误是 `主密钥分片不足`，返回的切片是 nil。

`TestSplitRejectsBadThreshold`：门限 1 或门限 4 份数 3。错误是 `门限至少为 2 且不能大于份数`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/crypto/seal/ -count=1 -timeout 120s -run "TestSplitNeedsThreshold|TestSplitRejectsBadThreshold"`。

- [ ] **Step 3: 实现 Shamir 门限。** 命令把每一份写到调用者指定的路径，权限 0600。不把份数打印到标准输出。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 主密钥可以按门限分片`

### Task 3: 外部 KMS

**Files:**
- Create: `internal/crypto/seal/kms.go`

**Interfaces:**
- Produces: `KMSSource`。

- [ ] **Step 1: 写失败测试**

`TestKMSEmptyDoesNotDial`：地址为空。拨号计数为 0。错误不是成功。

`TestKMSTokenStaysOutOfErrors`：对端返回 500，令牌是 `sekret-token`。错误是 `外部 KMS 解包失败`，错误字符串里没有 `sekret-token`。

`TestKMSUnwraps`：对端返回 200 和 32 字节。`Unwrap` 得到这 32 字节。请求头里的令牌等于环境变量。

- [ ] **Step 2: 运行确认失败** `go test ./internal/crypto/seal/ -count=1 -timeout 120s -run "TestKMSEmptyDoesNotDial|TestKMSTokenStaysOutOfErrors|TestKMSUnwraps"`。

- [ ] **Step 3: 实现。** 只支持 HTTPS。`http://` 返回 `KMS 需要 HTTPS`。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/crypto/seal/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 主密钥可以从外部 KMS 解出`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。这三项目前没有客户点名；确认要做再执行。
