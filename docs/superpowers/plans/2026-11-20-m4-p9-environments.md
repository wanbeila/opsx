# M4-P9 多环境与版本晋级 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 同一个控制面用环境标签区分部署，权限可以限定环境，并可以要求生产环境必须先在指定环境成功部署过同一产品版本。

**Architecture:** 现有部署没有环境列，变更窗口是站点级设置。本计划加环境表，把已有部署归到名为 `default` 的环境。晋级规则默认关闭。环境自己的变更窗口缺省时沿用站点窗口。跨站点仍只走离线包，本计划不增加站点之间的连接。

**Tech Stack:** Go 1.26、`internal/store`、`internal/authz`、`internal/change`、React。迁移号写作时下一号是 `0028`；若当时已有更大号，改用最大号加一。零新增 Go module。

**Spec:** `docs/specs/07-operations.md` 第 11、12 节，决策 D-43、D-14。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交用 PowerShell here-string。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。零新增 Go module。提交 Conventional Commits，英文前缀，中文说明。
- 不重做站点级变更窗口的时间计算。环境没有自己的窗口时，结果与现在完全一致。
- 晋级来源为空时不检查。已有部署在迁移后仍能升级。
- 权限绑定没有环境时，可见全部环境，与现在的角色行为一致。
- 不连接另一个控制面，也不提供跨站点晋级接口。

本计划明确不做：

- 按服务器分组、按实例缩小权限。规格写了这三维，本计划只做环境这一维。
- 环境之间的网络隔离。

## Review Focus

1. **默认不强制**：来源为空的生产环境可以装从未在别处部署过的版本——`TestPromotionOffByDefault`（Task 2）。
2. **来源没有成功记录**：返回 `版本尚未在 test 成功部署`，不创建部署——`TestPromotionRequiresSource`（Task 2）。
3. **环境窗口**：环境自己的窗口关闭时，站点窗口开着也拒绝——`TestEnvironmentWindowOverridesSite`（Task 3）。
4. **权限**：只有 test 环境权限的用户读不到 prod 的部署——`TestEnvironmentScopeHidesOthers`（Task 1）。

---

## 文件结构

```text
internal/store/migrations/0028_environments.sql
internal/env/env.go
internal/env/promote.go
internal/env/env_test.go
internal/authz/allow.go            # 绑定增加环境
internal/change/window.go          # 先看环境窗口
web/src/pages/Settings.tsx         # 环境与晋级规则
```

执行开始时先单独提交本文件：`docs: 新增 M4-P9 多环境实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
type Environment struct {
    Name           string
    PromoteFrom    string // 空表示不强制
    WindowJSON     string // 空表示沿用站点 change_window
    FreezeJSON     string
}

func (s *Store) ListEnvironments(ctx context.Context) ([]Environment, error)

func CheckPromotion(ctx context.Context, st Store, envName, product, version string) error
```

`CheckPromotion` 在产品安装和升级之前调用。成功的定义是：来源环境里存在同一产品、同一版本、状态为成功的安装记录。

## 并行批次

A: Task 1。B: Task 2。C: Task 3。

---

### Task 1: 环境标签和权限范围

**Files:**
- Create: 迁移、`internal/env/env.go`、`internal/env/env_test.go`
- Modify: `internal/store/deployments.go`、`internal/authz/allow.go`

**Interfaces:**
- Produces: `Environment`、`ListEnvironments`。部署多一列 `environment`，默认 `default`。

- [ ] **Step 1: 写失败测试**

`TestExistingDeploymentsLandInDefault`：迁移前插入的部署，迁移后环境是 `default`。

`TestEnvironmentScopeHidesOthers`：绑定环境只有 `test` 的用户，列出部署时看不到 `prod`。绑定环境为空的用户看得到两边。

- [ ] **Step 2: 运行确认失败** `go test ./internal/env/ ./internal/authz/ -count=1 -timeout 120s -run "TestExistingDeploymentsLandInDefault|TestEnvironmentScopeHidesOthers"`。

- [ ] **Step 3: 实现表、列和列表过滤。** 未知环境名返回 `环境不存在`。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 用环境标签划分部署`

### Task 2: 版本晋级

**Files:**
- Create: `internal/env/promote.go`
- Modify: `internal/env/env_test.go`、产品安装入口（`internal/product/service.go` 的安装与升级）

**Interfaces:**
- Consumes: `Environment.PromoteFrom`。
- Produces: `CheckPromotion`。

- [ ] **Step 1: 写失败测试**

`TestPromotionOffByDefault`：`PromoteFrom` 为空。从未部署过的版本可以安装。

`TestPromotionRequiresSource`：prod 的 `PromoteFrom` 是 `test`，test 没有该版本的成功记录。错误是 `版本尚未在 test 成功部署`，部署表不增加行。test 有成功记录时安装继续。

- [ ] **Step 2: 运行确认失败** `go test ./internal/env/ ./internal/product/ -count=1 -timeout 180s -run "TestPromotionOffByDefault|TestPromotionRequiresSource"`。

- [ ] **Step 3: 在安装和升级的第一处校验调用 `CheckPromotion`。**

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 按环境要求版本先在来源环境成功`

### Task 3: 环境自己的变更窗口

**Files:**
- Modify: `internal/change/window.go`、`web/src/pages/Settings.tsx`

**Interfaces:**
- Consumes: `Environment.WindowJSON`。

- [ ] **Step 1: 写失败测试** `TestEnvironmentWindowOverridesSite`。站点窗口允许当前时刻，环境窗口写成一段不包含当前时刻的时间。针对该环境的变更返回现有的窗口外错误。环境窗口为空时，同一时刻允许。

- [ ] **Step 2: 运行确认失败** `go test ./internal/change/ -count=1 -timeout 120s -run TestEnvironmentWindowOverridesSite`。

- [ ] **Step 3: 实现。** 冻结同理：环境冻结优先于站点冻结。设置页可以编辑每个环境的晋级来源、窗口和冻结。

- [ ] **Step 4: 运行确认通过** 同上。然后 `go test ./internal/env/ ./internal/change/ ./internal/authz/ ./internal/product/ -count=1 -timeout 20m`。

- [ ] **Step 5: 提交** `feat: 变更窗口可以按环境覆盖`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
