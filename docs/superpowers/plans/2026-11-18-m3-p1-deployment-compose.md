# M3-P1 部署实例与 compose 运行时 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出持久化的部署实例（Deployment）与 compose 运行时，支持单包部署到一组节点、版本目录 + current 软链切换、升级与失败自动回滚（switch）、分批滚动与健康检查。做完即可「compose 拉起 Postgres/Redis、systemd 部署 system-server、完成一次升级和一次失败回滚」——M3 验收场景的核心地基。

**Architecture:** 在 M2-P4 的 systemd 步骤构造器基础上：① 引入 `Layout.Current`（current 软链），服务引用 current 路径而非固定版本目录，使升级/回滚只需切软链 + 重启；② 新增 compose 运行时构造器（镜像 `docker load` + compose 文件 + `compose up`）；③ agent 新增 `docker.load`/`compose.up`/`compose.down`/`release.switch` 模块；④ 控制面新增 `internal/deployment` 服务持久化 Deployment 与每节点状态，编排部署/升级/回滚（分批、健康检查、失败按 rollback 策略处理）；⑤ REST API + 实例管理 UI。Bundle 多阶段编排留 M3-P3。

**Tech Stack:** Go 1.26、既有依赖（grpc/protobuf、modernc.org/sqlite、chi、cobra、yaml/v3）；前端 React 18 + antd 5（浅色主题）+ echarts + lucide。无新增第三方依赖。

**Spec:** `docs/specs/`，主要依据 [03-package-format.md](../../specs/03-package-format.md) 第 4、7.2、7.3、15、16、19 节，[07-operations.md](../../specs/07-operations.md) 第 7、12 节，决策 D-29、D-31（边界部分）、D-36。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26.7`；`CGO_ENABLED=0`，三架构交叉编译。
- 许可证 Apache-2.0；本计划不引入新依赖。
- 实例目录布局（spec 01 §4）：`/opt/opsx/apps/<实例名>/releases/<version>-<revision>/`、`shared/`（跨版本持久）、`current` 软链指向当前 release。scope:node 实例名=包名。
- **服务引用 current 路径**：systemd unit 的 ExecStart 与 compose 文件路径用 `{{ .Instance.Current }}/...`，升级/回滚切软链 + 重启即可，不重写 unit。
- compose（spec 03 §7.2）：镜像经 `docker load` 从制品导入，**部署中不执行 docker pull**；compose 项目名固定为实例名；资源限制映射到 `deploy.resources.limits`。
- 回滚策略（spec 03 §15）：`switch` 无状态切回上一版本目录（自动回滚）；`restore_required` 停止等人工确认；`none` 停止只能修复继续。本计划实现 `switch` 的自动回滚 + 另两种的「停止并标记」；执行过 `rollback_boundary:true` 任务时按 restore_required 处理（边界完整编排留 P3）。
- 分批滚动（spec 03 §19）：`rollout.batch` 每批节点数、`max_failures` 容忍失败数；超阈值停止后续批次。
- 部署流程（spec 03 §16）：生成计划→预检→前置动作→分批（下发制品→写版本目录→切软链→重启→健康检查）→失败处理。本计划聚焦无网关路由场景（drain/挂回网关留 P3）。
- 升级前备份（`upgrade.before:[backup]`）：本计划识别声明并暂停等待确认（完整备份执行留 P3/P4），记审计。
- 前端浅色主题（Linear/Vercel 风格，强调色 #5e6ad2），lucide 图标，滚动限定区域。
- 提交信息：Conventional Commits 英文前缀，subject/body 中文。

## Review Focus

1. **升级失败必须自动回滚**：switch 策略下新版本健康检查失败，current 软链切回旧版本且服务恢复旧版运行。测试：Task 8 `TestUpgradeFailureAutoRollback`。
2. **回滚不丢 shared 数据**：切版本只动 current 软链与 release 目录，shared/ 内容不变。测试：Task 6 `TestReleaseSwitchPreservesShared`。
3. **compose 不触发 pull**：compose.up 步骤只 load 本地镜像制品，离线环境无网络也能部署。测试：Task 5 `TestComposeStepsNoPull`。
4. **分批失败停止**：max_failures=0 时第一批某节点失败，后续批次不执行。测试：Task 7 `TestBatchRolloutStopsOnFailure`。
5. **current 软链原子切换**：release.switch 用 ln -sfn 原子替换，不出现服务读到半切换状态。测试：Task 4 `TestReleaseSwitchAtomic`。

---

## 本计划在 M3 中的位置

| 计划 | 内容 | 依赖 |
|---|---|---|
| **M3-P1（本计划）** | 部署实例 + compose 运行时 + 版本目录 + 升级回滚（switch）+ 分批 | M2 |
| M3-P2 站点密钥 + 配置绑定 | siteKey/配置组/依赖绑定/外部服务/寻址 | P1 |
| M3-P3 Bundle 产品版本编排 | 多阶段/规模模板/跨服务回滚边界/备份确认 | P1、P2 |
| M3-P4 配置漂移 + 变更管理 | 漂移检测/只改配置/维护模式/变更窗口 | P1 |
| M3-P5 业务指标 + 告警 | 抓取/remote_write/OTLP/看板/告警/通知 | 独立 |
| M3-P6 中继 + 应用目录 | 中继/应用目录/纳管已有部署 | 独立 |

本计划**不做**：Bundle 多阶段编排（P3）、站点密钥（P2）、配置漂移（P4）、网关路由 drain（P3）、完整备份执行（P3/P4）。

## 文件结构

```text
internal/pkgformat/compose.go            # runtimes.compose 解析
internal/pkgformat/deployment.go         # Deployment kind 解析
internal/store/migrations/0011_deployments.sql
internal/store/deployments.go            # Deployment + DeploymentNode CRUD
internal/agent/task/docker.go            # docker.load 模块
internal/agent/task/compose.go           # compose.up/down 模块
internal/agent/task/release.go           # release.switch 模块
internal/deploy/builder.go               # （修改）Layout.Current + compose 构造 + current 引用
internal/deploy/compose.go               # BuildComposeSteps
internal/deployment/service.go           # Deployment 编排：deploy/upgrade/rollback/batch
internal/deployment/service_test.go
internal/api/deployments.go              # REST API
internal/api/deployments_test.go
web/src/pages/Instances.tsx              # 实例管理 UI
test/e2e/deployment_test.go              # 端到端
```

---

### Task 1: compose 运行时与 Deployment 解析

**Files:**
- Create: `internal/pkgformat/compose.go`、`deployment.go`、`compose_test.go`

**Interfaces:**
- Consumes：pkgformat.Package（Runtimes map[string]yaml.Node）
- Produces:

```go
type ComposeRuntime struct {
    Images []ComposeImage `yaml:"images"`
    Files  []FileSpec     `yaml:"files"`   // 复用 systemd 的 FileSpec{Template,Dest}
}
type ComposeImage struct { Ref string `yaml:"ref"`; Artifact string `yaml:"artifact"` }
func ParseCompose(node yaml.Node) (*ComposeRuntime, error)

type Deployment struct {
    APIVersion string
    Kind       string  // "Deployment"
    Metadata   struct{ Name string }
    Package    struct{ Name, Version string }
    Runtime    string  // systemd|compose
    Targets    struct{ Group string; Nodes []string }
    Replicas   int
    Bind       map[string]string
    Values     map[string]any
    Rollout    struct{ Batch int `yaml:"batch"`; MaxFailures int `yaml:"max_failures"` }
}
func ParseDeployment(b []byte) (*Deployment, error)
// rollout.batch 默认 1，max_failures 默认 0
```

- [ ] **Step 1: 写失败测试**：`TestParseCompose`（spec 03 §7.2 示例）、`TestParseDeployment`（spec 03 §19 示例，默认值）、`TestParseDeploymentRejectsBadRuntime`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 compose 运行时与 Deployment 解析`

---

### Task 2: 部署实例存储

**Files:**
- Create: `internal/store/migrations/0011_deployments.sql`、`internal/store/deployments.go`、`deployments_test.go`

**Interfaces:**
- Produces:

```go
type DeploymentRecord struct {
    ID, Name, PackageID, Runtime string
    Targets, Values, Bind, Rollout string  // JSON
    Replicas int
    CreatedAt, UpdatedAt time.Time
}
type DeploymentNode struct {
    DeploymentID, NodeID string
    CurrentVersion, PreviousVersion string
    Status string  // pending|deploying|running|failed|rolled_back
    ReleaseDir string
    UpdatedAt time.Time
}
func (s *Store) CreateDeployment(ctx, d DeploymentRecord) error
func (s *Store) GetDeployment(ctx, id) (DeploymentRecord, error)
func (s *Store) ListDeployments(ctx) ([]DeploymentRecord, error)
func (s *Store) DeleteDeployment(ctx, id) error
func (s *Store) UpsertDeploymentNode(ctx, n DeploymentNode) error
func (s *Store) GetDeploymentNode(ctx, depID, nodeID) (DeploymentNode, error)
func (s *Store) ListDeploymentNodes(ctx, depID) ([]DeploymentNode, error)
var ErrDeploymentExists  // 同名实例已存在
```

表：`deployments(id PK, name UNIQUE, package_id, runtime, targets, values, bind, rollout, replicas, created_at, updated_at)`；`deployment_nodes(deployment_id, node_id, current_version, previous_version, status, release_dir, updated_at, PK(deployment_id,node_id))`。

- [ ] **Step 1: 写失败测试**：`TestDeploymentCRUD`、`TestDeploymentNameUnique`、`TestDeploymentNodeUpsert`（状态流转 current/previous 更新）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增部署实例与节点状态存储`

---

### Task 3: agent docker.load 模块

**Files:**
- Create: `internal/agent/task/docker.go`、`docker_test.go`
- Modify: `internal/agent/run.go`（注册）

**Interfaces:**
```go
func NewDockerLoad() Module  // "docker.load"，DefaultTimeout 10m
// args {"path":"/opt/opsx/apps/.../images/x.tar"}
// docker load -i <path>（注入变量 dockerCmdFn，测试 mock）
// path 受可写路径策略检查；result {"path","loaded":true}
// 非 Linux → ErrUnsupportedPlatform
```
- [ ] **Step 1: 写失败测试**：`TestDockerLoad`（mock 验证 `load -i <path>`）、`TestDockerLoadPathPolicy`、`TestDockerLoadFailure`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 docker.load 模块`

---

### Task 4: agent release.switch 模块 + Layout.Current

**Files:**
- Create: `internal/agent/task/release.go`、`release_test.go`
- Modify: `internal/deploy/builder.go`（Layout 加 Current 字段）、`internal/agent/run.go`（注册）

**Interfaces:**
```go
// deploy.Layout 加 Current string = Base/current
func NewReleaseSwitch() Module  // "release.switch"，DefaultTimeout 30s
// args {"release":"/opt/opsx/apps/x/releases/1.0.0-1","current":"/opt/opsx/apps/x/current"}
// 原子切换：ln -sfn <release> <current>（注入变量 switchFn；真实实现先建临时软链再 rename 覆盖，保证原子）
// 校验 release 目录存在；result {"current","release"}
// 非 Linux → ErrUnsupportedPlatform
```
- [ ] **Step 1: 写失败测试**：`TestReleaseSwitchAtomic`（真实临时目录验证软链指向 + 原子替换）、`TestReleaseSwitchPreservesShared`（切版本 shared 不动）、`TestReleaseSwitchMissingRelease`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 release.switch 模块与 current 软链布局`

---

### Task 5: compose 步骤构造器

**Files:**
- Create: `internal/deploy/compose.go`、`compose_test.go`
- Modify: `internal/deploy/builder.go`（systemd unit 引用 Current；BuildOptions 加 Instance 覆盖）

**Interfaces:**
```go
func BuildComposeSteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, opts BuildOptions) ([]*agentv1.Step, []RenderedFile, error)
// 1. 每个 image：artifact.fetch（lock 匹配渲染后 artifact）→ releases/<v>/images/<name> + docker.load
// 2. 每个 file：渲染 → file.write（compose 文件 → releases/<v>/docker-compose.yml）
//    资源限制注入 compose deploy.resources.limits（memory.limit/cpu.limit）
// 3. release.switch（current → releases/<v>）
// 4. compose.up {project:实例名, file:Current/docker-compose.yml}
// 5. health.wait（readiness）
// compose 文件路径用 Current；镜像 ref 渲染
```
systemd 构造器同步：unit ExecStart 引用 `{{ .Instance.Current }}` 而非 Release（升级回滚基础）。

- [ ] **Step 1: 写失败测试**：`TestComposeStepsSequence`（fetch→load→write→switch→up→health）、`TestComposeStepsNoPull`（断言无 pull 步骤、镜像经 load）、`TestComposeResourceLimits`、`TestSystemdUnitUsesCurrent`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 compose 步骤构造器与 current 引用`

---

### Task 6: agent compose.up/down 模块

**Files:**
- Create: `internal/agent/task/compose.go`、`compose_test.go`
- Modify: `internal/agent/run.go`（注册 compose.up/down）

**Interfaces:**
```go
func NewComposeUp() Module    // "compose.up"，DefaultTimeout 10m
// args {"project":"redis","file":"/opt/opsx/apps/redis/current/docker-compose.yml"}
// docker compose -p <project> -f <file> up -d（注入 dockerCmdFn）
// project 名校验（无空格/特殊字符）；result {"project","up":true}
func NewComposeDown() Module  // "compose.down"
// docker compose -p <project> -f <file> down
// 非 Linux → ErrUnsupportedPlatform
```
- [ ] **Step 1: 写失败测试**：`TestComposeUp`（mock 验证 `-p <project> -f <file> up -d`）、`TestComposeDown`、`TestComposeProjectValidation`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 compose.up/down 模块`

---

### Task 7: 部署编排服务（部署 + 分批）

**Files:**
- Create: `internal/deployment/service.go`、`service_test.go`

**Interfaces:**
- Consumes：store deployments、deploy.BuildSystemdSteps/BuildComposeSteps、task.Service（CreateWithPreflight）、SessionLookup
- Produces:

```go
type Service struct{ ... }
func NewService(st *store.Store, tasks *task.Service, sessions task.SessionLookup, logger) *Service
func (s *Service) Create(ctx, dep store.DeploymentRecord) error  // 重名 → ErrDeploymentExists
func (s *Service) Deploy(ctx, depID string) error
// 展开 targets（group→ListNodes / nodes）→ 按 rollout.batch 分批
// 每节点：BuildSteps（按 runtime）→ CreateWithPreflight → 跟踪任务终态更新 DeploymentNode
//   current_version=包版本, status=running/failed
// 批内失败数 > max_failures → 停止后续批次
func (s *Service) Get / List / Delete
func (s *Service) Nodes(ctx, depID) ([]store.DeploymentNode, error)
```
任务终态跟踪：复用 task.Service 的事件 ingestion；部署服务轮询/监听任务状态更新 DeploymentNode（M3-P1 用轮询 task 状态，简单可靠）。

- [ ] **Step 1: 写失败测试**：`TestDeployCreatesPerNodeState`、`TestBatchRolloutStopsOnFailure`（max_failures=0 第一批失败停止）、`TestDeployByGroup`、`TestCreateDuplicateName`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增部署编排服务与分批滚动`

---

### Task 8: 升级与回滚（switch + 失败处理）

**Files:**
- Modify: `internal/deployment/service.go`、`service_test.go`

**Interfaces:**
```go
func (s *Service) Upgrade(ctx, depID, newPackageID string) error
// 每节点（分批）：记录 previous_version=current → 部署新版本（新 release 目录 + 切 current + 重启 + 健康）
// 健康检查失败：按包 upgrade.rollback：
//   switch → 自动回滚（切 current 回 previous + 重启），status=rolled_back
//   restore_required/none → 停止，status=failed，标记需人工处理
// 成功 → current_version=new, previous_version=old
func (s *Service) Rollback(ctx, depID string) error
// 每节点：release.switch（current → previous release）+ 重启 + 健康；status=rolled_back
// 无 previous → 错误
```
回滚步骤序列：release.switch + systemd.restart（或 compose.up）+ health.wait。

- [ ] **Step 1: 写失败测试**：`TestUpgradeSuccess`（current/previous 更新）、`TestUpgradeFailureAutoRollback`（switch 健康失败→切回旧版）、`TestUpgradeRestoreRequiredStops`、`TestRollbackNoPrevious`、`TestRollbackSuccess`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增部署升级与失败自动回滚`

---

### Task 9: 部署计划与预览

**Files:**
- Modify: `internal/deployment/service.go`、`internal/deploy/builder.go`
- Create: `internal/deployment/preview_test.go`

**Interfaces:**
```go
type DeployPlan struct {
    Steps []StepSummary
    Files []deploy.RenderedFile
    Changes []string  // 相对当前版本的变化描述（新文件/变更文件/新镜像）
    Preflight []pkgformat.PreflightItem
}
func (s *Service) Preview(ctx, depID, packageID string) (*DeployPlan, error)
// 渲染全部模板 → 与节点当前版本文件哈希对比 → 列出变化
// 只改配置（同版本）：跳过制品下发步骤
```
- [ ] **Step 1: 写失败测试**：`TestPreviewRendersFiles`、`TestPreviewListsChanges`、`TestPreviewConfigOnlySkipsArtifacts`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增部署计划与变更预览`

---

### Task 10: 部署实例 REST API

**Files:**
- Create: `internal/api/deployments.go`、`deployments_test.go`
- Modify: `internal/api/router.go`、`openapi.go`、`middleware.go`（auditActions）、`internal/server/server.go`（接线 deployment.Service）

**Interfaces:**
- `POST /api/v1/deployments`（创建实例）→ 201
- `GET /api/v1/deployments` / `GET /api/v1/deployments/{id}`（含 nodes 状态）
- `DELETE /api/v1/deployments/{id}`
- `POST /api/v1/deployments/{id}/deploy`（初次部署）→ 202
- `POST /api/v1/deployments/{id}/upgrade` {package_id} → 202
- `POST /api/v1/deployments/{id}/rollback` → 202
- `GET /api/v1/deployments/{id}/preview?package_id=` → DeployPlan
- RouterOptions.Deployments *deployment.Service（nil→501）；审计 deployment.create/deploy/upgrade/rollback/delete

- [ ] **Step 1: 写失败测试**：`TestDeploymentAPICRUD`、`TestDeploymentAPIDeployUpgradeRollback`、`TestDeploymentAPIPreview`、`TestDeploymentAPIAudit`
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增部署实例管理 API`

---

### Task 11: 实例管理 UI

**Files:**
- Create: `web/src/pages/Instances.tsx`
- Modify: `web/src/App.tsx`（路由 /instances）、`web/src/components/AppLayout.tsx`（菜单）、`web/src/api/client.ts`（deployment API）

**Interfaces:**
- 实例列表 Table（名称/包/运行时/目标/副本/状态/当前版本/操作）
- 详情 Drawer：每节点状态 Table（节点/当前版本/上一版本/状态/ release 目录）+ 版本历史 + 健康
- 操作：部署/升级（选包版本 Modal）/回滚（Popconfirm）/预览（渲染文件 + 变更列表）/删除
- 浅色主题 + lucide 图标 + 滚动限定区域（TABLE_SCROLL_Y）

- [ ] **Step 1: 实现页面 + API client + 路由菜单**
- [ ] **Step 2: npm run build（tsc 通过）**
- [ ] **Step 3: 同步 internal/ui/dist + go build**
- [ ] **Step 4: 提交** `feat: 新增实例管理页面`

---

### Task 12: 端到端测试与交叉编译

**Files:**
- Create: `test/e2e/deployment_test.go`

**Interfaces:**
- Consumes：全部前置 Task
- Produces: 验收场景核心 e2e

- [ ] **Step 1: 写端到端测试**

`TestSystemdDeployUpgradeRollback`（Linux only）：构造测试 systemd 包（stub 制品 + health.wait exec）→ 创建 Deployment → deploy → running → 构造 v2 包 upgrade → 成功 current=v2/previous=v1 → 构造健康必失败的 v3 upgrade → 自动回滚 current=v1 → 手动 rollback 验证。非 root 按权限边界分支断言（参考 M2 deploy e2e）。

`TestComposeDeploy`（Linux only，需 docker）：构造 compose 包（stub 镜像 tar + compose 文件 + health exec）→ deploy → docker load + compose up → running。无 docker 环境 t.Skip。

`TestDeploymentPreview`（全平台）：preview 渲染文件 + 变更列表正确。

- [ ] **Step 2: 运行** `go test ./test/e2e/... -run Deployment -v -count=3`
- [ ] **Step 3: 全量 + 三架构交叉编译**
- [ ] **Step 4: 提交** `feat: 新增部署实例端到端测试`
