# M3-P3 产品版本编排（Bundle）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让「agora 2.3.0」这样的产品版本能一键安装（规模模板→节点分配→外部替代→分阶段部署）与分阶段升级（回滚边界 D-31、失败阶段继续、外部库升级前备份确认 D-35），并在预检阶段拦住网关路由冲突（D-32）。

**Architecture:** 在 M3-P1 部署引擎 + M3-P2 绑定/密钥之上加产品层：① pkgformat 解析 Bundle（components/stages/bindings/topologies/upgrade）与 Package 网关路由声明、GatewayRoute kind，路由冲突检查纯数据层；② store 增 product_bundles/installed_products/product_components/gateway_routes 四表；③ pkgimport 导入离线包时完整解析并登记 Bundle；④ internal/product 服务把 Bundle 展开成一组 Deployment（复用 deployment.Service 的 Deploy/Upgrade/Rollback），按 stages 顺序编排，维护阶段状态机（installing/upgrading/awaiting_backup/failed/running），实现边界前后差异化回滚与从失败阶段继续；⑤ REST API + 安装向导/升级时间线 UI。

**Tech Stack:** Go 1.26、既有依赖（pkgformat/store/deployment/task/render/yaml/v3/uuid/chi/cobra），**不新增第三方依赖**。前端 React 18 + antd 5 浅色主题 + lucide。

**Spec:** `docs/specs/`，主要依据 [03-package-format.md](../../specs/03-package-format.md) 第 12、15、16、18、20 节，[07-operations.md](../../specs/07-operations.md) 第 19 节，决策 D-31、D-32、D-35、D-36。

## Global Constraints

- Go module `github.com/suaniao-tech/opsx`；`go 1.26.7`；`CGO_ENABLED=0` 三架构交叉编译；许可证 Apache-2.0，依赖白名单不变（本计划零新增依赖）。
- Bundle 规则（spec 03 §18/§20）：stages 必须恰好覆盖全部 components 一次；bindings 目标须为已知组件；independent_rollback 组件的包必须 rollback: switch（§20.8，安装/升级加载包时校验）；同产品版本内网关路由不得冲突（§20.7）。
- 回滚边界（D-31）：`rollback_boundary: after_stage <name>` 之前失败→所有已升级组件按各自 rollback 退回；之后失败→仅 independent_rollback 组件可单独回滚，其余修复后继续或恢复备份；「从失败的阶段继续」已成功阶段不重复执行。
- 备份确认（D-35）：组件 upgrade.before 含 backup 且绑定外部服务→暂停 awaiting_backup，列出外部服务与库名；确认填备份标识记入审计后继续。确认人权限 `deployment.confirm_backup`：**RBAC 尚未实现（M4），P3 仅 admin 会话可确认并记录操作人用户名**，权限门控留 M4 接线。
- 路由冲突（D-32）：主机+路径完全相同→阻止；前缀嵌套→警告需操作人确认；客户自定义路由须登记 GatewayRoute 参与同检查。nginx -t/热加载/摘除挂回（drain）属网关执行层，**本计划只做数据层登记与冲突预检，nginx 渲染/reload/drain 留 P6 网关计划**。
- 规模模板（D-36）：P3 支持 count/spread 放置；**cluster 形态（master/replica/sentinel、.Members、集群 init）解析但安装时明确拒绝「集群拓扑留 P6」**；版本晋级规则（D-43）留 M4 多环境。
- 升级约束：新 Bundle upgrade.from 须满足当前已装版本（pkgformat.CheckVersion）；组件包版本须在库中存在；replaceable_by_external 才允许外部替代。
- 前端浅色主题（#f7f8fa/白卡/#5e6ad2/Inter/lucide），新页面先出原型再实施；滚动限定区域。
- 提交信息 Conventional Commits 英文前缀中文 body；并行 subagent 只 stage 自己的文件；不并发 go mod tidy（本计划无依赖变更）。

## Review Focus

1. **继续操作重复执行已成功阶段**（迁移/备份副作用重放）：resume 必须跳过 succeeded 阶段——TestResumeSkipsSucceededStages（Task 6）。
2. **越过边界后给非 independent 组件提供回滚**（旧数据格式配新库=损坏）：API/服务层双重门控——TestBoundaryRollbackGating（Task 6/9）。
3. **independent_rollback 配 restore_required 包混过校验**（§20.8）：安装与升级加载包时都查——TestIndependentRollbackRequiresSwitch（Task 5/6）。
4. **从不满足 upgrade.from 的版本升级**（跳版本迁移缺失）：拒绝并列出允许范围——TestUpgradeFromConstraint（Task 6）。
5. **外部库未确认备份就继续升级**（D-35 丢数据）：awaiting_backup 状态硬阻塞，确认须带备份标识且记审计——TestAwaitingBackupBlocksUntilConfirmed（Task 7）。
6. **完全相同路由放行部署**（D-32  nginx 起不来）：预检阻止；嵌套仅警告——TestRouteConflictIdenticalBlocks/TestRouteNestedWarns（Task 2/8）。

---

## 文件结构

```text
internal/pkgformat/bundle.go            # Bundle 解析 + stages/bindings/topology 校验
internal/pkgformat/routes.go            # Package.Gateway/Role、GatewayRoute kind、冲突检查
internal/store/migrations/0015_products.sql   # product_bundles/installed_products/product_components/gateway_routes
internal/store/products.go              # 四表 CRUD
internal/pkgimport/import.go            # （修改）完整 Bundle 解析 + 登记
internal/product/service.go             # Install/状态机/放置与替代校验
internal/product/upgrade.go             # Upgrade/边界回滚/Resume
internal/product/backup.go              # awaiting_backup 暂停/确认
internal/product/plan.go                # 升级计划/预览（时间线数据）
internal/gateway/service.go             # GatewayRoute 登记 + 冲突预检
internal/deployment/service.go          # （修改）路由预检钩子
internal/api/products.go                # 产品 API
internal/api/gatewayroutes.go           # 路由登记 API
docs/superpowers/design/pages/products.html / gateway-routes.html
web/src/pages/Products.tsx / GatewayRoutes.tsx
test/e2e/bundle_test.go
```

## 并行批次

A: Task 1+2+3（pkgformat 两文件组 + store）→ B: Task 4+5（pkgimport / product Install）→ C: Task 6（upgrade）→ D: Task 7+8（backup / gateway 预检）→ E: Task 9（API）；Task 10 原型随时并行 → F: Task 11（UI）→ G: Task 12（e2e）。

---

### Task 1: Bundle 解析与校验

**Files:**
- Create: `internal/pkgformat/bundle.go`、`bundle_test.go`

**Interfaces:**
```go
type BundleComponent struct{ Package, Version string; ReplaceableByExternal, IndependentRollback bool }
type BundleStage struct{ Name string; Components []string }
type BundleUpgrade struct{ From []string; RollbackBoundary string }  // "after_stage <name>" 解析出 StageName
type TopologyPlace struct{ Count int; Spread bool; Cluster yaml.Node }  // Cluster 非空→P3 安装拒绝
type Topology struct{ Nodes int; Place map[string]TopologyPlace }
type Bundle struct {
    APIVersion, Kind string; Metadata struct{ Name, Version string }
    Components map[string]BundleComponent
    ConfigGroups []string `yaml:"config_groups"`
    Bindings map[string]map[string]string
    Stages []BundleStage
    Upgrade BundleUpgrade
    Topologies map[string]Topology
}
func ParseBundle(b []byte) (*Bundle, error)
// 校验：kind/apiVersion；components 非空且 package/version 必填；stages 恰好覆盖 components 一次（重复/遗漏拒）；
// bindings 键与目标均为已知组件；rollback_boundary 引用的 stage 存在；topologies place 键已知、count>=1、nodes>=1；
// upgrade.from 每项可被 CheckVersion 解析
func (b *Bundle) BoundaryStage() string  // 无边界→""
```

- [ ] **Step 1: 写失败测试**：TestParseBundle（spec §18 示例逐字：5 组件/3 阶段/边界 after_stage backend/single-small-medium 拓扑）、TestBundleStagesMustCoverOnce、TestBundleBindingUnknownComponent、TestBundleBoundaryUnknownStage、TestBundleTopologyClusterParsed（cluster 节点保留不报错）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增产品版本 Bundle 解析`

---

### Task 2: 网关路由声明与冲突检查

**Files:**
- Create: `internal/pkgformat/routes.go`、`routes_test.go`
- Modify: `internal/pkgformat/package.go`（Package 加 Role string `yaml:"role"`、Gateway *GatewaySpec `yaml:"gateway"`）

**Interfaces:**
```go
type GatewayRoute struct{ Path, Port string; Snippet string }  // Port 为模板字符串
type GatewaySpec struct{ Routes []GatewayRoute }
type GatewayRouteManifest struct{ APIVersion, Kind string; Metadata struct{ Name string }; Host, Path string; Port int; Upstream string }  // kind: GatewayRoute 客户自定义
func ParseGatewayRoute(b []byte) (*GatewayRouteManifest, error)
type RouteEntry struct{ Host, Path string; Source string }  // Source=组件名或自定义路由名
type RouteConflict struct{ A, B string; Nested bool }  // Nested=true 前缀嵌套（警告级）
func CheckRouteConflicts(entries []RouteEntry) []RouteConflict
// 同 Host 下：路径规范化（尾斜杠）完全相同→冲突 Nested=false；一方是另一方前缀→Nested=true；其余放行
// Host 空视为默认主机 ""（同机网关）
```

- [ ] **Step 1: 写失败测试**：TestParseGatewayRoutes（§12 示例）、TestRouteConflictIdenticalBlocks（/system-api/ 两条→冲突）、TestRouteNestedWarns（/system/ vs /system/api/→Nested）、TestRouteDistinctHostsOK、TestParseGatewayRoute
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增网关路由声明与冲突检查`

---

### Task 3: 产品存储

**Files:**
- Create: `internal/store/migrations/0015_products.sql`、`internal/store/products.go`、`products_test.go`

**Interfaces:**
```sql
product_bundles(name TEXT, version TEXT, manifest TEXT, created_at INTEGER, PK(name,version))
installed_products(name TEXT PK, bundle_version TEXT, topology TEXT, status TEXT, current_stage TEXT,
  values TEXT, bindings TEXT, replacements TEXT, placement TEXT, error TEXT, created_at, updated_at)
  -- status: installing|running|upgrading|awaiting_backup|failed
product_components(product_name TEXT, component TEXT, deployment_id TEXT, current_version TEXT,
  previous_version TEXT, status TEXT, PK(product_name,component))
  -- status: pending|deploying|running|failed|rolled_back|awaiting_backup
gateway_routes(name TEXT PK, host TEXT, path TEXT, port INTEGER, upstream TEXT, created_at, updated_at)
```
```go
type ProductBundleRecord struct{ Name, Version, Manifest string; CreatedAt time.Time }
type InstalledProduct struct{ Name, BundleVersion, Topology, Status, CurrentStage string;
    Values, Bindings, Replacements, Placement string; Error string; CreatedAt, UpdatedAt time.Time }  // JSON 字段存字符串
type ProductComponent struct{ ProductName, Component, DeploymentID, CurrentVersion, PreviousVersion, Status string }
type GatewayRouteRecord struct{ Name, Host, Path string; Port int; Upstream string; CreatedAt, UpdatedAt time.Time }
var ErrBundleExists / ErrProductExists / ErrGatewayRouteExists
func (s *Store) PutProductBundle(ctx, b ProductBundleRecord) error  // upsert
func (s *Store) GetProductBundle(ctx, name, version) / ListProductBundles(ctx)
func (s *Store) CreateInstalledProduct / GetInstalledProduct / ListInstalledProducts / UpdateInstalledProduct / DeleteInstalledProduct
func (s *Store) UpsertProductComponent / GetProductComponent / ListProductComponents(ctx, product)
func (s *Store) CreateGatewayRoute / GetGatewayRoute / ListGatewayRoutes / DeleteGatewayRoute
// 风格对齐 deployments.go（canonical columns/scan/事务预检/Unix 毫秒）
```

- [ ] **Step 1: 写失败测试**：TestBundleRegistryCRUD、TestInstalledProductCRUD、TestProductComponentUpsert、TestGatewayRouteCRUD、TestProductStatusTransitions（UpdateInstalledProduct 状态流转）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增产品版本与网关路由存储`

---

### Task 4: 离线包导入登记 Bundle

**Files:**
- Modify: `internal/pkgimport/import.go`（readBundleMeta→完整 ParseBundle；ImportBundle 增登记）、`import_test.go`
- Modify: `internal/cli/pkg.go`（import-bundle 输出含 Bundle 信息，若签名变化）

**Interfaces:**
```go
// ImportBundle 保持 ([]pkgformat.Package, error) 兼容；新增：
func (im *Importer) ImportBundleProduct(ctx, bundleTar string) (*pkgformat.Bundle, []pkgformat.Package, error)
// SHA256SUMS 验签+逐包验签后：bundle.yaml 含 kind: Bundle→ParseBundle 全校验→store.PutProductBundle(name,version,manifest 原文)；
// 仅 metadata 的旧式 bundle.yaml→bundle=nil 兼容旧测试；Bundle 组件引用的包须都在本 bundle 或库中（版本匹配），否则拒绝
// ImportBundle 内部改调 ImportBundleProduct 丢弃 bundle 返回值
```

- [ ] **Step 1: 写失败测试**：TestImportBundleProductRegisters（完整 §18 Bundle+组件包→登记可 Get）、TestImportBundleProductRejectsMissingComponent、TestImportBundleLegacyMetaCompat（旧测试全绿）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 离线包导入登记产品版本`

---

### Task 5: 产品安装服务

**Files:**
- Create: `internal/product/service.go`、`service_test.go`

**Interfaces:**
```go
type Service struct{ ... }
func NewService(st *store.Store, deps *deployment.Service, logger *slog.Logger) *Service
type InstallOptions struct {
    Topology string                       // single/small/medium
    Placement map[string][]string         // 组件→节点 ID（覆盖模板自动分配）
    Replacements map[string]string        // 组件→外部服务名（须 replaceable_by_external）
    Values map[string]map[string]any      // 组件→参数
    Bindings map[string]map[string]string // 覆盖默认绑定
}
func (s *Service) Install(ctx, bundleName, version string, opts InstallOptions) (*store.InstalledProduct, error)
// 校验：bundle 已登记；组件包在库且版本匹配；independent_rollback⇒包 rollback: switch（§20.8）；
// cluster 拓扑→拒绝；外部替代合法性；节点存在且在线不强制（部署预检管）；spread 尽量分散；
// 未给 Placement 按拓扑 count 从节点列表 round-robin 分配（节点数<nodes 拒绝）；
// 路由冲突：收集组件包 Gateway.Routes（渲染 port 用默认参数）+ 已登记 GatewayRoute→CheckRouteConflicts 有非 Nested 冲突→拒绝；
// 创建 InstalledProduct(installing)+每组件 Deployment（runtime 取包首选，targets=placement，bind=默认+覆盖+替代，values）+product_components(pending)；
// 按 stages 顺序逐组件 deps.Deploy（同步）；全成功→running；任一失败→failed+error（安装阶段失败直接整体 failed，已部署组件保留供排查）
func (s *Service) Get / List / Delete（Delete 级联删组件 Deployment？P3：拒绝删除 running 产品，须先卸载——卸载留 P6，Delete 仅 failed/installing 且级联）
```

- [ ] **Step 1: 写失败测试**：TestInstallSingleTopology（2 组件 2 阶段 stub 包→running+Deployment 生成+bind 正确）、TestInstallExternalReplacement（postgres 替代→不建 postgres Deployment+system-server bind 指向外部）、TestInstallRejectsCluster、TestInstallRejectsNonReplaceable、TestInstallIndependentRollbackRequiresSwitch、TestInstallRouteConflictBlocks、TestInstallMissingPackage、TestInstallSpreadPlacement
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增产品安装编排服务`

---

### Task 6: 分阶段升级与边界回滚

**Files:**
- Create: `internal/product/upgrade.go`、`upgrade_test.go`
- Modify: `internal/product/service.go`（Service 复用辅助）

**Interfaces:**
```go
func (s *Service) Upgrade(ctx, productName, newVersion string) error
// 新 bundle 已登记；CheckVersion(新 bundle.Upgrade.From, 当前版本) 不满足→拒绝；
// 组件包版本在库；independent_rollback⇒switch 复查；路由冲突预检（新版本路由集）；
// status=upgrading；按 stages 顺序：每阶段逐组件 deps.Upgrade(depID, 新包 ID)（同步轮询终态）；
// 阶段成功→product_components current/previous 更新+阶段记 succeeded（InstalledProduct.CurrentStage 推进）；
// 组件失败：
//   边界前（失败阶段 index <= boundary index）→逆序对已升级组件 deps.Rollback（各自 rollback 策略）→status failed+error；
//   边界后→仅 independent_rollback 组件自动 deps.Rollback；其余组件 failed 保留新版本待修复；status failed；
// 全成功→running+bundle_version=newVersion
func (s *Service) Resume(ctx, productName string) error
// 仅 failed 可继续；从 CurrentStage（失败阶段）重跑，succeeded 阶段跳过；边界语义同 Upgrade
func (s *Service) RollbackComponent(ctx, productName, component string) error
// 门控：边界后仅 independent_rollback 允许（否则错误「越过回滚边界，只能修复后继续或恢复备份」）；边界前失败态允许已升级组件；
// deps.Rollback→product_components rolled_back
```

- [ ] **Step 1: 写失败测试**：TestUpgradeStagesOrder、TestUpgradeFromConstraint、TestUpgradeFailureBeforeBoundaryRollsAll、TestUpgradeFailureAfterBoundaryOnlyIndependent、TestBoundaryRollbackGating（非 independent 边界后 RollbackComponent 拒绝）、TestResumeSkipsSucceededStages（第一阶段成功第二阶段失败→resume 只重跑第二阶段，第一阶段任务数不变）、TestIndependentRollbackRequiresSwitch（升级路径复查）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增分阶段升级与回滚边界编排`

---

### Task 7: 备份确认暂停与升级计划

**Files:**
- Create: `internal/product/backup.go`、`backup_test.go`、`plan.go`、`plan_test.go`

**Interfaces:**
```go
// Upgrade 阶段执行前：组件包 upgrade.before 含 backup 且其 bind 含外部服务→
//   product_components.status=awaiting_backup + InstalledProduct.status=awaiting_backup + CurrentStage 停在该阶段；
//   待确认清单=组件绑定的外部服务名+库名（external outputs.database）
func (s *Service) PendingBackups(ctx, productName string) ([]BackupRequest, error)
type BackupRequest struct{ Component, ExternalService, Database string }
func (s *Service) ConfirmBackup(ctx, productName, component, backupID, operator string) error
// backupID 非空；记审计（调用方 API 层写 audit，服务层返回审计载荷）；组件→deploying 继续该阶段；全确认→status upgrading 继续
// 权限：P3 仅 admin（API 层会话校验），RBAC 留 M4
type UpgradePlan struct {
    Product, FromVersion, ToVersion string
    Stages []PlanStage  // {Name, Components []PlanComponent, BoundaryAfter bool}
    // PlanComponent{Component, FromVersion, ToVersion, IndependentRollback, Rollback string, NewRequiredParams []string, Backups []BackupRequest}
    RouteConflicts []pkgformat.RouteConflict
}
func (s *Service) Plan(ctx, productName, newVersion string) (*UpgradePlan, error)
// 版本约束/包存在/§20.8 同 Upgrade 预校验；NewRequiredParams=新包 required 且旧 values 无值且无 default；不执行任何变更
```

- [ ] **Step 1: 写失败测试**：TestAwaitingBackupBlocksUntilConfirmed（外部绑定+before backup→暂停；未确认 Resume 拒绝；确认后继续→running）、TestConfirmBackupRequiresID、TestPendingBackupsListsDatabase、TestPlanTimeline（边界标记/版本变化/新必填参数）、TestPlanRouteConflicts
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增升级前备份确认与升级计划`

---

### Task 8: 网关路由登记与部署预检

**Files:**
- Create: `internal/gateway/service.go`、`service_test.go`
- Modify: `internal/deployment/service.go`（buildNode 预检加路由冲突：包 Gateway.Routes 渲染后 + 已登记路由 + 同节点其他部署路由→非 Nested 冲突→节点 failed；Nested→日志警告+任务事件提示）、`service_test.go`

**Interfaces:**
```go
func NewService(st *store.Store) *Service
func (s *Service) Register(ctx, m *pkgformat.GatewayRouteManifest) error  // 与已登记路由冲突（非 Nested）→拒绝；Nested 允许但返回警告
func (s *Service) List / Delete
func (s *Service) Entries(ctx) ([]pkgformat.RouteEntry, error)  // 已登记自定义路由
// deployment 预检钩子：收集本站点所有 running 部署的包路由（渲染 port）+ 自定义路由 + 本次部署路由→CheckRouteConflicts
```

- [ ] **Step 1: 写失败测试**：TestRegisterRouteConflictRejects、TestRegisterNestedAllowed、TestDeployRouteConflictFailsNode（两部署同路径→第二节点 failed）、TestDeployNestedRouteWarns（事件含警告但成功）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增网关路由登记与部署冲突预检`

---

### Task 9: 产品与路由 REST API

**Files:**
- Create: `internal/api/products.go`、`gatewayroutes.go` + 各 _test.go
- Modify: `internal/api/router.go`（RouterOptions.Products *product.Service / GatewayRoutes *gateway.Service）、`middleware.go`（auditActions）、`openapi.go`、`internal/server/server.go`（接线 product.NewService(st, s.deployments, logger)、gateway.NewService(st)）

**Interfaces:**
- GET /api/v1/bundles → 已登记产品版本列表；GET /api/v1/products → 已安装列表（含 components）；GET /products/{name} 裸对象
- POST /api/v1/products/install {bundle,version,topology,placement?,replacements?,values?,bindings?} → 201（同步 Install，小包秒级；大安装后续异步化留 P6）
- POST /products/{name}/upgrade {version} → 202 异步；POST /{name}/resume → 202；GET /{name}/plan?version= → UpgradePlan
- POST /{name}/confirm-backup {component,backup_id} → 204（operator=会话用户名；审计 product.confirm_backup 含 backup_id）；GET /{name}/pending-backups
- POST /{name}/components/{component}/rollback → 202（边界门控 409）
- GET/POST /api/v1/gateway-routes、DELETE /{name}；POST /check-conflicts {entries} → 冲突列表
- 审计：product.install/upgrade/resume/rollback/confirm_backup/delete、gatewayroute.register/delete
- nil→501；错误映射先例同前

- [ ] **Step 1: 写失败测试**：TestProductInstallAPI、TestProductUpgradeAPI（202+轮询终态）、TestBoundaryRollbackAPI409、TestConfirmBackupAPI（审计含 operator+backup_id）、TestPlanAPI、TestGatewayRouteAPI、TestBundlesListAPI
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增产品版本与网关路由 API`

---

### Task 10: 原型稿（产品/网关路由）

**Files:**
- Create: `docs/superpowers/design/pages/products.html`、`gateway-routes.html`

**Interfaces:** 浅色主题（参考 web/src/index.css 真实变量，勿用旧 opsx.css）；products：已安装列表（产品/版本/拓扑/状态 Tag/阶段进度）+ 安装向导 Modal（选 Bundle 版本→选拓扑 single/small/medium→节点分配表→外部替代开关→必填参数→预检结果→执行）+ 详情 Drawer（**升级时间线**：阶段纵列+回滚边界红色标记线+组件版本变化+状态；边界后仅 independent 组件显示回滚按钮，其余提示「修复后继续或恢复备份」；awaiting_backup 黄色面板列外部服务/库名+备份标识输入+确认按钮；失败阶段「从失败阶段继续」按钮）；gateway-routes：自定义路由列表+登记 Modal+冲突检查面板（相同=红阻止/嵌套=黄警告）。

- [ ] **Step 1: 画两页** → **Step 2: DOM 桩自查** → **Step 3: 提交** `docs: 新增产品版本与网关路由原型`

---

### Task 11: 产品与路由 UI

**Files:**
- Create: `web/src/pages/Products.tsx`、`GatewayRoutes.tsx`
- Modify: `web/src/App.tsx`、`AppLayout.tsx`（菜单 Package/Route 图标）、`api/client.ts`

**Interfaces:** 按 Task 9 契约 + Task 10 原型；安装向导分步 Form；升级时间线用 antd Timeline/Steps 自定义（边界标记线）；202 操作 3s 轮询；TABLE_SCROLL_Y。

- [ ] **Step 1: 实现** → **Step 2: npm run build** → **Step 3: 同步 internal/ui/dist + go build ./internal/ui/...** → **Step 4: 提交** `feat: 新增产品版本与网关路由页面`

---

### Task 12: 端到端与交叉编译

**Files:**
- Create: `test/e2e/bundle_test.go`

**Interfaces:**
- TestBundleInstallUpgrade（全平台进程内，参考 deployment_test.go/secrets_binding_test.go harness）：stub 包 postgres/system-server/system-web（后者 independent_rollback+switch）组 Bundle v1（2 阶段，边界 after_stage backend）→离线包导入登记→Install single→running；v2 升级全成功→版本更新；v3 backend 阶段健康失败→边界前全回滚；v4 frontend 阶段失败→边界后仅 system-web 回滚+Resume 修复后继续成功
- TestBundleBackupConfirm（全平台）：外部 PG 绑定+before backup→awaiting_backup→confirm→running
- TestBundleRouteConflict（全平台）：同路径两组件→Install 拒绝
- 全量 go test ./... + 三架构六二进制 + go vet

- [ ] **Step 1: 写 e2e** → **Step 2: -count=3** → **Step 3: 全量+交叉编译** → **Step 4: 提交** `feat: 新增产品版本编排端到端测试`