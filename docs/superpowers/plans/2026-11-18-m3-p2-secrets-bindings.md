# M3-P2 站点密钥与配置绑定 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出站点级密钥（生成一次、永不重生成、主密钥加密、双钥轮换）、配置组、依赖绑定与外部服务登记，让 system-server 这类「依赖 PG/Redis + 引用配置组 + 站点密钥」的包能完整渲染并部署——M3 验收场景的配置地基。

**Architecture:** 在 M3-P1 部署引擎上补齐渲染上下文的真实数据来源：① pkgformat 解析参数扩展（secret/scope:site/siteKey/generate/immutable/rotate）、requires/uses/outputs 与 ConfigGroup/ExternalService 两种 kind；② internal/sitesecret 服务用既有 seal（AES-256-GCM 分层加密）+ store.secrets 表保存密钥，首次生成、重装复用、immutable 禁改、rotate:dual 两步轮换；③ 配置组与外部服务持久化 + API（外部服务登记即做 TCP/PG 连通性校验，生成建库 SQL 脚本，D-26）；④ deployment 服务解析绑定（外部服务输出 / 运行中实例 outputs / 本机 Needs）填充 render.ValidateContext 的 Params/Config/Deps/Needs；⑤ 密钥全链路打码（API 只写不读、预览掩码、任务日志 ingestion 掩码）；⑥ 配置组/外部服务/站点密钥 UI + 实例绑定编辑器。

**Tech Stack:** Go 1.26、既有依赖（seal/store/render/pkgformat/chi/cobra/yaml/v3）；新增两个宽松许可依赖：software.sslmate.com/src/go-pkcs12（BSD-2-Clause，pkcs12 生成）、github.com/jackc/pgx/v5（MIT，外部 PG 登记校验）。前端 React 18 + antd 5 浅色主题 + lucide。

**Spec:** `docs/specs/`，主要依据 [03-package-format.md](../../specs/03-package-format.md) 第 5、6、8、9、14、20 节，[04-security-model.md](../../specs/04-security-model.md) 第 8、10 节，决策 D-26、D-08、D-09。

## Global Constraints

- Go module `github.com/suaniao-tech/opsx`；`go 1.26.7`；`CGO_ENABLED=0`，三架构交叉编译。许可证 Apache-2.0；新增依赖仅限 go-pkcs12（BSD-2）与 pgx/v5（MIT），其余白名单 Apache/MIT/BSD/ISC/zlib（yamux MPL-2.0 除外）。
- 站点密钥规则（spec 03 §6）：首次安装在控制面生成、主密钥加密保存；永不进离线包与导出诊断；重装/迁移复用原值绝不重生成；纳入控制面备份（secrets 表已在 opsx.db 内）与密钥托管；rotate:dual 先下发 current+previous、确认后再清 previous。
- 密钥只写不读（spec 03 §5 secret:true）：API 不返回明文；预览文件内容中密钥值掩码 `******`；任务日志已知密钥值自动打码（spec 04 §8）；只在渲染那一刻解密，经 mTLS 下发，agent 落盘 0600。
- 主密钥不进数据库、不进常规备份（既有 seal.LoadKey 机制，沿用）。
- 配置组名仅字母数字下划线（spec 03 §8）；模板上下文与函数白名单沿用 internal/render（D-08，不新增函数）。
- 外部服务：平台不安装/不升级/不备份；登记即校验连通性（D-26）；不接触外部数据库管理员账号；建库清单 SQL 第一版支持 PostgreSQL 与 MySQL。
- 校验规则（spec 03 §20）：scope:site 必须带 siteKey；同 siteKey 跨包类型与生成方式一致；immutable 不得带 rotate。
- 本计划**不做**：bind.provision 执行（建库动作执行留 P3/P6，P2 只生成 SQL 脚本）、多实例 Nginx upstream 寻址（§9.4 多实例留 P3，P2 单实例 host:port + 外部服务）、外部服务周期健康监控（留 P5）、Bundle 编排（P3）、配置漂移（P4）、MySQL 驱动级校验（go-sql-driver MPL-2.0 不合许可，仅生成脚本 + TCP 校验）。
- 前端浅色主题（#f7f8fa/白卡/#5e6ad2/Inter/lucide），新页面先出原型稿（docs/superpowers/design/pages/）再实施；滚动限定区域。
- 提交信息：Conventional Commits 英文前缀，subject/body 中文。并行 subagent 只 stage 自己的文件；go mod tidy 只在引入依赖的 Task 内执行且不得与其他 Task 并行。

## Review Focus

1. **重装重生成密钥**：immutable 站点密钥（mybatis_encryptor）在第二次部署/升级时必须复用原值，任何路径不得重新生成——TestSiteSecretReuseOnRedeploy、TestImmutableRejectsOverwrite。
2. **密钥泄漏**：API 响应、预览文件、任务事件日志不得出现密钥明文——TestSecretNeverInAPI、TestPreviewMasksSecrets、TestIngestMasksSecrets。
3. **必填依赖未绑定仍部署**：requires 非 optional 依赖缺绑定/Provides 不匹配/版本不满足时部署必须拒绝而非渲染空值——TestResolveMissingRequiredDep、TestResolveProvidesMismatch、TestResolveVersionConstraint。
4. **主密钥缺失**：无 master key 时密钥生成/解密 fail closed（ErrNoMasterKey），不得降级明文存储——TestSiteSecretNoMasterKey。
5. **轮换过早清 previous**：rotate:dual 轮换后 previous 必须保留到显式 ClearPrevious，模板同时取到 .current/.previous——TestRotateDualKeepsPrevious。

---

## 文件结构

```text
internal/pkgformat/params.go            # ParamSpec 扩展解析 + Requires/Uses/Outputs + §20 规则
internal/pkgformat/kinds.go             # ConfigGroup / ExternalService kind 解析
internal/pkgformat/version.go           # 最小版本约束检查（>=15、>=1.2.0 <1.4.0）
internal/pkgformat/validate_values.go   # JSON Schema 子集值校验
internal/sitesecret/service.go          # 站点/实例密钥：生成、seal 存储、复用、轮换
internal/store/migrations/0013_config_groups.sql
internal/store/configgroups.go          # 配置组 CRUD
internal/config/service.go              # 配置组校验 + 受影响部署
internal/store/migrations/0014_external_services.sql
internal/store/externalservices.go      # 外部服务 CRUD
internal/external/service.go            # 登记校验（TCP/PG）+ secretRef 密封
internal/external/sqlgen.go             # 建库清单 SQL 生成（PG/MySQL）
internal/deployment/resolve.go          # 绑定解析 + 完整渲染上下文
internal/deployment/service.go          # （修改）Deploy/Upgrade/Preview 接 resolve
internal/task/service.go                # （修改）任务密钥注册 + ingestion 掩码
internal/api/configgroups.go            # 配置组 API
internal/api/externalservices.go        # 外部服务 API
internal/api/sitesecrets.go             # 站点密钥元数据/轮换 API
internal/api/deployments.go             # （修改）values 密钥只写、bind 校验
docs/superpowers/design/pages/config-groups.html      # 原型
docs/superpowers/design/pages/external-services.html  # 原型
web/src/pages/ConfigGroups.tsx / ExternalServices.tsx / SiteSecrets.tsx
web/src/pages/Instances.tsx             # （修改）绑定编辑器 + 密钥参数只写
test/e2e/secrets_binding_test.go        # 端到端
```

## 并行批次

A: Task 1+2+3（pkgformat 不同文件）→ B: Task 4+5（sitesecret / config）→ C: Task 6（external，引 pgx）→ D: Task 7（resolve）→ E: Task 8+9（合并一个 agent，都改 deployment/task）→ F: Task 10（API）；Task 11（原型）可随时并行 → G: Task 12（UI）→ H: Task 13（e2e）。Task 4 引 go-pkcs12 时单独 go mod tidy。

---

### Task 1: 参数扩展与依赖声明解析

**Files:**
- Create: `internal/pkgformat/params.go`、`params_test.go`
- Modify: `internal/pkgformat/package.go`（Package 加 Requires/Uses/Outputs；Provides 改兼容 string|[]string）、`validate.go`（§20.3/4 规则）

**Interfaces:**
```go
type ParamSpec struct {
    Name, Type string      // Type: string/integer/number/boolean/array/object/file
    Secret bool; Scope string; SiteKey string   // Scope: ""(instance) | "site"
    Generate string        // random32/random64/hex64/pkcs12/tls-cert
    Immutable bool; Rotate string; Backup string // Rotate: ""|"dual"; Backup: ""|"required"
    Default any; Required bool
}
func ParseParamSpecs(n yaml.Node) (map[string]ParamSpec, error)  // properties.* 扩展关键字
type RequireSpec struct{ Provides, Version string; Optional bool }
// Package 加：Requires map[string]RequireSpec `yaml:"requires"`；Uses []string `yaml:"uses"`；Outputs map[string]string `yaml:"outputs"`
// Provides 类型 StringList（UnmarshalYAML 接受 string 或 []string；空默认 [包名] 由消费方处理）
// Validate 增加：scope:site 必须 siteKey；immutable 不得 rotate；requires.provides 必填
```

- [ ] **Step 1: 写失败测试**：TestParseParamSpecs（spec §17.1 四个站点密钥逐字断言）、TestProvidesStringOrList、TestValidateSiteKeyRequired、TestImmutableForbidsRotate
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 解析参数扩展与依赖声明`

---

### Task 2: ConfigGroup/ExternalService kind + 版本约束

**Files:**
- Create: `internal/pkgformat/kinds.go`、`kinds_test.go`、`version.go`、`version_test.go`

**Interfaces:**
```go
type ConfigGroup struct{ APIVersion, Kind string; Metadata struct{ Name string }; Schema yaml.Node; Values map[string]any }
func ParseConfigGroup(b []byte) (*ConfigGroup, error)  // name ^[A-Za-z0-9_]+$；kind/apiVersion 校验同 ParseDeployment
type ExternalOutput struct{ Literal any; SecretRef string }  // {secretRef: x} → SecretRef；标量 → Literal
type ExternalService struct{ APIVersion, Kind string; Metadata struct{ Name string }; Provides, Version string; Outputs map[string]ExternalOutput; Health struct{ TCP *struct{ Host string; Port int }; HTTP *struct{ URL string } } }
func ParseExternalService(b []byte) (*ExternalService, error)  // provides 必填；outputs 至少 host
func CheckVersion(constraint, version string) error  // 空格分隔 AND；项 >=/>/<=/</= + 点分数字比较；空约束通过
```

- [ ] **Step 1: 写失败测试**：TestParseConfigGroup（spec §8 示例）、TestConfigGroupNameRejectsDash、TestParseExternalService（spec §9.3 示例，password.secretRef）、TestCheckVersion（">=15" vs 16.4/14；">=1.2.0 <1.4.0" 边界）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增配置组与外部服务清单解析`

---

### Task 3: 参数值校验器

**Files:**
- Create: `internal/pkgformat/validate_values.go`、`validate_values_test.go`

**Interfaces:**
```go
func ValidateValues(schema yaml.Node, values map[string]any) error
// JSON Schema 子集：type（integer 拒绝浮点字符串、file 视同 string）、required、enum、pattern、minimum/maximum、properties 递归、items
// 未声明的键拒绝（防注入）；secret 参数值类型照常校验；错误列出全部问题（errors.Join）
```

- [ ] **Step 1: 写失败测试**：TestValidateValuesTypes、TestValidateValuesRequired、TestValidateValuesPatternEnum、TestValidateValuesUnknownKey、TestValidateValuesNested
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增参数值 JSON Schema 子集校验`

---

### Task 4: 站点密钥服务

**Files:**
- Create: `internal/sitesecret/service.go`、`service_test.go`
- Modify: `internal/store/secrets.go`（加 ListSecretNames(ctx, prefix) ([]string, error)）
- go.mod：引入 software.sslmate.com/src/go-pkcs12（本 Task 单独 go mod tidy）

**Interfaces:**
```go
type Scope struct{ SiteKey string; DeploymentID, Param string }  // SiteKey!="" → 站点级 "site:<key>"；否则实例级 "dep:<id>:<param>"
type Meta struct{ Name, Generate string; Immutable, Dual bool; HasPrevious bool; CreatedAt, RotatedAt time.Time }  // 无值
type Service struct{ ... }
func NewService(st *store.Store, key seal.Key) *Service
func (s *Service) Ensure(ctx, scope Scope, spec pkgformat.ParamSpec) (any, error)
// 已存在 → 解密复用（绝不重生成）；不存在 → 按 Generate 生成：random32/random64=crypto/rand base64url 32/64 字节、hex64=32 字节 hex、
// tls-cert=x509 ECDSA P-256 自签 PEM（map{cert,key}）、pkcs12=go-pkcs12 生成密钥库+随机口令（map{keystore(base64),password}）；
// 无 Generate 且无用户值 → 错误（required secret 必须给值或 generate）；seal.Seal(key, jsonBlob, aad=name) 存储
// blob=JSON{value,generate,immutable,rotate,previous,created_at,rotated_at}；同 siteKey 跨包 generate/type 不一致 → 错误
func (s *Service) Get(ctx, scope Scope) (any, error)  // 渲染时解密；rotate:dual 返回 map{current,previous}
func (s *Service) SetUserValue(ctx, scope, spec, value string) error  // 用户提供的 secret（无 generate）；immutable 已存在 → 拒绝
func (s *Service) Rotate(ctx, siteKey string) error  // 仅 rotate:dual；新值 current、旧值 previous；immutable 拒绝
func (s *Service) ClearPrevious(ctx, siteKey string) error
func (s *Service) ListMeta(ctx) ([]Meta, error)  // 遍历 secrets 表 site:/dep: 前缀，只返回元数据
```

- [ ] **Step 1: 写失败测试**：TestSiteSecretGenerateAndReuse（Ensure 两次同值）、TestSiteSecretReuseOnRedeploy（不同 DeploymentID 同 siteKey 复用）、TestImmutableRejectsOverwrite、TestRotateDualKeepsPrevious（Get 返回 current+previous；ClearPrevious 后 previous 空）、TestSiteSecretNoMasterKey（seal.Key 零值 → ErrNoMasterKey 且不落库）、TestInstanceScopeSecret、TestSiteKeyKindMismatch、TestListMetaNoValues
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增站点密钥生成与轮换服务`

---

### Task 5: 配置组存储与服务

**Files:**
- Create: `internal/store/migrations/0013_config_groups.sql`、`internal/store/configgroups.go`、`configgroups_test.go`、`internal/config/service.go`、`service_test.go`

**Interfaces:**
```go
// 表 config_groups(name PK, schema TEXT, values TEXT, created_at, updated_at)
type ConfigGroupRecord struct{ Name string; Schema, Values string; CreatedAt, UpdatedAt time.Time }
func (s *Store) CreateConfigGroup / GetConfigGroup / ListConfigGroups / UpdateConfigGroup / DeleteConfigGroup  // 重名 ErrConfigGroupExists
type Service struct{ ... }
func NewService(st *store.Store) *Service
func (s *Service) Save(ctx, name string, schema yaml.Node, values map[string]any) error  // ParseConfigGroup 校验名 + ValidateValues
func (s *Service) Get / List / Delete
func (s *Service) Affected(ctx, name string) ([]store.DeploymentRecord, error)  // 包 Uses 含 name 的部署（加载包 manifest 解析 Uses）
```

- [ ] **Step 1: 写失败测试**：TestConfigGroupCRUD、TestConfigGroupNameUnique、TestSaveValidatesValues、TestAffectedByUses
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增配置组存储与服务`

---

### Task 6: 外部服务登记与建库脚本

**Files:**
- Create: `internal/store/migrations/0014_external_services.sql`、`internal/store/externalservices.go`、`externalservices_test.go`、`internal/external/service.go`、`sqlgen.go`、`service_test.go`、`sqlgen_test.go`
- go.mod：引入 github.com/jackc/pgx/v5（本 Task 单独 go mod tidy）

**Interfaces:**
```go
// 表 external_services(name PK, provides, version, outputs TEXT(JSON，secretRef 保留引用不存明文), health TEXT, created_at, updated_at)
type ExternalServiceRecord struct{ Name, Provides, Version, Outputs, Health string; CreatedAt, UpdatedAt time.Time }
func (s *Store) CreateExternalService / GetExternalService / ListExternalServices / DeleteExternalService  // 重名 ErrExternalServiceExists
type CheckResult struct{ Reachable bool; DatabaseExists bool; MissingPrivileges []string; Error string }
type Service struct{ ... }
func NewService(st *store.Store, secrets *sitesecret.Service) *Service
func (s *Service) Register(ctx, es *pkgformat.ExternalService, secretValues map[string]string) (CheckResult, error)
// secretValues 经 sitesecret.SetUserValue 密封（scope=dep:"ext:<name>":<output>）；outputs 存 secretRef 引用；
// 立即校验：TCP dial health.tcp（5s 超时）；provides=postgres 且有 password → pgx 连接校验库存在 + CONNECT/CREATE 权限（失败拒绝登记，列缺失权限）；
// provides=mysql → 仅 TCP（驱动许可限制，文档注明）；校验失败不落库
func (s *Service) Check(ctx, name string) (CheckResult, error)  // 按需复检
func (s *Service) Outputs(ctx, name string) (map[string]any, error)  // 解密 secretRef，供绑定解析
func (s *Service) Get / List / Delete
func SQLScript(provides string, consumers []string) (string, error)
// postgres：每 consumer 一个库+账号 CREATE DATABASE/CREATE USER/GRANT ALL ON DATABASE；mysql：CREATE DATABASE/CREATE USER/GRANT；口令占位 :password（DBA 执行时替换）
```

- [ ] **Step 1: 写失败测试**：TestExternalServiceCRUD、TestRegisterTCPUnreachableRejects（拨随机未监听端口）、TestRegisterSecretSealed（outputs 无明文、secrets 表有密封行）、TestSQLScriptPostgres（golden：库名=consumer、GRANT 语句）、TestSQLScriptMySQL、TestSQLScriptUnsupported
- [ ] **Step 2-4: TDD**（PG 真实校验留 e2e，WSL docker 可选）→ **Step 5: 提交** `feat: 新增外部服务登记校验与建库脚本`

---

### Task 7: 绑定解析与完整渲染上下文

**Files:**
- Create: `internal/deployment/resolve.go`、`resolve_test.go`

**Interfaces:**
```go
func (s *Service) resolveContext(ctx, dep store.DeploymentRecord, node store.Node, pkg *pkgformat.Package) (render.ValidateContext, []string, error)
// 返回 ctx + 本节点渲染用到的密钥明文列表（供 Task 9 掩码注册）
// Params：默认值 + dep.Values（ValidateValues 校验）+ secret 参数注入：
//   scope:site → sitesecret.Ensure/Get（siteKey）；实例级 → Ensure/Get（dep.ID+param）；用户值经 SetUserValue
//   rotate:dual → Get 返回 map{current,previous}
// Config：pkg.Uses → config.Get 每组 Values → ctx.Config[name]
// Deps：dep.Bind（map[依赖名]目标名）逐项解析：
//   目标=外部服务名 → external.Outputs；目标=部署名 → 该部署须 running 且单节点（多节点 → 错误「多实例寻址留 P3」），
//     加载其包 Outputs 模板用提供方上下文渲染（host={{ .Node.ip }} 等）→ map
//   requires 校验：非 optional 必须绑定；provides 匹配（CheckVersion 版本约束）；optional 未绑定 → 省略键
// Needs：pkg runtimes.*.needs → 同节点 running 的 scope:node 部署（包名匹配）→ 其 Outputs 渲染
// Site：settings 站点名/域（缺失默认 opsx/opsx.local）；Node：node facts ip/hostname/arch/os
```

- [ ] **Step 1: 写失败测试**：TestResolveExternalDep（.Deps.db.host/password 来自外部服务）、TestResolveInstanceDep（outputs 渲染 host=节点 IP）、TestResolveMissingRequiredDep、TestResolveOptionalDepAbsent、TestResolveProvidesMismatch、TestResolveVersionConstraint、TestResolveConfigGroups、TestResolveSiteSecretInjected（.Params.jwt_keystore_password 有值且两次部署同值）、TestResolveNeeds、TestResolveMultiInstanceRejected
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增依赖绑定解析与完整渲染上下文`

---

### Task 8+9: 部署接线与密钥打码（合并实施，两次提交）

**Files:**
- Modify: `internal/deployment/service.go`、`service_test.go`（buildNode/Preview 改用 resolveContext；预检加依赖健康：外部服务 Check、实例部署 running）
- Modify: `internal/task/service.go`、`preflight.go`（RegisterTaskSecrets(taskID, values []string) 内存表 + 终态清理；IngestEvents 对 message 按已知值替换 `******`）
- Create: `internal/deployment/mask_test.go`

**Interfaces:**
```go
func (s *task.Service) RegisterTaskSecrets(taskID string, values []string)  // dispatch 前注册；任务终态后删除
// Preview：Files 内容中密钥明文 → ******；Steps args 中 content 同样掩码；API 输出永不带明文
// deploymentView.Values：secret 参数 → "******"（Task 10 落实）
```

- [ ] **Step 1: 写失败测试**：TestDeployResolvesDeps（fake 外部服务+配置组 → file.write content 含真实 DB 地址）、TestPreviewMasksSecrets、TestIngestMasksSecrets（事件 message 含密钥 → 存储为 ******）、TestSecretNeverInAPI（Get/List values 掩码）、TestDepHealthPreflight（外部服务不可达 → 节点 failed）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 部署接入绑定解析与依赖健康预检`
- [ ] **Step 6-9: 掩码 TDD** → **Step 10: 提交** `feat: 密钥全链路打码（预览/日志/API）`

---

### Task 10: 配置组/外部服务/站点密钥 REST API

**Files:**
- Create: `internal/api/configgroups.go`、`externalservices.go`、`sitesecrets.go` + 各 _test.go
- Modify: `internal/api/router.go`（RouterOptions.ConfigGroups/ExternalServices/SiteSecrets）、`middleware.go`（auditActions）、`openapi.go`、`deployments.go`（values secret 只写 + bind 校验 400）、`internal/server/server.go`（接线）

**Interfaces:**
- `/api/v1/config-groups` CRUD（GET list/get、POST、PUT /{name}、DELETE）+ POST /{name}/apply（受影响部署逐个 go svc.Deploy 异步 202）
- `/api/v1/external-services` CRUD + POST /{name}/check → CheckResult + GET /{name}/sql-script?consumers=a,b → {"script":...}；POST body {manifest（ExternalService YAML）, secrets:{output:明文}}；响应 outputs 中 secret → "******"
- `/api/v1/site-secrets` GET → {"secrets":[Meta]}（无值）+ POST /{key}/rotate + POST /{key}/clear-previous
- 审计：configgroup.create/update/delete/apply、externalservice.register/delete、sitesecret.rotate/clear_previous
- nil service → 501；测试参考 deployments_test.go 搭法

- [ ] **Step 1: 写失败测试**：TestConfigGroupAPI（CRUD+apply 202）、TestExternalServiceAPI（register 校验失败 400、sql-script、secrets 掩码）、TestSiteSecretAPI（list 无值、rotate）、TestDeploymentValuesSecretWriteOnly
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增配置组/外部服务/站点密钥 API`

---

### Task 11: 原型稿（配置组/外部服务/站点密钥）

**Files:**
- Create: `docs/superpowers/design/pages/config-groups.html`、`external-services.html`、`site-secrets.html`

**Interfaces:** 浅色主题（#f7f8fa/白卡/#5e6ad2/Inter/lucide，参考已落地 web/src/index.css 而非旧 opsx.css）；配置组：列表+编辑 Drawer（schema 表单+values+受影响部署列表+应用按钮）；外部服务：列表+登记 Modal（YAML/表单+secrets 只写+校验结果面板+SQL 脚本查看）；站点密钥：元数据表（名称/生成方式/immutable/轮换状态/创建时间）+轮换/清 previous 操作，无值显示。

- [ ] **Step 1: 画三页原型** → **Step 2: 浏览器自查浅色一致** → **Step 3: 提交** `docs: 新增配置组/外部服务/站点密钥原型`

---

### Task 12: 配置绑定 UI

**Files:**
- Create: `web/src/pages/ConfigGroups.tsx`、`ExternalServices.tsx`、`SiteSecrets.tsx`
- Modify: `web/src/App.tsx`、`AppLayout.tsx`（菜单）、`api/client.ts`、`pages/Instances.tsx`（创建/升级 Modal 加绑定编辑器：requires 列表 → 选运行中部署或外部服务；secret 参数 Password 输入只写）

**Interfaces:** 按 Task 10 契约 + Task 11 原型；TABLE_SCROLL_Y 滚动；操作后轮询。

- [ ] **Step 1: 实现** → **Step 2: npm run build（tsc 通过）** → **Step 3: 同步 internal/ui/dist + go build ./internal/ui/...** → **Step 4: 提交** `feat: 新增配置组/外部服务/站点密钥页面与绑定编辑器`

---

### Task 13: 端到端与交叉编译

**Files:**
- Create: `test/e2e/secrets_binding_test.go`

**Interfaces:**
- TestSecretsBindingDeploy（全平台进程内）：stub 包（requires db + uses cg + 站点密钥 random32/hex64）+ 外部服务（TCP 可达 stub listener）+ 配置组 → 创建部署 → deploy → running；断言渲染文件含 DB 地址/配置组值/密钥值；二次部署密钥同值；API/预览无明文
- TestExternalPGRegister（Linux+docker，无则 skip）：WSL docker 起 postgres → 登记校验通过 → 建库脚本执行（psql）→ 绑定部署成功
- TestConfigGroupApply（全平台）：改配置组 → apply → 受影响部署配置-only 重部署 → 文件内容更新
- 全量 go test ./... + 三架构六二进制 + go vet

- [ ] **Step 1: 写 e2e** → **Step 2: go test ./test/e2e/... -run "Secrets|External|ConfigGroup" -v -count=3** → **Step 3: 全量+交叉编译** → **Step 4: 提交** `feat: 新增站点密钥与配置绑定端到端测试`