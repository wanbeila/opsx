# M2-P2 制品库与包导入 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出 sha256 地址化的制品库（mTLS 下载 + Range 断点续传）、agent 制品缓存与 `artifact.fetch` 任务模块、安装包格式解析校验、ed25519 签名验证、离线包导入的最小闭环：签名离线包导入控制面后，agent 能通过任务下载并校验制品。

**Architecture:** 控制面新增 `internal/artifact`（磁盘存储 `<DataDir>/artifacts/<sha256>` + 元数据表 + mTLS 下载端点）、`internal/pkgformat`（package.yaml/artifacts.lock 解析与结构校验）、`internal/render`（白名单函数模板渲染，供导入校验）、`internal/pkgsign`（ed25519 签名/验签 + 受信公钥表）、`internal/pkgimport`（单包与离线 bundle 导入）。agent 新增 `internal/agent/artifact`（LRU 缓存）和 `artifact.fetch` 模块（下载器经接口注入，run.go 用配置 + PKI 构造）。包与制品元数据入 SQLite；制品本体按 sha256 落盘、天然去重。

**Tech Stack:** Go 1.26、既有依赖（modernc.org/sqlite、cobra、chi、go.yaml.in/yaml/v3），签名用标准库 `crypto/ed25519`，无新增第三方依赖。

**Spec:** `docs/specs/`，主要依据 [02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 6 节，[03-package-format.md](../../specs/03-package-format.md) 第 3-5、14、20 节，[04-security-model.md](../../specs/04-security-model.md) 第 9 节，[06-vendor-pipeline.md](../../specs/06-vendor-pipeline.md) 第 5 节，决策 D-06、D-08、D-09、D-10、D-47。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26.7`；所有构建 `CGO_ENABLED=0`，三架构交叉编译。
- 许可证 Apache-2.0；本计划不引入新依赖。
- 制品下载端点 `GET /api/v1/artifacts/<sha256>`：用 agent 客户端证书认证（与加入/连接同一 mTLS），**不走管理员会话**；支持 `Range` 断点续传；下载后 agent 自行校验 sha256（控制面不被信任也成立）。
- agent 制品缓存目录默认 `/opt/opsx/cache/artifacts/`（可配），按最近使用时间清理，有容量上限（默认 10 GiB，可配）。
- 包签名：ed25519，覆盖整个 `.opsx` 归档字节的 SHA-256（规格要求覆盖 package.yaml/artifacts.lock/scripts/，整包签名是其超集，templates 一并受保护）。签名文件格式 JSON：`{"v":1,"key_id":"<hex16>","sig":"<base64>"}`；key_id = hex(sha256(公钥)[:8])。
- 信任级别：M2 简化为 signed/unsigned 两档（规格官方/客户的区别只在密钥归属，统一由受信公钥表管理）。**未签名包不得含 scripts/，含则拒绝导入**；控制面可配置整体拒绝未签名包（默认拒绝）。
- 离线 bundle 导入：先验 SHA256SUMS.sig，再逐文件校验 SHA256SUMS，再逐包验签，全部通过才入库（规格 04 第 9.3 节）。
- 模板渲染（D-08/D-47）：Go text/template，白名单函数 `default required quote squote b64enc b64dec toYaml toJson indent nindent join upper lower trim replace contains hasPrefix hasKey list dict hostport`；**不提供** env/exec/读文件/时间/随机函数；hostport 对 IPv6 自动加方括号。
- apiVersion 固定组名 `opsx.suaniao.tech`，当前 `v1alpha1`；其他组名拒绝。
- 包版本 = `version-revision`（如 1.4.0-1）；包 ID = `name-version-revision`。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。
- 测试密钥运行时生成。

## Review Focus

1. **制品内容被篡改**：下载字节与 sha256 不符时 agent 必须拒绝使用（缓存不落盘、dest 不写入）。测试：Task 8 `TestFetchRejectsCorruptArtifact`。
2. **未签名包带脚本混入**：导入含 scripts/ 的未签名包必须被拒绝。测试：Task 6 `TestImportRejectsUnsignedWithScripts`。
3. **Range 续传拿到错位字节**：断点续传后拼接的文件 sha256 必须与完整下载一致。测试：Task 2 `TestArtifactRangeResume`。
4. **模板注入危险函数**：白名单外的函数（如 env）渲染必须报错而不是执行。测试：Task 4 `TestRenderRejectsNonWhitelistedFunc`。
5. **离线包部分文件被篡改**：SHA256SUMS 中任一文件哈希不符，整个 bundle 拒绝导入，制品库无残留。测试：Task 6 `TestImportBundleRejectsTamperedFile`。

---

## 本计划在 M2 中的位置

| 计划 | 内容 | 依赖 |
|---|---|---|
| M2-P1 任务引擎 | 已完成 | M1 |
| **M2-P2（本计划）** | 制品库、下载/缓存、artifact.fetch、包格式、签名、离线导入 | P1 |
| M2-P3 最小服务器基线 | Probe 预检、基线包模块 | P1、P2 |
| M2-P4 Docker 分发与实时日志 | docker-engine 包、批量分发、TailLogs、任务 UI | P1-P3 |

本计划**不做**：Bundle 部署编排（M3）、站点级密钥生成（M3）、完整模板上下文装配（M3，本计划只做校验渲染）、厂商侧 pkg build/lint（推迟）、钩子脚本执行（M3，本计划只校验签名约束）。

## 文件结构

```text
internal/store/migrations/0008_artifacts.sql   # artifacts 表
internal/store/migrations/0009_packages.sql    # packages + trusted_keys 表
internal/store/artifacts.go                    # 制品元数据
internal/store/packages.go                     # 包与受信公钥
internal/artifact/service.go                   # 磁盘存储 + Put/Open/List
internal/artifact/http.go                      # mTLS 下载端点（Range）
internal/pkgformat/package.go                  # package.yaml 结构 + 解析
internal/pkgformat/lock.go                     # artifacts.lock
internal/pkgformat/validate.go                 # 结构校验
internal/render/render.go                      # 白名单函数 + Render
internal/render/context.go                     # 校验用上下文
internal/pkgsign/sign.go                       # Sign/Verify/KeyID
internal/pkgimport/import.go                   # 单包/bundle 导入
internal/agent/artifact/cache.go               # LRU 缓存
internal/agent/task/artifact.go                # artifact.fetch 模块
internal/api/packages.go                       # 包/制品管理 API
internal/cli/pkg.go                            # opsx pkg / artifact 命令
test/e2e/package_test.go                       # 端到端
```

---

### Task 1: 制品存储与元数据

**Files:**
- Create: `internal/store/migrations/0008_artifacts.sql`、`internal/store/artifacts.go`、`internal/artifact/service.go`、对应测试

**Interfaces:**
- Produces:

```go
// store
type ArtifactMeta struct { SHA256 string; Size int64; Name string; CreatedAt time.Time }
func (s *Store) PutArtifactMeta(ctx, m ArtifactMeta) error   // INSERT OR IGNORE（去重）
func (s *Store) GetArtifactMeta(ctx, sha string) (ArtifactMeta, error)
func (s *Store) ListArtifacts(ctx) ([]ArtifactMeta, error)
func (s *Store) HasArtifact(ctx, sha string) (bool, error)

// artifact.Service
func NewService(dir string, st *store.Store) *Service  // dir = <DataDir>/artifacts
func (s *Service) Put(ctx context.Context, name string, r io.Reader) (ArtifactMeta, error)
// 流式写临时文件同时算 sha256 → 校验大小>0 → rename 到 <dir>/<sha256>（已存在则跳过）→ PutArtifactMeta
func (s *Service) Open(sha string) (*os.File, ArtifactMeta, error) // 不存在 → ErrNotFound
func (s *Service) List(ctx) ([]ArtifactMeta, error)
```

表：`artifacts(sha256 TEXT PK, size INTEGER, name TEXT, created_at INTEGER)`。

- [ ] **Step 1: 写失败测试**：`TestPutDedupBySHA`（同内容两次 Put → 一个文件、meta 一条）、`TestPutComputesSHA`（已知内容的 sha256 正确）、`TestOpenNotFound`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增制品存储与元数据`

---

### Task 2: mTLS 制品下载端点（Range）

**Files:**
- Create: `internal/artifact/http.go`、`internal/artifact/http_test.go`
- Modify: `internal/server/server.go`（挂载端点，与 enroll.Handler 同层，不经 SessionAuth）

**Interfaces:**
- Consumes：Task 1 的 Service；P1 的 server TLS（ClientCAs 已含站点 CA，VerifyClientCertIfGiven）
- Produces:

```go
func (s *Service) Handler() http.Handler
// GET /api/v1/artifacts/{sha256}
// 要求 r.TLS.VerifiedChains 非空（agent 证书已校验），否则 401
// sha256 格式校验（64 位 hex），否则 400
// 不存在 → 404；存在 → http.ServeContent（原生支持 Range/If-Range）
```

server.go：mux 挂 `/api/v1/artifacts/`（精确前缀，优先于 `/api/v1/` 管理路由）。

- [ ] **Step 1: 写失败测试**：`TestArtifactDownloadRequiresClientCert`（无证书 → 401）、`TestArtifactDownloadFull`（带 agent 证书 → 200 + 内容一致）、`TestArtifactRangeResume`（Range: bytes=100- 拿后半段；拼接两段 sha256 == 原文件）、`TestArtifactNotFound404`
- [ ] **Step 2-4: TDD 循环**（测试用 pki.NewCA + SignNode 造客户端证书，httptest.NewUnstartedServer + TLS 配置参考 P1 enroll 测试）
- [ ] **Step 5: 提交** `feat: 新增制品 mTLS 下载端点与断点续传`

---

### Task 3: 包格式解析与结构校验

**Files:**
- Create: `internal/pkgformat/package.go`、`lock.go`、`validate.go`、`pkgformat_test.go`

**Interfaces:**
- Produces:

```go
type Package struct {
    APIVersion string `yaml:"apiVersion"`
    Kind       string `yaml:"kind"`
    Metadata   struct { Name, Version string; Revision int; Title map[string]string } `yaml:"metadata"`
    Platforms  []string `yaml:"platforms"`
    Scope      string   `yaml:"scope"`     // instance(默认)|node
    Provides   []string `yaml:"provides"`
    Params     yaml.Node `yaml:"params"`   // JSON Schema 子集，M2 只存不深校验
    Runtimes   map[string]yaml.Node `yaml:"runtimes"` // systemd/compose/static，M2 只要求至少一种
    Preflight  []yaml.Node `yaml:"preflight"`
    Health     map[string]yaml.Node `yaml:"health"`
    Upgrade    struct { From string; Rollback string } `yaml:"upgrade"`
    // 其余字段 M2 忽略（yaml 已知字段宽松模式，不报未知字段——包格式会演进）
}
func (p *Package) ID() string // name-version-revision
type Lock struct {
    Artifacts map[string]LockEntry `yaml:"artifacts"` // key: 相对文件名
}
type LockEntry struct { SHA256 string `yaml:"sha256"`; Size int64 `yaml:"size"`; Arch string `yaml:"arch"` }
func ParsePackage(b []byte) (*Package, error)
func ParseLock(b []byte) (*Lock, error)
func Validate(p *Package, l *Lock) error
// apiVersion 组名必须 opsx.suaniao.tech、版本 v1alpha1；kind=Package
// name/version 非空、revision>=1；platforms 非空且格式 os/arch
// 至少一种 runtime；health 至少 readiness
// scope 取值合法；lock 每个 entry sha256 格式合法、size>0
// rollback 取值 switch|restore_required|none（可空）
```

- [ ] **Step 1: 写失败测试**：`TestParseSpecExample`（规格 17.4 docker-engine 示例解析成功）、`TestValidateRejectsBadAPIVersion`、`TestValidateRequiresRuntimeAndReadiness`、`TestLockParse`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增安装包格式解析与结构校验`

---

### Task 4: 模板渲染器（白名单函数）

**Files:**
- Create: `internal/render/render.go`、`context.go`、`render_test.go`

**Interfaces:**
- Produces:

```go
func FuncMap() template.FuncMap
// default required quote squote b64enc b64dec toYaml toJson indent nindent
// join upper lower trim replace contains hasPrefix hasKey list dict hostport
// hostport(host, port): IPv6 加方括号（net.ParseIP 判断含 ":"）
func Render(tmpl string, ctx any) (string, error)
// text/template + FuncMap + Option("missingkey=error")
// 解析或执行错误原样包装返回
type ValidateContext struct {
    Params map[string]any; Config map[string]any; Deps map[string]any
    Needs map[string]any; Node NodeInfo; Instance InstanceInfo
    Site SiteInfo; Version, Arch string
}
func NewValidateContext(p *pkgformat.Package, arch string) ValidateContext
// Params 从 p.Params 的 default 值提取；Node/Instance/Site 用占位值
func ValidateTemplates(p *pkgformat.Package, templates map[string]string) error
// 每个模板用 NewValidateContext 渲染，任一失败返回错误（含模板名）
```

- [ ] **Step 1: 写失败测试**：`TestRenderWhitelistFuncs`（default/quote/hostport/toYaml 等行为）、`TestHostportIPv6`（`hostport "::1" 8080` → `[::1]:8080`）、`TestRenderRejectsNonWhitelistedFunc`（`{{ env "X" }}` → 错误）、`TestRenderMissingKeyErrors`、`TestValidateTemplatesWithDefaults`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增白名单函数模板渲染器`

---

### Task 5: 包签名与受信公钥

**Files:**
- Create: `internal/store/migrations/0009_packages.sql`、`internal/store/packages.go`、`internal/pkgsign/sign.go`、对应测试

**Interfaces:**
- Produces:

```go
// pkgsign
func KeyID(pub ed25519.PublicKey) string // hex(sha256(pub)[:8])
func Sign(archive []byte, priv ed25519.PrivateKey) ([]byte, error)
// 输出 JSON {"v":1,"key_id":...,"sig":base64(ed25519.Sign(sha256(archive)))}
func Verify(archive, sigFile []byte, pub ed25519.PublicKey) error
// 解析 sig 文件、key_id 匹配、验签；失败分类错误 ErrBadSignature/ErrKeyMismatch
type Trust string // "signed"|"unsigned"（官方/客户密钥统一由受信表管理，M2 不区分两档，见 Task 6 决策）

// store（0009_packages.sql）
// packages(id TEXT PK, name, version, revision, manifest BLOB, lock BLOB, trust TEXT, signer_key_id TEXT, created_at INTEGER)
// trusted_keys(key_id TEXT PK, name TEXT, pubkey BLOB, created_at INTEGER)
func (s *Store) PutPackage(ctx, ...) error / GetPackage / ListPackages
func (s *Store) AddTrustedKey(ctx, name string, pub ed25519.PublicKey) error
func (s *Store) GetTrustedKey(ctx, keyID string) (name string, pub ed25519.PublicKey, err error)
func (s *Store) ListTrustedKeys(ctx) ([]TrustedKey, error)
func (s *Store) RemoveTrustedKey(ctx, keyID string) error
```

- [ ] **Step 1: 写失败测试**：`TestSignVerifyRoundTrip`、`TestVerifyRejectsTamperedArchive`、`TestVerifyRejectsWrongKey`、`TestKeyIDFormat`、`TestTrustedKeyCRUD`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增包签名验证与受信公钥管理`

---

### Task 6: 单包与离线 bundle 导入

**Files:**
- Create: `internal/pkgimport/import.go`、`import_test.go`

**Interfaces:**
- Consumes：Task 1（artifact.Service）、3（pkgformat）、4（render）、5（pkgsign + store）
- Produces:

```go
type Importer struct{ ... }
func NewImporter(st *store.Store, arts *artifact.Service, allowUnsigned bool) *Importer
func (im *Importer) ImportPackage(ctx context.Context, archive, sigFile []byte) (pkgformat.Package, error)
// 1. tar.gz 解包到内存/临时目录（防 path traversal，拒绝 scripts/ 之外条目数上限 10000）
// 2. 有 sigFile：解析 key_id → GetTrustedKey → Verify；trust=official/customer（按 key 记录，M2 统一记 "customer"，官方密钥名称含 official 记 official——简化：trust 由 AddTrustedKey 时的 name 决定不区分，统一 "signed"？
//    **决策**：Trust 取值简化为 "signed"|"unsigned" 两档（规格官方/客户的区别只在密钥归属，M2 受信表统一管理）；Global Constraints 的信任级别表述以此为准
// 3. 无 sigFile：allowUnsigned=false → 拒绝；含 scripts/ → 一律拒绝
// 4. ParsePackage + ParseLock + Validate + ValidateTemplates
// 5. 校验 lock 引用的制品：已在制品库或本 bundle 提供（单包导入时要求全部已在库，缺失列出报错）
// 6. PutPackage（manifest/lock 原文存储）
func (im *Importer) ImportBundle(ctx context.Context, bundleTar string) ([]pkgformat.Package, error)
// bundle 结构：bundle.yaml + packages/*.opsx(+.sig) + artifacts/<sha256> + SHA256SUMS + SHA256SUMS.sig
// 1. 解包（防 traversal）→ SHA256SUMS.sig 验签（受信表）→ 逐行校验 SHA256SUMS
// 2. artifacts/ 逐个 Put（sha256 文件名即内容哈希，Put 时再校验一致）
// 3. packages/ 逐个 ImportPackage（sig 必须存在——bundle 内包必须签名）
// 4. 任一失败：整体报错；已入库制品保留（sha256 去重，无副作用），包记录事务回滚
// bundle.yaml M2 只解析 metadata（name/version）记录日志，components 部署编排留 M3
```

**注意**：Global Constraints 信任级别按本 Task 决策简化为 signed/unsigned 两档，Task 5 的 Trust 类型同步。

- [ ] **Step 1: 写失败测试**：`TestImportSignedPackage`、`TestImportRejectsUnsignedWithScripts`、`TestImportUnsignedAllowedWhenConfigured`、`TestImportRejectsBadTemplate`、`TestImportBundleRoundTrip`（测试内构造 bundle：造包+签名+制品+SHA256SUMS+签名）、`TestImportBundleRejectsTamperedFile`（改一个 artifact 字节 → 拒绝、包未入库）、`TestImportBundleRejectsBadSumSignature`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增安装包与离线 bundle 导入`

---

### Task 7: agent 制品缓存（LRU）

**Files:**
- Create: `internal/agent/artifact/cache.go`、`cache_test.go`

**Interfaces:**
- Produces:

```go
type Cache struct{ ... }
func NewCache(dir string, maxBytes int64) *Cache  // 默认目录由调用方传；maxBytes<=0 → 10GiB
func (c *Cache) Get(sha string) (string, bool)
// 命中：更新 atime（mtime 触碰），返回路径；文件 sha256 不校验（Get 调用方负责或信任入库时校验——决策：Get 时快速校验大小，sha256 由 fetch 模块在下载时保证）
func (c *Cache) Put(sha string, r io.Reader) (string, error)
// 流式写临时文件 + 算 sha256 → 与期望不符 → 删除返回 ErrChecksumMismatch
// 一致 → rename 到 <dir>/<sha> → 触发淘汰：总大小超 maxBytes 按 mtime 最旧删除
func (c *Cache) Path(sha string) string // <dir>/<sha>
var ErrChecksumMismatch
```

- [ ] **Step 1: 写失败测试**：`TestCachePutGet`、`TestCachePutRejectsMismatch`（期望 sha 与内容不符 → 错误、无残留文件）、`TestCacheEvictsLRU`（小容量 + 3 个制品 → 最旧被删、Get 刷新热度）、`TestCacheHitRefreshes`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增 agent 制品 LRU 缓存`

---

### Task 8: artifact.fetch 任务模块

**Files:**
- Create: `internal/agent/task/artifact.go`、`artifact_test.go`
- Modify: `internal/agent/run.go`（构造下载器 + 注册模块）

**Interfaces:**
- Consumes：Task 7 的 Cache；M2-P1 的 Module 接口；P1 的 Config/PKI
- Produces:

```go
// task 包内（不 import agent）：
type Downloader interface {
    Fetch(ctx context.Context, sha string, size int64, dest string) error
}
func NewArtifactFetch(dl Downloader) Module
// Name "artifact.fetch"，DefaultTimeout 30m
// args: {"sha256","size","dest"}；dest 受 Registry 可写路径策略检查（CheckPolicy 已支持 file.* —— 扩展：artifact.fetch 的 dest 同样检查，module.go 最小改动）
// Execute：dl.Fetch → result {"sha256","dest","size"}

// run.go 构造的下载器（agent 包内）：
// 缓存命中（大小一致）→ 直接复制到 dest
// 未命中 → GET https://<server>/api/v1/artifacts/<sha>（客户端证书，支持 Range：
//   已有部分临时文件时带 Range: bytes=<已有>- 续传）→ 流式写临时文件算 sha256
//   → 校验 → Cache.Put 入库 → 复制到 dest（原子写）
// 服务器地址取 Config.Servers[0]，TLS 用 PKI 目录证书（参考 join.go 的客户端构造）
```

- [ ] **Step 1: 写失败测试**：`TestFetchDownloadsAndVerifies`（httptest TLS 服务器 + 真证书，fetch 后 dest 内容正确、缓存命中）、`TestFetchRejectsCorruptArtifact`（服务器返回错误字节 → ErrChecksumMismatch、dest 不存在）、`TestFetchCacheHit`（第二次不发起 HTTP 请求）、`TestFetchRangeResume`（模拟首次中断留半截临时文件 → 续传拼接正确）
- [ ] **Step 2-4: TDD 循环** → **Step 5: 全量 agent 回归** → **Step 6: 提交** `feat: 新增 artifact.fetch 模块与断点续传下载`

---

### Task 9: 包管理 API 与 CLI

**Files:**
- Create: `internal/api/packages.go`、`internal/api/packages_test.go`、`internal/cli/pkg.go`
- Modify: `internal/api/router.go`、`openapi.go`、`internal/cli/server.go`、`internal/server/server.go`（接线 Importer/artifact.Service）

**Interfaces:**
- Consumes：Task 1/5/6
- Produces:
  - REST（管理员会话 + CSRF，审计中间件自动记录）：
    - `GET /api/v1/packages` → 列表（id/name/version/trust）
    - `GET /api/v1/packages/{id}` → manifest YAML 原文 + lock + 元数据
    - `GET /api/v1/artifacts` → 制品元数据列表（**注意与下载端点区分**：下载是 `/api/v1/artifacts/{sha}` 走 mTLS；列表是 `/api/v1/artifacts` 精确路径走会话——mux 精确匹配优先）
    - `POST /api/v1/packages/import`：multipart 上传 archive + 可选 sig → ImportPackage
    - `GET/POST/DELETE /api/v1/trusted-keys`：受信公钥管理（POST body {name, pubkey_pem}）
  - CLI：
    - `opsx pkg import <file.opsx> [--sig <file>] [--data-dir]`（单包，直调 Importer）
    - `opsx pkg import-bundle <file.tar> [--data-dir]`
    - `opsx pkg list / get <id>`
    - `opsx artifact list`
    - `opsx pkg trust add --name N --key <pem文件> / list / remove <key-id>`
    - `opsx artifact put <file> [--name]`（开发/应急用，直调 artifact.Service.Put）
  - server.Options：`AllowUnsignedPackages bool`（默认 false）

- [ ] **Step 1: 写失败测试**：`TestPackageAPIListGet`、`TestPackageAPIImport`（multipart）、`TestTrustedKeysAPI`、`TestPkgCLIImportAndList`、`TestArtifactPutCLI`
- [ ] **Step 2-4: TDD 循环** → **Step 5: 提交** `feat: 新增包与制品管理 API 及命令行`

---

### Task 10: 端到端测试与交叉编译

**Files:**
- Create: `test/e2e/package_test.go`

**Interfaces:**
- Consumes：全部前置 Task
- Produces: 完整闭环 e2e

- [ ] **Step 1: 写端到端测试**

`TestPackageImportAndFetch`：
1. 测试内构造：ed25519 密钥 → 受信表添加；造一个最小包（package.yaml + 模板 + artifacts.lock 引用一个测试制品）→ 签名 → 造 bundle（含制品 + SHA256SUMS + 签名）
2. 起控制面 + agent 加入上线（manage 策略，writable 含临时目录）
3. `opsx pkg import-bundle` → 包与制品入库
4. 管理员登录 → POST /api/v1/tasks 创建 artifact.fetch 任务（sha256/size/dest）
5. 任务 succeeded；dest 文件内容 == 原制品；agent 缓存目录有制品
6. 再发同制品任务 → 缓存命中（可通过 agent 日志或第二次速度验证，断言 dest 正确即可）

`TestImportRejectsTamperedBundleE2E`：篡改 bundle 中制品 → CLI 导入报错、包未入库。

- [ ] **Step 2: 运行**：`go test ./test/e2e/... -run Package -v -count=3`
- [ ] **Step 3: 全量 + 三架构交叉编译**
- [ ] **Step 4: 提交** `feat: 新增制品与包导入端到端测试`
