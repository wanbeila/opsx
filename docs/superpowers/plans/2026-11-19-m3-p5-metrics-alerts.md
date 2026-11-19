# M3-P5 业务指标与告警 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 包声明的抓取目标由 agent 在本机抓取后走现有 PushMetrics 入库；控制面用 API Token 接收 Prometheus remote_write 和 OTLP/HTTP；内置告警按已有信号评估，经邮件、Webhook、企业微信、钉钉、飞书发出；维护模式和必须带到期时间的手动静默能压住通知。

**Architecture:** 主机采集、WAL、PushMetrics、内嵌 TSDB、PromQL、`/api/v1/metrics/query` 和主机看板已经存在，本计划不重做。新增六段：① 解析包 `metrics` 并在节点进入 running 后把渲染好的本机 URL 下发给 agent；② agent 按目标抓取 Prometheus 文本，失败只记日志，经 PushMetrics 上报，序列限额沿用 D-20；③ 独立于会话 Cookie 的 API Token（只存哈希）保护 remote_write、OTLP/HTTP，以及一份 Prometheus 兼容查询；④ 告警规则、评估、通知、静默、维护模式；⑤ 看板增加 JVM、Postgres、Redis、Nginx 四个固定查询板；⑥ 告警页。

**Tech Stack:** Go 1.26、既有 `prometheus/prometheus`、`prometheus/common/expfmt`、`prompb`、`github.com/golang/snappy`（可从 indirect 提升为 direct）。OTLP 只允许新增一个模块：`go.opentelemetry.io/proto/otlp`，许可证必须是 Apache-2.0。前端 React 18 + antd 5 浅色。

**Spec:** `docs/specs/`，主要依据 [07-operations.md](../../specs/07-operations.md) 第 3、4 节，[02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 7、8 节，[03-package-format.md](../../specs/03-package-format.md) 字段表 `metrics` 与第 17 节示例，[04-security-model.md](../../specs/04-security-model.md) 第 7.2 节 API Token，决策 D-17、D-20。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交，PowerShell here-string 传提交说明。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。Go module `github.com/suaniao-tech/opsx`。许可证白名单：Apache-2.0、MIT、BSD-3、ISC、zlib，以及仅 yamux 的 MPL-2.0。除 Task 6 点名的 OTLP 模块外，零新增 Go module。
- 不重做主机采集、WAL、补传、TSDB、PromQL、序列限额和主机看板。抓取样本走现有 `PushMetrics`，再进现有 `tsdb.Write`。
- 抓取 URL 只允许 `http://127.0.0.1` 和 `http://localhost`。其它主机名、IP、scheme 拒绝。不跟随重定向。单次抓取超时 5s。抓取失败不让部署失败，也不打断主机指标。
- 不安装 companion exporter。`companion` 只改变 `job` 标签，URL 仍是 `http://127.0.0.1:{port}{path}`。`path` 缺省 `/metrics`。
- `ReloadScrapeTargets` 用整表替换该节点的目标。控制面调用失败只记日志，部署和 Hello 仍然成功。
- 序列限额继续用 `tsdb.SeriesLimiter`。主机批次的 target 键保持 `agent`。抓取批次用目标 id。remote_write / OTLP 用样本里的 `job`，没有 `job` 时用 `remote_write` 或 `otlp`。超限丢弃新序列，并只产生一条未恢复告警，不按样本逐条告警。
- remote_write 与 OTLP 只接受 `Authorization: Bearer`。不接受会话 Cookie，因此这两个路径跳过 CSRF。Token 只存 SHA-256 哈希，明文只在创建响应里出现一次。过期或 scope 不对返回 401/403，且不写时序库。
- 加入令牌（`POST /api/v1/tokens`）是一次性注册凭据，不能拿来推指标。
- 告警评估每 30s 一轮，settings `alert_interval` 为正整数且 ≥ 15，每轮读取。PromQL 解析失败的规则跳过，不通知。
- 正常关闭记为 `stopped`，不发离线告警。`offline` 才发。
- 维护模式和手动静默期间只把告警记为 `suppressed`，不发通知。静默的 `ends_at` 必填且晚于当前时间。升级开始写入 deployment 维护记录，结束时 defer 清除，成功和失败都清。
- 前端浅色。新页面先出原型。通知配置里的口令和 URL query 在 API 响应中换成 `******`。
- 提交 Conventional Commits，英文前缀，中文说明。

本计划明确不做：

- 产品授权到期。仓库没有授权记录（D-49）。规则入库且 `enabled=0`，不建授权模型。
- 备份失败。没有备份执行记录。规则入库且 `enabled=0`。
- 包自带看板。包字段表没有 `dashboards`。只做主机、JVM、Postgres、Redis、Nginx 五个内置板。
- 业务证书库存。证书告警只看 `nodes.cert_not_after`。
- 持续的就绪探针循环。服务不健康只看部署节点 `failed`，以及抓取到的 `up == 0`。
- 重启次数的新计数器。只评估 `changes(process_start_time_seconds[10m]) > 3`，没有序列就不告警。
- 两人审批、按环境的窗口。留 M4。

## Review Focus

1. **抓取打到非本机地址**（agent 被包参数带去请求内网）：非 loopback URL 拒绝且不发请求——`TestScrapeRejectsNonLoopback`（Task 3）。
2. **超限按样本刷出大量告警**：一次 Check 丢弃多条序列只产生一条告警——`TestSeriesDropRaisesOneAlert`（Task 7）。
3. **无 Token 或过期 Token 写入时序库**：401 且库中无样本——`TestRemoteWriteRequiresToken`（Task 5）。
4. **维护期间仍发通知，或升级结束后维护记录还在**：升级期间 webhook 为零，结束后条件仍成立才发送——`TestUpgradeMaintenanceSuppresses`（Task 8）。
5. **静默没有到期时间**：`ends_at` 缺失或已过去返回错误，不入库——`TestSilenceRequiresExpiry`（Task 8）。
6. **通知配置回显口令**：GET 渠道把 password 和 URL query 换成 `******`——`TestChannelSecretMasked`（Task 8）。
7. **坏规则仍发通知**：PromQL 解析失败不调用 notifier——`TestUnparseableRuleDoesNotNotify`（Task 7）。

---

## 文件结构

```text
internal/pkgformat/package.go                         # （修改）Metrics
internal/store/migrations/0017_metrics_alerts.sql
internal/store/scrape.go                              # scrape_targets
internal/store/apitoken.go                            # api_tokens
internal/store/alerts.go                              # rules/alerts/channels/silences/maintenance
proto/opsx/agent/v1/agent.proto                       # （修改）ScrapeTargets、MetricsBatch.target
internal/agent/metrics/scrape.go                      # 本机抓取循环
internal/agent/run.go                                 # （修改）ReloadScrapeTargets
internal/metrics/targets.go                           # 渲染 URL 并在 running / Hello 时下发
internal/api/ingest.go                                # remote_write、OTLP、Prometheus 兼容查询
internal/api/apitokens.go
internal/api/alerts.go
internal/alert/eval.go                                # 内置规则与评估
internal/alert/notify.go                              # 邮件与四种 HTTP 通知
internal/deployment/service.go                        # （修改）running 后同步目标；升级维护
docs/superpowers/design/pages/alerts.html
web/src/pages/Alerts.tsx
web/src/pages/Dashboard.tsx                           # （修改）五个看板
test/e2e/metrics_alerts_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M3-P5 业务指标与告警实施计划`。之后每个 Task 的提交不再带上它。

## 并行批次

A: Task 1 与 Task 2 并行。B: Task 3（依赖 Task 2）与 Task 5 并行。C: Task 4（依赖 Task 1、Task 3）与 Task 6（依赖 Task 5 的 Token 校验）并行。D: Task 7。E: Task 8。Task 9 的原型可从 A 开始。F: Task 10。G: Task 11。

---

### Task 1: 解析 metrics 与抓取目标存储

**Files:**
- Modify: `internal/pkgformat/package.go`、`package_test.go`
- Create: `internal/store/migrations/0017_metrics_alerts.sql`、`internal/store/scrape.go`、`scrape_test.go`

**Interfaces:**
```go
type MetricTarget struct {
    Port      string `yaml:"port"`
    Path      string `yaml:"path"`
    Companion string `yaml:"companion"`
}
// Package 增加 Metrics []MetricTarget `yaml:"metrics"`
```
```sql
scrape_targets(
  id TEXT PRIMARY KEY,
  deployment_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  job TEXT NOT NULL,
  instance TEXT NOT NULL,
  version TEXT NOT NULL,
  url TEXT NOT NULL,
  interval_seconds INTEGER NOT NULL,
  UNIQUE(deployment_id, node_id, job, url)
)
```
```go
type ScrapeTarget struct {
    ID, DeploymentID, NodeID, Job, Instance, Version, URL string
    IntervalSeconds int
}
func (s *Store) ReplaceScrapeTargets(ctx context.Context, deploymentID, nodeID string, targets []ScrapeTarget) error
func (s *Store) ListScrapeTargetsByNode(ctx context.Context, nodeID string) ([]ScrapeTarget, error)
func (s *Store) DeleteScrapeTargetsByDeployment(ctx context.Context, deploymentID string) error
```

- [ ] **Step 1: 写失败测试**
  - `TestParseMetrics`：`port` 模板、`path`、`companion` 读出；缺 `path` 得到空字符串，调用方再补 `/metrics`。
  - `TestParsePackageWithoutMetrics`：没有 `metrics` 的包 `Metrics` 为 nil，未知字段仍被忽略。
  - `TestReplaceScrapeTargets`：同一 deployment+node 再写入时旧 URL 消失，其它节点的行还在。
  - `TestDeleteDeploymentRemovesScrapeTargets`：删部署时目标行一并删除。
- [ ] **Step 2: 运行确认失败** `go test ./internal/pkgformat/ ./internal/store/ -count=1 -run "TestParseMetrics|TestParsePackageWithoutMetrics|TestReplaceScrapeTargets|TestDeleteDeploymentRemovesScrapeTargets"`
- [ ] **Step 3: 实现** 字段、迁移、三个 Store 方法。`DeleteDeployment` 事务里调用删除。
- [ ] **Step 4: 运行确认通过** 同上命令。
- [ ] **Step 5: 提交** `feat: 解析包抓取目标并保存渲染结果`

---

### Task 2: 补全 ScrapeTargets 与批次 target

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`
- Regenerate: `gen/opsx/agent/v1/`

**Interfaces:**
```protobuf
message ScrapeTarget {
  string id = 1;
  string url = 2;
  string job = 3;
  string instance = 4;
  string version = 5;
  int32 interval_seconds = 6;
}
message ScrapeTargets {
  repeated ScrapeTarget targets = 1;
}
message MetricsBatch {
  // 既有 1..3 不变
  string target = 4; // 空则控制面按 "agent" 计入限额
}
```

- [ ] **Step 1: 改 proto 后执行** `go tool buf lint && go tool buf generate && go build ./...`
- [ ] **Step 2: 编译修复** 手写的 `AgentService` fake 因新字段或签名变化而编译失败时，保持原行为：`ReloadScrapeTargets` 仍返回空 Ack，或仍 panic（`logs`、`baseline`、`task` 的 fake 保持 panic）。本任务不开始真正调用。
- [ ] **Step 3: 提交** `feat: 补全抓取目标与指标批次的 target 字段`

---

### Task 3: agent 本机抓取循环

**Files:**
- Create: `internal/agent/metrics/scrape.go`、`scrape_test.go`
- Modify: `internal/agent/run.go`（`agentService.ReloadScrapeTargets`）、`internal/agent/metrics/pusher.go`（发送时带上 target）

**Interfaces:**
```go
type Scraper struct { /* logger、当前目标表、Pusher */ }
func (s *Scraper) Replace(targets []*agentv1.ScrapeTarget)
func (s *Scraper) ScrapeOnce(ctx context.Context, t *agentv1.ScrapeTarget) (Batch, error)
func (p *Pusher) PushTarget(ctx context.Context, b Batch, target string) error
```

`ScrapeOnce` 成功时返回 `metrics.Batch`：`NodeID` 用 agent 自己的节点 id，样本标签为 `job`、`instance`、`version`、`target`（目标 id）。`ToTimeSeries` 会再写入 `node_id`。站点只有一个，不另造 site 标签。文本格式用 `prometheus/common/expfmt`。非 2xx、超时、解析失败返回 error，样本为空。

`PushTarget` 复用 `push`：失败时 `wal.Write`，成功且 WAL 非空时走现有补传。`MetricsBatch.target` 用参数 `target`。主机 `round` 改为调用 `PushTarget(ctx, batch, "agent")`。

`ReloadScrapeTargets` 用请求里的整表替换 `Scraper`。`interval_seconds < 5` 按 15 处理。抓取循环与主机 Pusher 各跑各的 goroutine。

- [ ] **Step 1: 写失败测试**
  - `TestScrapeText`：httptest 在 127.0.0.1 上提供 `# TYPE up gauge` / `up 1`，结果含 `up` 和四个标签。
  - `TestScrapeRejectsNonLoopback`：URL 为 `http://169.254.169.254/latest` 和 `http://10.0.0.8/metrics` 时错误，且测试服务器收到 0 次请求。
  - `TestScrapeDoesNotFollowRedirect`：127.0.0.1 返回 302 到另一主机，错误，目标收到 0 次请求。
  - `TestReloadReplacesTargets`：先放入 A，再 Reload 只含 B，下一轮只请求 B。
- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/metrics/ -count=1 -run "TestScrape|TestReloadReplacesTargets"`
- [ ] **Step 3: 实现** 白名单、`http.Client{CheckRedirect: 拒绝}`、超时 5s、expfmt、替换语义、`PushTarget`。
- [ ] **Step 4: 运行确认通过** 同上命令。
- [ ] **Step 5: 提交** `feat: agent 按控制面目标抓取本机指标`

---

### Task 4: 部署成功与 Hello 时下发目标

**Files:**
- Create: `internal/metrics/targets.go`、`targets_test.go`
- Modify: `internal/deployment/service.go`、`internal/server` 的 Hello 成功路径

**Interfaces:**
```go
func RenderScrapeURL(port, path string) (string, error)
// port 渲染结果必须是 1..65535 的十进制。path 空则 /metrics，且必须以 / 开头。
// 返回 http://127.0.0.1:{port}{path}。job：companion 非空用 companion，否则用包名。
func (s *Sync) Push(ctx context.Context, nodeID string) error
// 读 ListScrapeTargetsByNode，调 AgentClient().ReloadScrapeTargets。
// 节点不在线或 RPC 失败：记日志，返回 nil。
```

部署节点进入 `running` 时 `ReplaceScrapeTargets` 再 `Push`。删除部署时先删行再对受影响节点 `Push`。`Hello` 落库成功后另起 goroutine `Push` 一次：此时 yamux 上的 agent 服务已经可调用。升级重新渲染当前版本的 URL。

- [ ] **Step 1: 写失败测试**
  - `TestRenderScrapeURL`：`9187` + 空 path → `http://127.0.0.1:9187/metrics`；`48086` + `/actuator/prometheus` 保留路径；`port` 为 `abc`、空、`0`、`70000` 返回错误。
  - `TestRunningDeployPushesTargets`：fake agent 记录 `ReloadScrapeTargets`，running 后表中有一条，RPC 收到同一 URL。
  - `TestScrapePushFailureDoesNotFailDeploy`：RPC 返回 error，部署仍是 running。
  - `TestHelloPushesStoredTargets`：库里已有目标，Hello 之后 fake 收到它们；RPC 失败时 Hello 仍成功。
- [ ] **Step 2: 运行确认失败** `go test ./internal/metrics/ ./internal/deployment/ ./internal/server/ -count=1 -run "TestRenderScrapeURL|TestRunningDeployPushesTargets|TestScrapePushFailureDoesNotFailDeploy|TestHelloPushesStoredTargets"`
- [ ] **Step 3: 实现** 渲染、同步、两处调用点。
- [ ] **Step 4: 运行确认通过** 同上命令。再跑 `go test ./internal/deployment/ ./internal/product/ -count=1`，确认既有 fake 的空 Ack 没有把部署打红。
- [ ] **Step 5: 提交** `feat: 部署成功后下发本机抓取目标`

---

### Task 5: API Token 与 remote_write

**Files:**
- Create: `internal/store/apitoken.go`、`apitoken_test.go`、`internal/api/apitokens.go`、`internal/api/ingest.go`、对应测试
- Modify: `internal/api/router.go`、`internal/server/control.go`（限额 target 键）

**Interfaces:**
```sql
api_tokens(id TEXT PK, name TEXT, hash TEXT UNIQUE, scope TEXT, expires_at INTEGER, created_at INTEGER)
-- scope: metrics.write | metrics.read
```
```go
func (s *Store) CreateAPIToken(ctx, name, hash, scope string, expires time.Time) (id string, err error)
func (s *Store) LookupAPIToken(ctx, hash string) (id, scope string, expires time.Time, err error)
```
管理接口走会话和 CSRF：`POST /api/v1/api-tokens` 请求 `{name, scope, expires_at}`，响应一次返回明文 token。`GET` 不返回明文和哈希。`DELETE /api/v1/api-tokens/{id}`。

`POST /api/v1/remote_write`：`Content-Type: application/x-protobuf`，body 为 snappy 压缩的 `prompb.WriteRequest`。Bearer 的 scope 必须是 `metrics.write`。校验通过后 `limiter.Check(nodeKey, targetKey, series)` 再 `tsdb.Write`。`nodeKey` 固定为 `remote`。`targetKey` 取该批第一条序列的 `job`，没有则 `remote_write`。

`GET` 和 `POST /api/v1/prom/api/v1/query`、`/api/v1/prom/api/v1/query_range`：Bearer scope `metrics.read`，查询参数与 Prometheus HTTP API 相同，响应 `{"status":"success","data":{"resultType":"...","result":[...]}}`。会话 Cookie 不能调用这三个路径。

`PushMetrics` 使用 `batch.target`，空字符串保持 `agent`。`Server` 增加 `OnSeriesDrop func(nodeID, target string, dropped int)`。`dropped > 0` 且函数非 nil 时调用它；为 nil 时只打一条日志。Task 7 在组装 server 时把它设为 `Evaluator.NoteSeriesDrop`。

- [ ] **Step 1: 写失败测试**
  - `TestAPITokenShownOnce`：创建响应含明文，随后 GET 不含明文和哈希。
  - `TestRemoteWriteRequiresToken`：无头、错误 Bearer、过期、`metrics.read` 均为 401 或 403，查询不到写入的样本。合法 `metrics.write` 写入后 PromQL 能查到。
  - `TestRemoteWriteRejectsCookie`：只有会话 Cookie、没有 Bearer，返回 401。
  - `TestRemoteWriteSeriesLimit`：限额 1，写入两条新序列，库中只留一条。
- [ ] **Step 2: 运行确认失败** `go test ./internal/api/ ./internal/store/ -count=1 -run "TestAPITokenShownOnce|TestRemoteWrite"`
- [ ] **Step 3: 实现** 表、哈希比较用 `subtle.ConstantTimeCompare`、路由豁免 CSRF、snappy 解码、限额。
- [ ] **Step 4: 运行确认通过** 同上命令。
- [ ] **Step 5: 提交** `feat: 用 API Token 接收 remote_write`

---

### Task 6: OTLP/HTTP

**Files:**
- Modify: `go.mod`、`go.sum`、`internal/api/ingest.go`、`ingest_test.go`

先执行 `go get go.opentelemetry.io/proto/otlp`。读取该模块 LICENSE。不是 Apache-2.0 就不要留这个依赖，端点返回 501，测试改为断言 501，然后提交并停止本任务的解码工作。

是 Apache-2.0 时：`POST /api/v1/otlp/v1/metrics`，`Content-Type: application/x-protobuf`，Bearer `metrics.write`。解码 `ExportMetricsServiceRequest`。gauge 和 sum 的 number data point 变成样本，指标名作 `__name__`，属性作标签。histogram、exponential histogram、summary 跳过并计入 partial success。resource 属性 `service.name` 作为 `job`，没有则 target 键为 `otlp`。写入路径与 remote_write 相同。

- [ ] **Step 1: 写失败测试** `TestOTLPGaugeIngest`：构造一个 gauge 点，200 之后 PromQL 查到该值。`TestOTLPRequiresToken`：无 Bearer 为 401，库中无样本。`TestOTLPSkipsHistogram`：只含 histogram 时 200，不写样本。
- [ ] **Step 2: 运行确认失败** `go test ./internal/api/ -count=1 -run "TestOTLP"`
- [ ] **Step 3: 实现** 解码与映射。
- [ ] **Step 4: 运行确认通过** 同上命令。`go test ./...` 中与模块图无关的失败不在本任务里改。
- [ ] **Step 5: 提交** `feat: 接收 OTLP/HTTP 指标`

---

### Task 7: 告警存储与内置规则评估

**Files:**
- Create: `internal/store/alerts.go`、`alerts_test.go`、`internal/alert/eval.go`、`eval_test.go`
- Modify: `internal/server/control.go`（把丢弃数交给 evaluator）

**Interfaces:**
```sql
alert_rules(id TEXT PK, name TEXT, kind TEXT, expr TEXT, threshold TEXT, for_seconds INTEGER, enabled INTEGER, builtin INTEGER)
alerts(id TEXT PK, rule_id TEXT, fingerprint TEXT UNIQUE, state TEXT, labels TEXT, annotations TEXT, starts_at INTEGER, ends_at INTEGER)
-- state: firing | resolved | suppressed
```
```go
type Rule struct { ID, Name, Kind, Expr, Threshold string; For time.Duration; Enabled, Builtin bool }
type Alert struct { ID, RuleID, Fingerprint, State, Labels, Annotations string; StartsAt, EndsAt time.Time }
func (s *Store) SeedBuiltinRules(ctx context.Context) error // 已存在的 builtin id 不覆盖 enabled
func (e *Evaluator) RunOnce(ctx context.Context, now time.Time) error
func (e *Evaluator) NoteSeriesDrop(nodeID, target string, dropped int)
```

种子规则 id 与判定：

| id | 判定 |
|---|---|
| `agent_offline` | `nodes.status == offline`。`stopped` 不告警 |
| `disk_usage` | PromQL `max by (node_id, mountpoint) (100 * disk_used_bytes / disk_total_bytes) > 85` |
| `service_unhealthy` | 部署节点 status 为 `failed`，或抓取样本 `up == 0` 持续 `for`（默认 60s） |
| `service_restarts` | `changes(process_start_time_seconds[10m]) > 3`。空结果不告警 |
| `backup_failed` | 入库 `enabled=0`，评估跳过 |
| `cert_expiry` | `cert_not_after` 非零且早于 now+30 天 |
| `license_expiry` | 入库 `enabled=0`，评估跳过 |
| `clock_skew` | `abs(nodes.clock_skew) > 2s`。列的单位是纳秒 |
| `policy_denial` | 审计 `action=policy.denial` 且时间晚于该规则水位。每条审计一行告警，fingerprint 含审计 id |
| `series_dropped` | `NoteSeriesDrop` 的 dropped > 0。fingerprint 为 nodeID + target |

同一 fingerprint 已有 `firing` 时不新建。条件消失则 `resolved` 并写 `ends_at`。`Expr` 无法解析：记日志，跳过该规则，notifier 调用次数为 0。

每条告警的 labels 带上维护模式能对上的键：节点类含 `node_id`，部署类含 `deployment`。`series_dropped` 含 `node_id` 和 `target`。

`for_seconds == 0` 的规则本轮成立即 firing。`service_unhealthy` 的 `up == 0` 使用 `for_seconds = 60`：evaluator 在内存里记下该 fingerprint 第一次成立的时间，未满 60 秒不建告警。进程重启后重新计时。

审计查询加在 `internal/audit`：`ListAction(ctx, st, action string, since time.Time) ([]StoredEntry, error)`，按 `action` 和 `timestamp` 过滤。不要在 store 里另写一套绕过哈希链的读取。

本任务的 notifier 是测试用的计数器，真正发送在 Task 8。

- [ ] **Step 1: 写失败测试**
  - `TestSeedBuiltinRules`：十行都在；再次 Seed 不把 `backup_failed` 的 enabled 改回 0 以外的手改值（先把 `disk_usage` 关掉，再 Seed，它仍是关的）。
  - `TestOfflineFiresAndStoppedDoesNot`
  - `TestDiskRuleFires`：写入 `disk_used_bytes` 90、`disk_total_bytes` 100，同一 `node_id` 和 `mountpoint`，一轮后 firing。
  - `TestSeriesDropRaisesOneAlert`：一次 `NoteSeriesDrop(n, t, 40)` 只有一条 firing；再调用一次仍是一条。
  - `TestPolicyDenialFiresOnce`：同一审计 id 两轮评估只有一条。
  - `TestUnparseableRuleDoesNotNotify`：`expr` 为 `((( `，计数器为 0，评估返回 nil。
  - `TestClockSkewThreshold`：1s 不告警，3s 告警。
  - `TestUpZeroHoldsFor`：`up 0` 第一轮不告警，时钟拨过 60 秒后的下一轮才 firing。
- [ ] **Step 2: 运行确认失败** `go test ./internal/alert/ ./internal/store/ ./internal/audit/ -count=1 -run "TestSeedBuiltinRules|TestOfflineFires|TestDiskRuleFires|TestSeriesDrop|TestPolicyDenial|TestUnparseable|TestClockSkew|TestUpZeroHoldsFor"`
- [ ] **Step 3: 实现** 表、种子、`RunOnce`、水位、`NoteSeriesDrop`、`audit.ListAction`。
- [ ] **Step 4: 运行确认通过** 同上命令。
- [ ] **Step 5: 提交** `feat: 评估内置告警并记录超限丢弃`

---

### Task 8: 通知、静默与维护模式

**Files:**
- Create: `internal/alert/notify.go`、`notify_test.go`
- Modify: `internal/alert/eval.go`、`internal/deployment/service.go`、`internal/store/alerts.go`、`internal/api/alerts.go`、`router.go`

**Interfaces:**
```sql
alert_channels(id TEXT PK, kind TEXT, name TEXT, config TEXT, match_labels TEXT)
-- kind: webhook | email | dingtalk | wecom | feishu
alert_silences(id TEXT PK, matchers TEXT, comment TEXT, created_by TEXT, starts_at INTEGER, ends_at INTEGER)
maintenance(target_type TEXT, target_id TEXT, until_ms INTEGER, reason TEXT, PRIMARY KEY(target_type, target_id))
-- target_type: node | deployment
```
```go
func (s *Store) UpsertSilence(...) error // ends_at 为零或 <= now 返回 ErrSilenceExpiry
func (n *Notifier) Send(ctx context.Context, alert Alert) error
```

Webhook POST `{"status","labels","annotations","starts_at"}`。钉钉和企微 POST `{"msgtype":"text","text":{"content":"..."}}`。飞书 POST `{"msg_type":"text","content":{"text":"..."}}`。邮件用 `net/smtp`。HTTP 超时 10s。`match_labels` 为空匹配全部；非空时每个键都要等于告警标签。

从 `suppressed` 或新条件进入 `firing` 时发送。`firing` 持续不重复发送，除非距上次发送已满 4 小时。进入 `resolved` 时再发一次，`status` 为 `resolved`。

匹配到未到期静默，或 `maintenance.until_ms > now` 且告警标签 `node_id` / `deployment` 命中，则状态为 `suppressed`，不发送。

升级函数入口 `Upsert` deployment 维护，`until = now+1h`，`defer Clear`。API：`POST/DELETE /api/v1/nodes/{id}/maintenance`、`POST/DELETE /api/v1/deployments/{id}/maintenance`，会话 + CSRF。静默与渠道同样走会话 + CSRF。GET 渠道把 config 里的 `password` 以及 URL 的 query 换成 `******`。

- [ ] **Step 1: 写失败测试**
  - `TestSilenceRequiresExpiry`
  - `TestChannelSecretMasked`
  - `TestWebhookOnFire`：httptest 收到一条 firing。
  - `TestUpgradeMaintenanceSuppresses`：升级开始后条件成立，webhook 0 次；Clear 之后下一轮收到 1 次。defer 在升级返回错误时也会 Clear，用返回错误的升级路径断言维护行已删除。
  - `TestLabelRoute`：渠道 `match_labels` 为 `job=postgres`，`job=nginx` 的告警不打到该渠道。
  - `TestChannelUpdateKeepsPassword`：更新渠道时 password 为空，库里的口令不变；GET 仍是 `******`。
- [ ] **Step 2: 运行确认失败** `go test ./internal/alert/ ./internal/api/ ./internal/deployment/ -count=1 -run "TestSilenceRequiresExpiry|TestChannelSecretMasked|TestWebhookOnFire|TestUpgradeMaintenanceSuppresses|TestLabelRoute|TestChannelUpdateKeepsPassword"`
- [ ] **Step 3: 实现** 四种 HTTP 体、邮件、路由、升级钩子、掩码。
- [ ] **Step 4: 运行确认通过** 同上命令。
- [ ] **Step 5: 提交** `feat: 发送告警并支持静默与维护模式`

---

### Task 9: 告警页浅色原型

**Files:**
- Create: `docs/superpowers/design/pages/alerts.html`

一页里三块：正在告警的表（名称、状态、标签、开始时间）、静默表（匹配条件、到期时间、新建表单，到期时间为必填）、通知渠道表（类型、名称、掩码后的地址）。顶栏沿用现有浅色原型。维护模式不单独做页，放在服务器和实例的说明文字里即可，原型用一段静止文案表示。

- [ ] **Step 1: 写出静态页**，假数据含一条 firing、一条 suppressed、一条没有明文口令的渠道。
- [ ] **Step 2: 提交** `docs: 新增告警页浅色原型`

---

### Task 10: 告警页与内置看板

**Files:**
- Create: `web/src/pages/Alerts.tsx`
- Modify: `web/src/api/client.ts`、`web/src/App.tsx`、`web/src/components/AppLayout.tsx`、`web/src/pages/Dashboard.tsx`、服务器与实例页上的维护开关

告警页按原型的三块接 API。新建静默不填到期时间时按钮不可用。渠道表单不回填口令。保存时口令框留空，沿用 Task 8 的「空 password 保持原值」。

看板用分段控件：主机、JVM、Postgres、Redis、Nginx。后四个的查询固定为：

- JVM：`jvm_memory_used_bytes`、`process_cpu_usage`
- Postgres：`pg_up`、`pg_stat_activity_count`
- Redis：`redis_up`、`redis_memory_used_bytes`
- Nginx：`nginx_up`、`nginx_connections_active`

无序列时沿用主机看板的空状态。导航在「看板」后加「告警」。

- [ ] **Step 1: 实现页面与客户端方法**
- [ ] **Step 2: `npm run build`**
- [ ] **Step 3: 提交** `feat: 新增告警页与中间件看板`

---

### Task 11: 端到端

**Files:**
- Create: `test/e2e/metrics_alerts_test.go`

- [ ] **Step 1: 写测试**
  - 包带 `metrics.port`，节点进入 running 后，本机 httptest 的样本能用管理会话的 PromQL 查到。
  - 抓取端口没有监听时，部署仍是 running，主机指标查询仍有结果。
  - `POST /api/v1/remote_write` 无 Token 为 401；创建 `metrics.write` Token 后写入的样本能查到。
  - 把磁盘样本写成 90/100 后，下一轮评估出现 `disk_usage` firing。给该节点开维护，再跑一轮，状态变为 suppressed，测试 webhook 收到 0 次新 firing。
- [ ] **Step 2: `go test ./test/e2e/ -count=1 -run TestMetrics`**
- [ ] **Step 3: `go test ./...`、`go vet ./...`、`npm run build`。三架构 `CGO_ENABLED=0` 交叉编译 `./cmd/...`。**
- [ ] **Step 4: 提交** `feat: 新增业务指标与告警端到端测试`

`TestHealthWaitHTTPSuccess` 在机器忙时会因 10ms 探针预算超时。单独重跑 `go test ./...` 能过就不要改它。
