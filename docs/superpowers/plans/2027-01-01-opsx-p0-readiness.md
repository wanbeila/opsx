# OPSX 单机生产 P0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用同一份交付包证明业务可独立运行、应用可可靠交付、监控可恢复、控制面可在本地重建。

**Architecture:** 沿用现有的部署执行器、任务台账、Agent、SQLite 与 TSDB。把候选版本与已验证版本分开，采集循环与连接会话分开。通过独立业务探测、现场版本证据、原始指标和本地恢复演练验收。

**Tech Stack:** Go 1.26.7、Bash、Python 3 标准库、React、Playwright、Linux systemd、Docker Compose。

**Spec:** [单机生产 P0 规格](../specs/2027-01-01-opsx-p0-readiness-design.md) · [Linux 验收表](../../acceptance/opsx-p0-linux.md)

## Global Constraints

- 单控制面、内嵌 SQLite、本地 TSDB。异地备份、双机切换、外置 PostgreSQL 灾备、业务数据库及业务卷备份均不在本轮范围。
- 业务流量直达业务端口或独立网关。保留现有权限、审批、变更窗口、节点锁、审计和凭据脱敏。
- 故障注入只用隔离 Linux 主机与合成数据。证据不含密钥、口令、令牌、连接串或未脱敏配置。
- 稳态业务和正在变更的业务分开验收。管理链路中断不能触发业务停止、重启、卸载或未经核实的重复执行。
- 发布只认同一固定提交、版本、架构和归档 SHA-256 的结果。失败、跳过、未执行或缺证据的必测项均阻止对应范围放行。

## Review Focus

1. I1/I2 探针中途停采或跟随管理端一起退出，统计不能仍然通过。
2. L2/L3 第一次升级失败又重试，最后一个健康版本仍须可恢复。
3. O2 已推 v2 而 v1 仍运行，状态同步不能将 v2 误报为生效。
4. R2/M2 应答丢失、跨段同分钟数据和陈旧故障样本不能引起重复写入或实时误报。
5. B1/B2 不完整归档、错误密钥或恢复到旧快照不能导致误接管或重发任务。

---

## 执行顺序和文件分工

本计划已确认。实施基线为 `e88c9ec` 加上当前工作区全部本地改动，包括未提交的 `0047` 和备份制品校验，见[隔离记录](../../acceptance/2027-01-01-control-plane-readiness.md)。先核对 `git status --short`，保留这些改动。试点阈值按规格第 5 节现稿执行。每次提交前对本任务新增文件执行 `git add -- <新增文件>`，对已有文件按路径暂存本任务改动，核对 `git diff --cached` 仅含本任务的改动。若迁移序号已被使用，按仓库顺序顺延。测试命令从仓库根目录运行，须看到指定用例执行，跳过或零匹配不能算通过。

| 顺序 | 独立交付内容 | 主要文件与责任 | 合并条件 |
|---|---|---|---|
| T01 | 稳态业务探测和基线 | `scripts/p0_probe.py` 只观测业务，不操作服务 | 首先跑 I1/I2，失败时先隔离对业务的影响 |
| T02 → T03，T04 → T05 | 交付 | `internal/sshdeploy/compose.go` 远端执行，`internal/deliver/bundle.go` 离线脚本，`internal/api/deployments.go` 汇总结果 | T02、T04 可并行。T05 等 T03 和 T04 完成，串行处理共用接口和页面 |
| T06 → T07 → T08 → T09 | 监控 | `internal/agent/metrics/` 持久化与采样，`internal/agent/run.go` 会话，`internal/alert/` 评估和通知 | R1–R3 先验证时间和身份，M1–M3 再验证判断和回执 |
| T10 → T11 | 本地恢复 | `internal/backup/backup.go` 发布归档，`test/e2e/restore_test.go` 串联恢复 | 可与交付和监控并行，复用 T01 的业务观察 |
| T12 | 候选包与签收 | `docs/acceptance/opsx-p0-linux.md` 为每个候选包复制一份记录 | 汇合前面三组，按交付架构复测 |

每个任务先复现、再修复、独立复核。现有行为已满足时保留回归测试和反例证据即可。若新增用例意外通过，先验证负对照能失败。单测可用假时钟和临时目录，实机步骤另记录。

### T01 · 独立业务探测（P0-04 · I1、I2）

**文件** 新建 `scripts/p0_probe.py`、`scripts/test_p0_probe.py`。核对 `internal/deploy/builder.go`、`internal/agent/task/compose.go`、`internal/sshdeploy/compose.go` 的启动方式，仅在复现耦合时改对应生成器。

**接口** 输入 `--url`、`--expect`、`--samples 300`、`--out`，输出逐秒 JSONL，字段为 `seq,utc,status,elapsed_ms,matched,error`。完整且全部成功退出 0，其余非零。业务固定响应体为 `v1|p0-ok`。

- [ ] 用本地测试 HTTP 服务写 `test_probe_requires_all_samples`，断言 `(count, errors, exit_code) == (300, 0, 0)`。插入一次 503、错版本、超时或漏一秒时分别断言 `exit_code != 0`。
- [ ] 运行 `python3 -m unittest discover -s scripts -p 'test_p0_probe.py' -v`，预期缺探测器。
- [ ] 实现 `main(argv: list[str]) -> int`，以单调时钟每秒发一次，超时 800 毫秒，禁用重定向。仅存匹配结果，无响应正文。漏采不得用密集补请求掩盖。
- [ ] 重跑上述命令，预期 `OK`。用已部署的合成应用跑 I1/I2 基线，记录进程或容器身份及独立探测结果。稳定性不通过时保留失败证据，复测受影响模板。
- [ ] 单独提交 `git commit -m "test: verify business availability independently of opsx"`。

### T02 · SSH 变更前保护最近健康版（P0-01 · L1、L2）

**文件** 修改 `internal/sshdeploy/compose.go`、`internal/api/deploy.go`。测试 `internal/sshdeploy/driver_test.go`、`internal/api/deploy_test.go`。

**接口** 复用 `(*Client).DeployCompose(ctx context.Context, in DeployInput) error`。在 `internal/sshdeploy/compose.go` 提供 `(*Client).SnapshotHealthy(ctx context.Context, instanceDir string) error`，供原地升级路径在第一次覆盖前调用。

- [ ] 写 `TestSSHDeployComposeSnapshotFailure`、`TestSSHUpgradePortOwnership`。快照失败时断言 `writesToActive == 0 && upCalls == 0`。复用本实例 8088 可通过，另一个实例占用新增 8089 时必须拒绝。重复提交不得创建第二个实例。
- [ ] 跑 `go test -count=1 ./internal/sshdeploy ./internal/api -run 'TestSSH(DeployComposeSnapshotFailure|UpgradePortOwnership)'`，预期复现快照失败仍覆盖或端口检查被跳过。
- [ ] 在 `internal/api/deploy.go` 调整 `filterInPlacePreflight`，仅放行确认归本实例的端口。在 `compose.go` 分开首装与更新，先校验制品和旧版可恢复性，暂存 Compose、环境、受管配置、镜像 ID 与探针。完整后再替换恢复点，禁止用失败候选覆盖它。保留原权限和卷。
- [ ] 重跑上述命令并执行 `go test -count=1 ./internal/sshdeploy ./internal/api -run 'Test(SSHDeployCompose|DeployOnSSH)'`，预期全部 PASS。
- [ ] 单独提交 `git commit -m "fix: preserve the last healthy ssh release before update"`。

### T03 · 版本切换、回滚验证与结果一致（P0-01 · L1–L3）

**文件** 修改 `internal/sshdeploy/compose.go`、`internal/api/deploy.go`、`internal/api/deployments.go`、`internal/api/openapi.go`、`internal/deployment/service.go`、`internal/store/deployments.go`、`web/src/api/client.ts`、`web/src/pages/{Packages,NodeDetail,Instances}.tsx`。测试 `internal/api/deploy_test.go`、`internal/deployment/service_test.go`、`web/e2e/instance-lifecycle.spec.ts`。覆盖 Agent systemd、Agent Compose 和 SSH Compose。

**接口** 使用 T02 的 `SnapshotHealthy`。在 `internal/sshdeploy/compose.go` 增加 `(*Client).RollbackAndVerify(ctx context.Context, instanceDir string, health *HealthCheck) error`。保留 `(*Service).Upgrade(ctx context.Context, depID, newPackageID string) error` 和 `(*Service).Rollback(ctx context.Context, depID string) error`。分节点结果使用 `status` 和 `error`，待核实的操作结果为 `unknown`，不覆写最后确认版本。OpenAPI 的节点状态列入 `unknown`。商店、节点详情、实例页把升级回滚相关的 `unknown` 显示为“待核实”。

- [ ] 先跑现有 Agent 回归 `go test -count=1 ./internal/deployment -run 'Test(UpgradeFailureAutoRollback|UpgradeRestoreRequiredStops|UpgradeComposeAutoRollback|UpgradeRollbackFailureMarksFailed|RollbackSuccess)'`。已满足 L2 的路径保留这些用例和反例证据。再写 `TestSSHUpgradeRecoveryPolicy`、`TestUpgradeResultConsistency`。从真实首装开始，不预填 previous。断言 `switch => v1 + rolled_back + upgradeErr != nil`，`restore_required / boundary / none => rollbackCalls == 0`。再测首次安装失败、连续两次坏升级、回滚探针失败、写库失败、断链迟到与两节点部分成功。页面断言 `unknown` 显示“待核实”，部分失败不显示全部成功。
- [ ] 跑 `go test -count=1 ./internal/api ./internal/deployment -run 'Test(SSHUpgradeRecoveryPolicy|UpgradeResultConsistency)'`，预期复现 SSH 旧版不可恢复或误报成功。Agent 回归若失败，一并纳入本任务修复。
- [ ] SSH 的商店原地升级和实例升级共用包策略，失败处理沿用 Agent 规则。SSH 回滚后用旧版探针和运行身份验证，缺探针时核对运行时与声明的健康状态。Agent 路径继续在回滚任务里做 `health.wait`。结果写入检查节点及任务关联，拒绝过期结果，记录原始错误和回滚错误。只有全部节点验证并持久化成功才能返回整体 `rolled_back`。同步改 `openapi.go` 和三处台账。
- [ ] 重跑上述命令、`go test -count=1 ./internal/deployment ./internal/api ./internal/store -run 'Test(Upgrade|SSHDeploymentLifecycle|Lifecycle|Rollback)'` 和 `npm --prefix web run test:e2e -- instance-lifecycle.spec.ts`，预期通过。执行 L1–L3，三种运行方式都要有记录。
- [ ] 单独提交 `git commit -m "fix: report verified release and rollback outcomes per node"`。

### T04 · 无外网交付脚本（P0-02 · O1）

**文件** 修改 `internal/deliver/bundle.go`，测试 `internal/deliver/deliver_test.go`。

**接口** 复用 `BuildDeliveryDir(ctx context.Context, opts BundleOptions, dir string) (BundleSummary, error)`。脚本在实例持久目录写 `.opsx/active.json`，字段 `instance,package_id,version,manifest_sha256,images`，其中 `images` 按服务名记录镜像 ID。该文件在受校验候选目录之外，由 T05 读取。

- [ ] 写 `TestGeneratedScriptsOfflineLifecycle`。用临时目录和记录调用的 Docker 替身执行实际脚本，断言 `pullCalls == 0`，坏包、缺文件、错架构或额外 tar 时 `loadCalls == 0 && upCalls == 0`。模拟 v2 失败后 `active.version == "v1"`，回滚后旧配置、镜像、清单摘要和卷标记不变。
- [ ] 跑 `go test -count=1 ./internal/deliver -run TestGeneratedScriptsOfflineLifecycle`，预期复现按通配符加载或过早更新生效记录。
- [ ] 在 `renderInstallScript`、`renderUpgradeScript`、`renderRollbackScript` 生成的脚本中仅加载清单内镜像。按实例固定 Compose 项目名和数据挂载，候选与旧版分目录，按 L2 执行策略，健康验证后才原子更新生效记录。保留原脚本入口与幂等行为。
- [ ] 跑 `go test -count=1 ./internal/deliver -run 'Test(BuildDeliveryBundle|GeneratedScripts)'`，预期 PASS。另在无外网空镜像缓存的 Host B 执行 O1。
- [ ] 单独提交 `git commit -m "fix: activate verified offline bundles without replacing rollback material"`。

### T05 · 仅推包和实机版本核对（P0-02 · O2）

**文件** 修改 `internal/deliver/push.go`、`internal/api/deliver.go`、`internal/api/deployments.go`、`internal/api/openapi.go`、`internal/sshdeploy/compose.go`、`internal/store/deployments.go`、`web/src/api/client.ts`、`web/src/pages/{Packages,NodeDetail,Instances}.tsx`。测试 `internal/deliver/deliver_test.go`、`internal/api/deliver_test.go`、`internal/store/postgres_test.go`、`web/e2e/instance-lifecycle.spec.ts`。

**接口** 读取 T04 的 `.opsx/active.json`。在 `internal/sshdeploy/compose.go` 增加 `type ActiveRelease struct { Instance, PackageID, Version, ManifestSHA256 string; Images map[string]string }` 与 `(*Client).ReadActiveRelease(ctx context.Context, instanceDir string) (ActiveRelease, error)`。新增 `internal/store/migrations/0048_pending_delivery.sql` 保存按部署和节点关联的候选记录，API 与 OpenAPI 增量返回 `pending_version`。

- [ ] 写 `TestPushBundleInterruptedUpdate` 和 `TestPushBundleDoesNotPromoteRunningV1`。传输中断时旧目录不变，`dockerCalls == 0`。推送成功后断言 `current_version == "v1" && pending_version == "v2"`。旧标记、镜像不符、只运行一个服务均不能晋升。商店、节点详情、实例页同时显示当前和待装版本。
- [ ] 跑 `go test -count=1 ./internal/deliver ./internal/api -run TestPushBundle`，预期复现覆盖旧目录或 v1 被判为 v2。
- [ ] `PushStagedBundleToHost` 分目录传输，完整后发布候选。保存候选包 ID、版本、清单摘要和受保护的参数引用，沿用权限与清理策略。`syncDeploymentStatusHandler` 核对生效记录、容器、镜像和就绪结果，按 T03 的逐节点规则提交并清空对应候选。旧格式证据不足时保留待核实。同步改 `openapi.go` 和三处台账。
- [ ] 重跑上述命令、`go test -count=1 ./internal/store` 和 `npm --prefix web run test:e2e -- instance-lifecycle.spec.ts`，预期通过。配置了隔离 `OPSX_TEST_POSTGRES` 时另跑 `go test -count=1 ./internal/store -run TestPostgresRoundTrip -v`。O2 手工复核三处台账。
- [ ] 单独提交 `git commit -m "fix: distinguish pending bundles from running releases"`。

### T06 · WAL 身份、容量与可靠补传（P0-05 · R2、R3）

**文件** 修改 `internal/agent/metrics/{model,wal,wal_reader,pusher}.go`。测试 `internal/agent/metrics/{wal,wal_reader,backfill,pusher}_test.go`、`internal/tsdb/backfill_test.go`。

**接口** 为 `metrics.Batch` 和 `walRecord` 增加 `Target string`，JSON 字段为 `target`，空值省略。复用 `(*WAL).Write(b Batch) error`、`(*Pusher).Backfill(ctx context.Context) error` 及 `MetricsBatch.Target`。补传流带 gRPC 元数据 `opsx-backfill=1`，供 T08 区分实时与回放。

- [ ] 写 `TestBackfillKeepsTargetAcrossSegments`、`TestBackfillAckLoss`、`TestWALRetentionBoundary`、`TestTSDBBackfillRetry`。同序列在 3 小时前同一分钟跨两段写入 11、12，期望 `values == [12]`。另一目标保留独立值。丢 ACK 时旧段保留，重试后同一时间点仅一个值，同时写入的新段仍在。覆盖旧格式、24 小时边界和缩小的字节上限。
- [ ] 跑 `go test -count=1 ./internal/agent/metrics ./internal/tsdb -run 'Test(Backfill|WALRetentionBoundary|TSDBBackfillRetry)'`，预期复现目标丢失或同分钟冲突。
- [ ] 在 `wal.go` 封存待读段并隔离新写入。`wal_reader.go` 按序列跨行及跨段归并，按原始时间取末值。旧行优先从一致的目标标签恢复身份。`pusher.go` 分批限速、传递目标，仅在 ACK 后清理已封存段。淘汰、超窗和写失败记录时间、原因与数量。
- [ ] 重跑上述命令和 `go test -race -count=1 ./internal/agent/metrics ./internal/tsdb`，预期 PASS。核对 `DefaultWALMaxBytes == 512 << 20`、`DefaultBackfillRate == 1000` 和无并发清理丢样。
- [ ] 单独提交 `git commit -m "fix: preserve metric identity and sealed batches during replay"`。

### T07 · Agent 断开后保持采集（P0-05 · R1、R2）

**文件** 修改 `internal/agent/run.go`、`internal/agent/metrics/{pusher,scrape}.go`。测试 `internal/agent/run_test.go`、`internal/agent/metrics/pusher_test.go`、`test/e2e/metrics_test.go`。

**接口** 复用 T06 的 `Batch.Target`、`(*Scraper).Replace(targets []*agentv1.ScrapeTarget)`。在 `pusher.go` 增加 `(*Pusher).Attach(ctx context.Context, client agentv1.ControlServiceClient) (detach func())`，解除时仅影响本次会话。

- [ ] 写 `TestRunCollectsWhileDisconnected`、`TestPusherStaleDetach`、`TestMetricsReconnectTimeline`。断链中段断言 `hostCount > 0 && targetCount > 0`。三次重连后 `nodeCount == 1`，旧连接清理不能摘掉新连接，空目标集生效后仅主机继续采样。
- [ ] 跑 `go test -count=1 ./internal/agent ./internal/agent/metrics -run 'Test(RunCollectsWhileDisconnected|PusherStaleDetach)'`，预期断线中段无样本或缺少会话接口。
- [ ] 在 `internal/agent/run.go` 的 `Run` 初始化一套采集、抓取和 WAL，直到进程退出才停止。`runner.serve` 在 Hello 成功后挂接有取消和超时的发送端，离线、发送失败或会话退出时安全入 WAL。先让实时流可用，后台只运行一个回放。保留任务事件重放和目标显式清空语义。
- [ ] 运行 `go test -race -count=1 ./internal/agent ./internal/agent/metrics` 和 `go test -tags=e2e -count=1 -v ./test/e2e -run 'Test(MetricsReconnectTimeline|TaskOfflineCompletion)$'`，预期 PASS，原始样本覆盖中段，任务一次生效。按 R1、R2 另量真实时延。
- [ ] 单独提交 `git commit -m "fix: keep metric collection alive across agent sessions"`。

### T08 · 采集质量与告警判断（P0-03 · M1、M2）

**文件** 修改 `internal/agent/metrics/scrape.go`、`internal/server/{server,control}.go`、`internal/alert/eval.go`。测试 `internal/server/metrics_test.go`、 `internal/agent/metrics/{collector_linux,scrape}_test.go`、`internal/alert/eval_test.go`、`test/e2e/metrics_alerts_test.go`。

**接口** 在 `scrape.go` 新增 `scrapeOutcome(t *agentv1.ScrapeTarget, at time.Time, ok bool) Sample`，生成保留指标 `opsx_scrape_up`。在 `eval.go` 新增 `(*Evaluator).ObserveScrape(nodeID, target string, at time.Time, ok bool)`，在 `internal/server/server.go` 按 `OnSeriesDrop` 的方式注册该回调，仅对成功写入的实时流更新抓取状态。内置规则 ID 为 `scrape_failed`。

- [ ] 写 `TestScrapeOutcome`、`TestScrapeAlertFreshness`、`TestScrapeReplayDoesNotNotify`，扩展 `TestMetricsScrapeDownKeepsHost`。断言超时、503、解析失败各产生 0，成功产生 1，目标不能伪造保留指标。模拟持续失败，`fires(59s) == 0`、`fires(60s) == 1`，过期、离线、回放、静默和恢复分别验证。用 `TestHostCollectorUnits` 按固定 CPU 差分、内存与磁盘样本测单位和标签。
- [ ] 跑 `go test -count=1 ./internal/agent/metrics ./internal/server ./internal/alert -run 'Test(Scrape|HostCollector)'`，预期当前失败抓取没有结果序列。
- [ ] 在抓取调度层生成结果，沿用原目标标签和回环地址限制。`PushMetrics` 根据 T06 的回放标记和原时间过滤陈旧事件，回放仍入库。`Evaluator.RunOnce` 区分未知与恢复，连续失败达到 60 秒才触发，超过 45 秒无新值中断待触发计时，已有告警等新鲜成功值才发恢复。保留 `service_unhealthy`、`agent_offline` 与磁盘规则。
- [ ] 运行 `go test -race -count=1 ./internal/agent/metrics ./internal/server ./internal/alert` 和 `go test -tags=e2e -count=1 -v ./test/e2e -run 'TestMetrics(Scrape|ScrapeDownKeepsHost|DiskMaintenance)$'`，预期通过。按 M1 排除启动首个 CPU 样本。
- [ ] 单独提交 `git commit -m "fix: distinguish failed scrapes from missing or replayed data"`。

### T09 · 告警送达与重试（P0-03 · M3）

**文件** 修改 `internal/alert/{eval,notify}.go`、`internal/store/alert_notify.go`。新增 `internal/store/migrations/0049_alert_deliveries.sql`。测试 `internal/alert/{eval,notify}_test.go`、`internal/store/postgres_test.go`。

**接口** 保持 `(*Dispatcher).Notify(ctx context.Context, alert store.Alert) error` 兼容，新增 `(*Dispatcher).RetryDue(ctx context.Context, now time.Time) error`。事件由告警指纹、开始时间、故障或恢复、提醒轮次标识，回执按事件和渠道唯一。存尝试次数、下次时间、成功时间和脱敏错误，禁止复制渠道密钥。

- [ ] 写 `TestWebhookRetryByChannel`、`TestResolvedRetryAfterRestart`。两路分别返回 200 和 503→200，断言 `attempts == [1,2]`，持续失败 3 次后停止本轮。确保普通评估不会绕过重试计时。无匹配渠道、全部失败或维护期断言 `NotifiedAt.IsZero()`。恢复只通知收到过故障的渠道，重启后继续未完成的恢复重试。
- [ ] 跑 `go test -count=1 ./internal/alert -run 'Test(WebhookRetryByChannel|ResolvedRetryAfterRestart)'`，预期复现失败却已标送达。
- [ ] 在 `notify.go` 按渠道记录回执，Webhook 使用稳定事件 ID。无匹配渠道也须返回可识别的未送达结果。`eval.go` 首次成功后才写 `NotifiedAt`，部分失败由待发记录负责。每次评估处理到期项，重试间隔 30 秒、60 秒，再次核对静默和事件有效性。恢复后取消过时故障，保留 4 小时重复提醒，清理到期记录。
- [ ] 运行 `go test -race -count=1 ./internal/alert ./internal/store`，预期 PASS。按 M3 核对实际接收时间、重试和去重。共享迁移另跑仓库现有 PostgreSQL 兼容性测试。
- [ ] 单独提交 `git commit -m "fix: track notification success and retry per channel"`。

### T10 · 仅发布已完成的本地归档（P0-06 · B1）

**文件** 修改 `internal/backup/backup.go`，扩展 `internal/backup/backup_test.go`，新增 `internal/api/backup_test.go`。核对 `internal/api/backup.go` 列表和下载逻辑。

**接口** 保留 `backup.Create(opts BackupOptions) (string, error)`、`POST /api/v1/backup` 和 `GET /api/v1/backups`。在 `backup.go` 增加 `publishArchive(tempPath, finalPath string) error`，拒绝覆盖同名归档。

- [ ] 写 `TestBackupPublishesOnlyCompleteArchives` 和 `TestBackupListDuringWrite`，在写入中、关闭失败、已有同名文件和缺制品时断言 `visibleNewArchives == 0 && priorDigest == before`，正常完成后新增一份可校验归档。
- [ ] 跑 `go test -count=1 ./internal/backup ./internal/api -run 'TestBackup(PublishesOnlyCompleteArchives|ListDuringWrite)'`，预期复现写入中的最终文件可见。
- [ ] 输出目录内使用唯一临时路径，保留快照制品核验。检查 tar、gzip、文件关闭结果并复用 `verifyUpgradeArchive(archive string) error` 核验完整包，再用不覆盖已有文件的方式发布。失败仅清理本次临时文件。
- [ ] 运行 `go test -race -count=1 ./internal/backup ./internal/api -run 'Test(Backup|Restore|Drill)'`，预期 PASS，包含 `TestRestoreRejectsUnlistedSnapshotArtifact`。
- [ ] 单独提交 `git commit -m "fix: publish local backups only after archive verification"`。

### T11 · 由本地归档重新接管（P0-06 · B2）

**文件** 扩展 `test/e2e/restore_test.go`、`docs/operations/production-deployment-guide.md` 的本地演练步骤。复用 `test/e2e/{e2e,admin,install}_test.go` 和 `internal/backup/{restore,drill}.go`。

**接口** `runServerCLI(t *testing.T, out io.Writer, args ...string) error` 执行 CLI。T10 的 Web 备份返回 HTTP 201 和 `name`。保留 `backup.Drill(ctx context.Context, opts DrillOptions) error` 与 `backup.Restore(opts RestoreOptions) error`。

- [ ] 扩展 `TestRestorePreservesCAAndNodes`，加入在线制品、非空审计和备份后写入的标记。断言 `drillMarker && !canServeDrill`、`oldCA == newCA`、`oldNodeID == newNodeID`、`downloadSHA == originalSHA`、`valid && !postSnapshotMarker`。错误托管口令、错密钥、坏包都必须失败。
- [ ] 先跑 `go test -tags=e2e -count=1 -v ./test/e2e -run '^TestRestorePreservesCAAndNodes$'`，确认负对照能发现沿用旧密钥路径、错误快照或无效审计。原用例只覆盖停服备份与原密钥重连。
- [ ] 改为在线备份、独立目录演练并检查原库审计、停止原服务、普通恢复到第二个空目录、导入新路径、同地址启动。以原 CA 验证就绪、原证书回连和下载摘要。另按 B2 核对真实 Agent、新样本和快照后已执行操作，不自动重发。
- [ ] 重跑上述命令及 `go test -count=1 ./internal/backup ./internal/cli -run 'Test(Restore|Drill|Key)'`，预期通过。若任一负对照失败，阻止恢复验收并修复对应入口后复跑。
- [ ] 单独提交 `git commit -m "test: recover local control plane with separately held key"`。

### T12 · 同一候选包完成六项签收（P0-01 至 P0-06）

**文件** 从 `docs/acceptance/opsx-p0-linux.md` 复制本次记录至 `docs/acceptance/YYYY-MM-DD-opsx-p0-<version>-<arch>.md`，引用脱敏证据。构建使用 `Makefile` 和 `scripts/build-release.sh`。

**接口** 输入批准的版本、固定提交、架构和归档摘要。输出 15 个用例的结果和对应发布范围。任一必测行缺证据，结论为暂缓。

- [ ] 先用空白记录核对 `passCount == 0 && releaseAllowed == false`。在独立、干净的构建目录运行 `make test`、`npm --prefix web run test:e2e`、T01–T11 指定的回归测试，确认指定场景确有执行。迁移在配置了隔离 `OPSX_TEST_POSTGRES` 的 CI 重跑 `go test -count=1 ./internal/store -run TestPostgresRoundTrip -v`。
- [ ] 在带 systemd 和 Docker Compose 的专用可重置 Linux 测试机，以测试机 root 运行 `CGO_ENABLED=0 go test -tags=e2e -count=1 -v ./test/e2e -run 'Test(SystemdDeployUpgradeRollback|ComposeDeploy|TaskOfflineCompletion|MetricsReconnectTimeline|RestorePreservesCAAndNodes)$'`。逐项检查日志，非 root 仅跑权限失败分支，动态链接测试程序会使 Compose 用例跳过。这里的进程内测试不代替下一步交付包实测。
- [ ] 将 `VERSION` 设为批准的候选版本，在干净目录执行 `make release VERSION="$VERSION"` 和 `(cd bin && sha256sum -c SHA256SUMS)`，预期全部 OK。按现有交付流程核对来源及签名材料，固定同一架构的服务端和 Agent，受测应用包另记摘要。
- [ ] 按验收表在实机重跑全部 15 行。核对 `passCount == 15 && missingEvidence == 0`，失败时保留现场记录、关联修复任务。任何重新构建的归档使用新记录。实测同机或其他架构时单列证据。
- [ ] 单独提交脱敏结论 `git commit -m "docs: record opsx p0 candidate acceptance"`。由发布负责人据此决定范围，签收任务不执行上线。
