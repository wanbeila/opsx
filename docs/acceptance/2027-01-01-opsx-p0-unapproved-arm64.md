# OPSX 单机生产 P0 · Linux 验收记录

[需求规格](../superpowers/specs/2027-01-01-opsx-p0-readiness-design.md) · [实施计划](../superpowers/plans/2027-01-01-opsx-p0-readiness.md) · [空白模板](opsx-p0-linux.md) · [通用 Linux 清单](e2e-linux-checklist.md) · [历史隔离回归](2027-01-01-control-plane-readiness.md)

**当前进度为 0/15。本记录对应一次未批准候选版本的签收尝试，结论为暂缓。** 空白表复制后已核对 `passCount == 0 && releaseAllowed == false`。本机是 macOS，没有隔离 Linux 主机、systemd 或 Docker Compose 实机验收环境。失败、跳过、未执行或缺证据的必测行均阻止对应范围放行。进程内测试和本机回归不能代替交付包实机 15 行。

## 一、固定现场

| 记录项 | 本次填写 |
|---|---|
| 验收日期、执行人、复核人、站点代号 | 2027-01-01；执行人为本次 T12 签收记录；复核人未指定；站点代号未指定（非正式站点） |
| Git 提交、版本、构建来源、签名核验记录 | 提交 `658aaabbb7d8001e8789b7895a38cb5637ef3132`（短号 `658aaab`），分支 `fix/opsx-p0-readiness`。无批准候选版本号，无精确 `v[0-9]*` 标签。源码默认版本为 `0.1.0-dev`，本次未将其当作批准发布版本。未执行 `make release`，无签名核验记录 |
| Linux 发行版、CPU 架构、运行时版本、同机或分机 | 本机 `macOS 26.5.2 (25F84)`，`Darwin 25.5.0`，CPU `arm64`。Go `go1.26.7 darwin/arm64`，Node `v24.14.1`。无 Linux 发行版。无同机或分机 Linux 拓扑 |
| 交付归档 SHA-256、opsx 和 opsx-agent 各自 SHA-256 | 未生成批准候选归档，无交付摘要。本机仅为 Web E2E 构建了 darwin 二进制 `opsx 0.1.0-dev (658aaab, 2027-01-01T10:12:07Z)`，该构建不是签收候选包 |
| 合成业务 v1、v2、故障版的包摘要和镜像 ID | 未准备，未执行 |
| 节点数、目标数、采样与评估周期、时钟偏差 | 未在验收拓扑实测 |
| 主机角色、故障开始及结束 UTC、脱敏附件目录 | 无 C / Host A / Host B / 独立观察端。本机回归日志未纳入仓库 |
| 本机备份位置、保留策略、托管副本核验人 | 未执行 B1/B2 实机备份与托管核验 |

- [ ] 仅在可重置的测试环境执行。准备单控制面 C、可非 root sudo 的 Host A、仅经跳板机接入且无外网的 Host B、独立观察端。A 分阶段验证纯 SSH Compose、Agent Compose 和 Agent systemd，实例名和端口分开。管理网络故障不得切断业务测试路径。**未执行：本机无上述拓扑。**
- [ ] 解包后核对来源和摘要，确认启动的是被测二进制。按[通用清单](e2e-linux-checklist.md)第 0–5 节复用环境、权限、审批、审计和接入检查。使用同机模式另附资源限制实测。备份高可用扩展场景不计入本表。**未执行：无批准候选归档。**
- [ ] 固定测试应用的直连响应 `v1|p0-ok`，升级后为 `v2|p0-ok`，持久化标记来自测试卷或数据目录。另备就绪失败版本、可控回环指标端点及记录回执的测试 Webhook。指标端点每次抓取输出递增值并记录时间。**未执行。**
- [ ] 确认已备妥恢复网络和重启测试服务的方法。记录 UTC，脱敏附件按用例编号归档。不留密钥、口令、令牌、连接串和完整配置。**未执行实机故障窗口。本记录不含密钥、口令、令牌或连接串。**

## 二、执行记录

每行在最后一列填写结论、实测值、附件路径和复核人。所有子场景均符合才能填“通过”。失败时记录缺陷及复测编号，保留原始失败记录。对照中的数值均为预期值。

本机已跑通的自动化只作为辅助记录，不把任何一行改成“通过”。

### 稳态业务与故障隔离

先安装健康 v1 并确认无在途操作。每次只注入一种故障。执行 T01 后在独立观察端使用下列命令，`BUSINESS_URL` 直达测试应用，`OUTPUT` 每次指定新文件。在第 60 秒注入故障，第 240 秒恢复，采满 300 秒。恢复耗时另持续观察至 R2 结束。

```bash
python3 scripts/p0_probe.py --url "$BUSINESS_URL" --expect 'v1|p0-ok' --samples 300 --out "$OUTPUT"
```

用以下只读命令分别在故障前、中、后核对相应运行方式。多容器项目逐服务检查，保留应用启动时间和卷标记的前后记录。

```bash
systemctl show "$BUSINESS_UNIT" -p MainPID -p ExecMainStartTimestampMonotonic -p NRestarts -p PartOf -p BindsTo
docker inspect --format '{{.Id}} {{.Image}} {{.State.StartedAt}} {{.RestartCount}}' "$BUSINESS_CONTAINER"
```

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| I1 | 分别停 C 的 OPSX 服务、仅断 C 与 A 的管理链路。纯 SSH 和两种 Agent 运行方式逐一做 | 每轮 300/300 直连正确，超时、漏采、错版本和意外重启均为 0。进程或容器身份、启动时间、重启计数及数据标记不变。附探测序列和管理端失联证据 | 未执行。无独立观察端和健康 v1。辅助：`python3 -m unittest discover -s scripts -p 'test_p0_probe.py' -v` 在干净目录通过（2 tests, OK），只证明探测器单测，不是 300 秒实机序列 |
| I2 | C 健康时单独停 A 的 Agent，180 秒后拉起。两种 Agent 运行方式分别做 | 沿用 I1 业务判据。区分正常停止和意外失联的节点状态。停采时段无伪造样本，重启后有新样本且原业务未重启 | 未执行。无 Host A，无 180 秒停 Agent 窗口，无探测序列 |

### 应用安装、升级与回滚

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| L1 | 三种运行方式各做首装失败、成功首装、重复提交、升级 v2、手工回 v1。SSH 分别从商店和实例页升级。另测自有 8088、他人占用 8089、缺制品和快照失败 | 无重复实例。占用、缺件、快照失败时旧版未被覆盖。每次成功后实机版本、参数、探针、数据、任务、商店、节点详情、实例页一致。附摘要及三处台账 | 未执行。辅助：T02/T03 指定 Go 回归与 `instance-lifecycle.spec.ts` 在本机通过，不是三种运行方式实机台账 |
| L2 | 三种运行方式各从首个健康 v1 升级到进程已启动但不就绪的 v2，再试一次。分别测 `switch`、`restore_required`、`none` 和已越过回滚边界 | `switch` 两次都可恢复 v1，记录升级失败和旧版复验成功。其余策略按规格停止并提示后续动作，不自动动业务数据。附探针时间线、旧清单和任务结果 | 未执行。辅助：`TestSSHUpgradeRecoveryPolicy` 与既有 Agent 回滚回归在本机通过，无实机探针时间线 |
| L3 | 令回滚探针失败、在途断链、两节点部分失败。写库失败与迟到结果用同提交自动化注入复现。三种运行方式都要覆盖 | 不出现全量成功误报，逐节点可区分失败与待核实。商店、节点详情、实例页对 `unknown` 显示“待核实”。恢复管理后对照实机，无重复执行和旧事件覆盖。附任务 ID、事件顺序与重新核实结果 | 未执行。辅助：`TestUpgradeResultConsistency` 与页面“待核实”用例在本机通过；Linux root 套件中的 `TestSystemdDeployUpgradeRollback`、`TestComposeDeploy` 在本机 SKIP（requires Linux）。三种运行方式实机未覆盖 |

### 离线交付

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| O1 | B 无外网且镜像缓存为空。校验后执行导出包的 `install.sh` 两次、`upgrade.sh`、`rollback.sh`。用独立副本验证缺文件、错架构、坏内容和多余 tar | 无外部拉取。异常包在加载或切换前失败。回滚恢复原镜像 ID、受管配置、原清单及数据标记。附脚本退出码、摘要、网络和运行时记录 | 未执行。无无外网 Host B。辅助：`TestGeneratedScriptsOfflineLifecycle` 在本机用 Docker 替身通过，不是空缓存实机脚本记录 |
| O2 | 经跳板机仅推 v1 和人工安装。再向同一实例推 v2，中途断开、重推、先同步再安装并再次同步 | 仅推不执行 Docker。首次 `pushed`，中断不损坏 v1。推完尚未安装时 `current_version` 仍为 v1，`pending_version` 为 v2。商店、节点详情、实例页同时显示当前版本和待装版本。生效记录、镜像、所有必需服务和就绪一致才显示 v2。附前后状态及远端调用记录 | 未执行。无跳板机。辅助：`TestPushBundle*` 与三处台账页面用例在本机通过。`OPSX_TEST_POSTGRES` 未配置，`TestPostgresRoundTrip` SKIP，跳过不计通过 |

### 自动重连与监控恢复

重复利用 I1 的故障窗口。用 TSDB 原始时间戳或 `timestamp(指标名)` 配合抓取端递增序号核查，图表连线和查询步长不能证明已采样。

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| R1 | 已下发目标后断链 180 秒并恢复，共三轮。观察 Agent 本地 WAL、抓取日志和节点 ID，最后显式下发空目标集 | 每轮中间 120 秒内每个完整 30 秒区间均有主机和目标样本。无重复节点、采集循环或任务，空集后目标停止、主机继续。附原始样本和时间线 | 未执行。无三轮 180 秒实机断链。辅助：`TestMetricsReconnectTimeline`、`TestTaskOfflineCompletion` 在本机 e2e 通过，不是 180 秒原始样本 |
| R2 | 单 Agent、单目标，分别做短时断链及接近 30,000 样本的积压。以控制面就绪且网络已通为零点，再做一次已写入但 ACK 丢失的测试 | 60 秒内原身份在线，90 秒内新样本可查，5 分钟内可回放积压清零。大积压时实时流先恢复。主机和目标标签、原时间及值一致，重试无冲突，新增段未误删。附各时间点与 ACK 证据 | 未执行。无 60/90 秒实机时延和 30,000 样本积压。辅助：T06 ACK 丢失与补传单测在本机通过，标明为模拟 |
| R3 | 候选提交运行 T06 边界测试。注入跨 2 小时、24 小时和跨段同分钟样本，缩小字节上限触发淘汰，检查旧 WAL 及超窗处理 | 默认 512 MiB 或 24 小时先到淘汰。超过 2 小时每序列每分钟取末值，补传限速 1,000 样本/秒。丢弃可查，剩余数据可写。附测试参数与报告，标明模拟和实测范围 | 未执行完整签收。辅助模拟：在 `658aaab` 干净目录运行 T06 指定的 Backfill、WALRetentionBoundary、TSDBBackfillRetry 用例并通过；`DefaultWALMaxBytes == 512 << 20`，`DefaultWALMaxDuration == 24h`，`DefaultBackfillRate == 1000`。范围为单测模拟，无候选包实机 WAL。同提交 metrics/tsdb race 套件两次失败，原因是 `TestHostCollectorUnits` 读到 `cpu_usage_idle` 略大于 100，不是 T06 边界断言失败 |

### 监控与告警

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| M1 | 排除首个 CPU 采样后，同一 60 秒窗口比对 CPU 忙碌率、内存和挂载点使用率。两目标输出相同指标名和不同递增值 | 取 `100 - avg(cpu_usage_idle)`、`100 × (1 - available/total)`、`100 × used/total`，与同口径系统计数差 ≤ 5 个百分点。目标、部署、版本和节点标签不串。附系统原值和查询结果 | 未执行。无同一 60 秒窗口系统对照。本机非 Linux，磁盘采集单测会跳过 Linux 分支。`TestHostCollectorUnits` 在本机 5 次中失败 2 次，实测 `cpu_usage_idle` 为 `100.00000005291605` 或 `100.00000005820766` |
| M2 | 依次模拟超时、503、解析错误、恢复、维护期和离线。再补传旧失败点。固定时钟测连续失败 59 秒和 60 秒 | 失败产生 `opsx_scrape_up=0` 且主机有新样本。59 秒不触发，60 秒满足后触发一次，新鲜 1 才恢复。无数据、历史失败不误报，维护期静默。另核对磁盘 >85% 和节点离线规则。附评估记录 | 未执行实机。辅助：抓取与评估单测在本机通过；`TestMetricsDiskMaintenance` 通过；`TestMetricsScrape`、`TestMetricsScrapeDownKeepsHost` SKIP（package scrape reaches running only as root on linux）。跳过不计通过 |
| M3 | 两个测试渠道，A 成功，B 先 503 再成功。分别测持续失败、无匹配渠道、恢复重试、重启及静默 | 同轮 A 收到一次、B 尝试两次且只成功一次。失败间隔 30、60 秒，最多三次。无成功回执不记送达，恢复只发给收到故障的渠道。附事件 ID、时间、状态码和脱敏记录 | 未执行实机双渠道接收时间核对。辅助：`go test -race -count=1 ./internal/alert ./internal/store` 在本机通过，仅为进程内/假时钟范围 |

### 控制面本地恢复

只用合成站点。遵循[生产指南](../operations/production-deployment-guide.md)的主密钥托管与备份流程。三个目录必须互相独立，演练与正常恢复目标均为空。测试环境禁止将恢复目标指向在线数据目录。

| 编号 | 操作 | 通过条件和证据 | 结果与附件 |
|---|---|---|---|
| B1 | 上传已知制品，写部署和审计记录。分别做在线 Web 和 CLI 备份。保留上一份副本，再用独立副本模拟缺制品、坏包、关闭失败与同名冲突 | 成功包的清单、制品长度及摘要一致，无主密钥和实例归档。未完成包不可见，坏包恢复失败且不改原目录。上一份仍完好。附摘要、退出码、保留策略和失败记录 | 未执行实机。辅助：`TestBackupPublishesOnlyCompleteArchives`、`TestBackupListDuringWrite` 及 backup/restore/drill 回归在本机通过，无托管副本核验和保留策略现场记录 |
| B2 | 备份后新增标记和一次可计数操作。先 `restore --drill` 核对原库审计。停原控制面，普通恢复到另一个空目录，使用 `key-import` 导入新路径，隔离核实后用原管理地址启动 | 演练目录不可启动。错误口令或密钥不可接管。正确密钥下原 CA 验证 `/readyz`，节点原证书回连，备份后标记消失，操作未重发。制品下载 SHA-256 一致，审计非空且 `POST /api/v1/audit/verify` 返回 `valid=true`，实机业务持续可用，新指标可查 | 未执行隔离主机实机接管。辅助：本机 `go test -tags=e2e -count=1 -v ./test/e2e -run '^TestRestorePreservesCAAndNodes$'` PASS（约 3s）。该进程内测试不代替交付包实机 B2，也未记录停服到管理恢复的现场时间 |

记录 B2 的备份时间、归档大小、可恢复最新时间点、历史指标缺口、从停服到管理恢复的时间和原目录留存位置。核对快照后变更与实机版本再开放新任务。证据只记录密钥托管核验结果。**以上 B2 现场项均未记录。**

## 三、本机已执行命令

独立干净目录：`git worktree` 检出 `658aaab`，工作树无未提交改动。`OPSX_TEST_POSTGRES` 未设置。

| 命令 | 结果 |
|---|---|
| 空白记录核对 | `passCount == 0 && releaseAllowed == false` |
| `make test` | 通过（vet、`go test ./...`、`npx tsc --noEmit`）。`./test/e2e` 无 `e2e` tag，未纳入该命令 |
| `npm --prefix web run test:e2e` | 52 passed |
| `python3 -m unittest discover -s scripts -p 'test_p0_probe.py' -v` | OK |
| T02–T11 计划列出的 Go 回归（除下列失败/跳过） | 通过，且抽查 `-v` 确认指定用例已执行 |
| `go test -race -count=1 ./internal/agent/metrics ./internal/tsdb` | 失败两次：`TestHostCollectorUnits` / `cpu_usage_idle` 略大于 100 |
| `go test -count=1 ./internal/store -run TestPostgresRoundTrip -v` | SKIP：`OPSX_TEST_POSTGRES is empty`。跳过不计通过 |
| T07 e2e：`TestMetricsReconnectTimeline`、`TestTaskOfflineCompletion` | PASS |
| T08 e2e：`TestMetricsScrape`、`TestMetricsScrapeDownKeepsHost`、`TestMetricsDiskMaintenance` | `TestMetricsDiskMaintenance` PASS；另两例 SKIP |
| T11 e2e：`TestRestorePreservesCAAndNodes` | PASS |
| T12 规定的 Linux root e2e 套件（systemd、compose、离线任务、重连时间线、恢复） | 本机 macOS 非 root：systemd/compose SKIP；其余三例 PASS。这不是 Linux root 专用机结果 |
| `make release VERSION="$VERSION"` 与 `(cd bin && sha256sum -c SHA256SUMS)` | 未执行。无批准候选版本，不编造发布版本 |
| 验收表 15 行实机重跑 | 未执行 |

## 四、放行结论

- 通过数为 0 / 15，失败 0，未执行 15，缺证据 15。
- 已验证的版本、架构、规模、拓扑和运行方式为：无。仅在 macOS arm64 开发机对提交 `658aaab` 做了源码回归，没有批准版本、Linux 交付归档或验收拓扑。
- 未覆盖范围、剩余风险、失败关联任务与复测记录为：I1/I2、L1–L3、O1/O2、R1–R3、M1–M3、B1/B2 的实机证据全部缺失。PostgreSQL 往返未跑。Linux root systemd/Compose 与 root scrape e2e 在本机跳过。`TestHostCollectorUnits` 在本机出现 CPU 百分比略超 100 的失败，需在后续修复任务复测。无批准候选版本，未做归档摘要和签名核验。
- 执行人、复核人、发布日期或暂缓原因填写于：2027-01-01 暂缓。原因：无批准候选版本；无隔离 Linux 实机；15 行均未执行且缺证据；必测 PostgreSQL 与 Linux root 套件未在规定环境执行；本机采集单位测试失败未关闭。签收不执行上线。

**默认暂缓。** 15 行全部通过且可追溯，才可建议在本次实测范围内放行。若修改构建、版本或归档，重新建立对应记录。未验证异地容灾、双机切换和业务数据恢复，不能从本表推导这些能力。
