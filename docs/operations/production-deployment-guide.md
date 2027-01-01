# OPSX 生产部署与运维手册（SOP）

本文档面向现场实施与运维工程师，覆盖控制面安装、离线部署、TLS 证书与主密钥保管、多架构 Agent 分发、备份恢复演练及常见故障排查。

---

## 1. 环境与端口规划

| 项目 | 建议要求 |
|---|---|
| **控制面独占节点** | 4C8G，Linux（Ubuntu 22.04+ / Rocky 9 / openEuler / 麒麟 V10），磁盘 ≥ 50 GB（视制品库大小） |
| **同机模式（`--co-located`）** | 整机 ≥ 4C8G；`opsx.service` 自动限制 `CPUQuota=100%`、`MemoryMax=1536M` |
| **CPU 架构** | `linux/amd64`、`linux/arm64`、`linux/loong64` |

| 端口 | 方向 | 用途 |
|---|---|---|
| `443` / `8443`（`--listen`） | 运维浏览器 → 控制面 | Web 控制台与 REST API（HTTPS） |
| `9443`（可选 `--agent-listen`） | Agent → 控制面 | 独立 Agent mTLS 接入与制品下载（推荐公网/反代场景启用，隔离管理面） |
| `22`（或自定义） | 控制面 → 目标机 / 跳板机 | SSH 无 Agent 纳管、推包与安装 Agent |

---

## 2. 目录规划（标准布局）

| 路径 | 归属 | 说明 |
|---|---|---|
| `/opt/opsx/bin/opsx` | 控制面 | 控制面二进制 |
| `/opt/opsx/bin/opsx-agent` | Agent | Agent 二进制 |
| `/var/lib/opsx/server/` | 控制面 | `opsx.db`、`tsdb/`、`artifacts/`、`preload/`、`agent-binaries/` |
| `/etc/opsx/server/master.key` | 控制面 | 主密钥文件（权限 `0600`，**必须离线独立备份**） |
| `/etc/opsx/server/server.env` | 控制面 | 可选环境变量（`OPSX_META_DSN`、`OPSX_BIN_DIR` 等，权限 `0600`） |
| `/var/lib/opsx/agent/` | Agent | Agent 运行态目录（与控制面数据目录物理隔离） |
| `/etc/opsx/agent.yaml`、`/etc/opsx/policy.yaml`、`/etc/opsx/pki/` | Agent | Agent 配置、本地策略与节点证书 |

> **重要**：控制面与 Agent 卸载 `--purge-data` 具备同机保护逻辑，不会误删同机另一组件的目录；但仍建议生产环境严格遵守上述分目录规划。

---

## 3. 首次安装（在线 / 纯离线）

### 3.1 准备多架构二进制

将对应发布包解压后，把目标机可能用到的各架构 `opsx-agent` 放入控制面目录：

```bash
sudo install -d -m 0755 /var/lib/opsx/server/agent-binaries
sudo install -m 0755 opsx-agent-linux-amd64   /var/lib/opsx/server/agent-binaries/
sudo install -m 0755 opsx-agent-linux-arm64   /var/lib/opsx/server/agent-binaries/
sudo install -m 0755 opsx-agent-linux-loong64 /var/lib/opsx/server/agent-binaries/
```

（若通过离线应用商店包导出，运行 `sudo ./install-offline.sh` 会自动完成上述部署并将预载包放入 `/var/lib/opsx/server/preload/`。）

### 3.2 注册并启动 systemd 服务

```bash
sudo ./opsx install \
  --advertise 10.0.0.10:8443 \
  --listen 0.0.0.0:8443 \
  --data-dir /var/lib/opsx/server \
  --master-key-file /etc/opsx/server/master.key \
  --tls-cert /etc/opsx/server/web.crt \
  --tls-key /etc/opsx/server/web.key

sudo systemctl start opsx
sudo systemctl status opsx --no-pager
```

> 若前置有 Nginx/SLB 反向代理，请额外传入 `--trusted-proxies 10.0.0.0/24`（仅信任反代网段）并建议开启 `--agent-listen :9443` 让 Agent mTLS 直连独立端口。
> Web TLS 证书支持**热重载**：直接替换 `web.crt`/`web.key` 文件即可自动生效，无需重启控制面。

### 3.3 初始化与主密钥离线托管

1. 核对 SSH 主机身份、服务进程、数据目录及 HTTPS 就绪状态，在受控终端执行下方命令。systemd 日志只提示生成方法。再次签发或初始化前重启会使旧令牌失效。
2. 核对服务证书指纹后访问 `https://<advertise>/init`，设置管理员密码并开启 TOTP。已初始化的站点拒绝签发新令牌。
3. 使用服务实际的文件主密钥路径，选择未占用的输出文件，交互输入口令。把托管文件与口令分开离线保管。

```bash
sudo env -u OPSX_MASTER_KEY -u OPSX_META_DSN /opt/opsx/bin/opsx init-token --data-dir /var/lib/opsx/server
# 管理员初始化完成后
sudo env -u OPSX_MASTER_KEY /opt/opsx/bin/opsx key-export \
  --master-key-file /etc/opsx/server/master.key --output /root/opsx-master-key-custody.enc
```

在隔离环境使用 `opsx key-import --input ./opsx-master-key-custody.enc --master-key-file ./isolated/master.key` 验证托管口令。配合站点备份副本核对 CA 私钥可解密且与证书匹配。不要覆盖在线密钥。环境密钥站点沿用原托管流程。

---

## 4. 控制面升级 SOP

### 4.1 从 Mac 部署单机开发站点

本地需 Git、OpenSSH、Bash、Go（版本见 `go.mod`）、Node.js 20+、npm、make 和 shasum，能取得锁文件指定的依赖。目标机需 Linux amd64、arm64 或 loong64、systemd（含 `systemd-run` 和 `busctl`）、GNU coreutils、`/usr/bin/python3`（建议 3.10+，含 sqlite3 和 ssl）。使用 root 或可交互 sudo 的管理账号。先核对 SSH 主机指纹，沿用原有密钥和跳板配置。目标机无需下载软件包。

```bash
./scripts/deploy.sh opsx-test --check
./scripts/deploy.sh opsx-test
./scripts/deploy.sh user@host -p 2222 --listen 10.0.0.10:8443 --advertise 10.0.0.10:8443
./scripts/deploy.sh opsx-test --status
./scripts/deploy.sh opsx-test --status TASK_ID
```

- 首装默认监听并通告 `127.0.0.1:8443`。用 `ssh -L 127.0.0.1:18443:127.0.0.1:8443 opsx-test` 建立隧道，按 §3.3 签发令牌，浏览器打开 `https://127.0.0.1:18443/init`。远端 Agent 直连需要在首装时显式指定可达的 IPv4 监听地址和通告地址。脚本不开放防火墙。
- 更新保留已安装的 unit、环境文件、启用状态、证书和数据路径。只接管来源可确认且管理员已初始化的标准手工开发站点，需独立核实原 CA 指纹。额外启动参数、环境密钥、外置库、主备、正式渠道或无法确定的状态会中止。手工变更程序会使渠道记录失配。
- `--check` 只读，展示目标主机、站点、当前版本和 Git 顺序。正式执行取启动时的本地 HEAD，忽略工作区改动，不执行 pull。构建后再校验架构、传输摘要、主密钥和 Agent 兼容性。已知回退或不兼容会中止，未知来源顺序和未知节点版本须另行核实。同一制品且服务健康时 PID 不变。
- 先安排维护窗口、暂停写操作。通过控制台或 `GET /api/v1/ssh-tunnels` 核对反向隧道、绑定端口、转发目标、跳板路径、主机指纹和凭据来源。缺少重建手段时取消。程序不会保存凭据或重建隧道。此处的反向隧道与浏览器访问所用的 SSH 本地转发相互独立。
- 确认后由独立 systemd 单元持锁执行。升级会在隔离副本演练迁移，核对备份清单和快照中的制品，设置启动保护后短暂停服，原子替换程序。验收要求相同 PID 间隔至少 5 秒两次通过证书、HTTPS、站点和数据库版本检查。任务启动后断线可用 `--status` 查询，无需重新部署。
- `/var/lib/opsx/maintenance/<任务号>/` 保存受限的任务记录、旧程序和升级备份。归档包含 SQLite 快照、时序和制品。配置、主密钥、实例备份与业务数据库另行保管。各目录的采集时间不同，恢复可能丢失快照后的变更。按空间和保留策略管理历史副本，保留渠道记录、最新任务和未结案任务的全部材料。

### 4.2 中断与恢复

```bash
./scripts/deploy.sh opsx-test --status TASK_ID
./scripts/deploy.sh opsx-test --reconcile TASK_ID
./scripts/deploy.sh opsx-test --repair TASK_ID
```

三条命令按现场情况分别使用。先核对任务阶段、执行单元、保护标记、运行进程与磁盘摘要。执行单元仍活动时等待原任务结束。若显示 `nodes_pending`，控制面已就绪，按原端口重建依赖隧道并核对节点回连，再用 `--reconcile` 复核结案。该命令不启动服务，也不更换程序。

备份失败会保留运行中的旧服务。仅当原执行者在写入替换意图前能复核原始状态时，才会尝试重启旧程序。替换后数据库可能已经迁移，禁止盲目换回旧程序。确认是程序切换故障、现场身份和故障程序与记录相符时，使用包含故障提交的后续修复提交执行 `--repair`。同一任务保留原备份和新尝试的副本。缺库、保护不完整、首装残留或无法证明现场状态时，保全现场，转人工核查。不得直接删除 `/etc/opsx/maintenance.block`、伪造渠道记录或用通用恢复命令绕过授权。

### 4.3 正式站点

SSH 开发构建不用于正式站点。正式交付继续依照已批准的版本、制品来源和变更窗口执行人工升级。先按 §5.1 备份并校验，保存旧程序、配置和托管材料，停服后原子替换已验证的同架构程序。启动后核对进程、HTTPS 就绪状态、站点 CA、数据目录、审计链及节点回连。当前没有后台升级、签名在线渠道或升级备份一键恢复。

**外置 PostgreSQL 升级到 0047**　先停派任务、排空在途任务，保存一致性备份并停止旧版写入。先启动一台新版控制面执行迁移。入网令牌时间、制品时间及大小、节点时钟偏差、吊销时间改用 64 位整数，节点事实历史和采集目标增加排序列。请为锁表和可能的表重写预留时间与空间。旧数据未记录原插入顺序，同一毫秒的历史记录和已有采集目标的相对顺序可能变化。SQLite 只登记迁移版本。升级后在测试节点核对令牌签发、入网、在线状态和制品上传下载，确认成功后再启动同版本备机。回退使用升级前的整组备份。

**主备切换验收**　两端使用同一外置 PostgreSQL、匹配的主密钥和独立的数据目录。每端保留各自的 `ha-instance-id`，不要直接复制或共享整个数据目录。两端均启用 `--standby`，以管理端口的 `/readyz` 确认仅一台就绪。`/health` 只表示进程存活。备机管理端口和专用 Agent 端口均拒绝入网及建立 Agent 会话。为 Agent 配置可切换的入口或在 `agent.yaml` 的 `servers` 列出两端地址。在隔离环境停掉主机服务，核对备机就绪、Agent 重连和任务状态。外置库不复制本地文件，需另外验证切换后能够下载原有制品并读取备份。

---

## 5. 备份与灾备恢复 SOP

### 5.1 常规备份（内嵌 SQLite 模式）

- 控制面支持在 Web「系统设置 → 控制面备份」手动触发。每日备份可使用外部定时任务执行下方命令，监控退出状态并将归档另存到异机。实例备份计划不调度控制面备份。
- 归档包含一致性 SQLite 快照（`VACUUM INTO`）、`tsdb/`、`artifacts/` 以及带每文件 SHA-256 的 `manifest.json`（**不含 `master.key` 和实例归档**）。生成归档前会逐项核对快照登记的制品文件、长度和摘要。缺少制品或内容不符会导致备份失败。保留上一份可用副本，按报错摘要核对并补齐原始制品后重试，勿删除数据库记录来消除报错。
- **外置 PostgreSQL 模式（`OPSX_META_DSN`）**：请使用 `pg_dump` 备份元数据数据库，另存 `/var/lib/opsx/server/artifacts/` 和实例归档，按 §3.3 独立托管主密钥。


```bash
sudo /opt/opsx/bin/opsx backup --data-dir /var/lib/opsx/server --output-dir /var/lib/opsx/server/backups
```

### 5.2 常规备份演练与恢复

下例仅用于普通 SQLite 备份。替换示例文件名和审批 ID。先核对归档来源、完整摘要、站点、匹配的主密钥和维护窗口。三个目录必须互相独立：正在使用的数据目录、演练空目录、正常恢复空目录。本轮采用保留旧目录、验证新目录、再决定切换的方式。旧控制面与恢复实例不能同时管理同一节点。失败时停止操作并核对现场。

先做离线演练。`restore --drill` 只写入独立空目录并在原库记录审计，禁止删除 `drill-mode` 标记后从演练目录启动。演练成功后，原库审计链应仍可校验。

```bash
archive=/var/lib/opsx/server/backups/opsx-backup-YYYYMMDD-HHmmss.tar.gz
sudo /opt/opsx/bin/opsx restore --drill --backup-file "$archive" \
  --data-dir /var/lib/opsx/isolated-drill --live-data-dir /var/lib/opsx/server
```

确认演练目录不能启动后，停止原控制面，把同一归档恢复到第二个空目录。文件密钥站点清除 `OPSX_MASTER_KEY`，用独立托管副本把主密钥导入新路径，启动时用 `--master-key-file` 指向该路径。错误托管口令、错误密钥或缺失密钥必须立即停止，禁止生成替代身份。坏包恢复必须失败且不改目标目录。

```bash
sudo systemctl stop opsx
sudo /opt/opsx/bin/opsx restore --backup-file "$archive" \
  --data-dir /var/lib/opsx/isolated-restore
sudo env -u OPSX_MASTER_KEY /opt/opsx/bin/opsx key-import \
  --input /root/opsx-master-key-custody.enc \
  --master-key-file /etc/opsx/isolated-restore/master.key
```

隔离核实后再用原管理地址启动恢复实例，例如：

```bash
sudo env -u OPSX_MASTER_KEY /opt/opsx/bin/opsx server \
  --data-dir /var/lib/opsx/isolated-restore \
  --master-key-file /etc/opsx/isolated-restore/master.key \
  --listen 0.0.0.0:8443 --advertise 10.0.0.10:8443
```

使用原站点 CA 校验 `/readyz`，确认原节点证书回连、制品下载 SHA-256 与备份前一致、审计非空且 `POST /api/v1/audit/verify` 返回 `valid=true`，并抽查部署台账与恢复后的新指标。快照之后写入的标记应消失。恢复到较早时间点时，先核对该时间点之后已执行的任务和现场状态，禁止盲目重发。

原地覆盖沿用 `backup.restore` 审批和现场整组留存流程，不承诺多目录替换失败时自动回退：

```bash
sudo systemctl stop opsx
sudo /opt/opsx/bin/opsx restore --backup-file "$archive" --data-dir /var/lib/opsx/server \
  --approval APPROVAL_ID && sudo systemctl start opsx
```

演练和正式恢复都会在替换数据前按归档内的数据库快照核验制品。即使旧包的文件清单校验通过，快照中登记的制品缺失也会中止恢复。此时保留现场并换用完整副本。制品库引入前的历史快照仍可按原格式校验。通用恢复仅按备份文件名匹配批准，不具备升级任务和摘要绑定能力，不能用它自动回退升级。

### 5.3 PostgreSQL 16 实例备份与新库恢复（仅限合成数据演练）

**适用范围**　只支持平台托管、明确指定单个 SSH 节点、运行中的内置 PostgreSQL 16 Compose 实例。控制面从容器流式导出部署参数指定的单个业务库，新归档加密保存在 `<data-dir>/instance-backups/`，升级、托管与失盘演练见 §5.7。同盘故障可能同时损坏控制面与归档，请勿存入真实业务数据。「备份」页继续用于控制面灾备。外部数据库由客户 DBA 负责备份并走原确认流程。旧 JSON 部署元数据、参数的 `backup: required` 标记都不能证明业务数据已备份。

1. **检查接入与权限**　使用专用测试账号及托管 SSH 凭据，事先核对目标机与跳板机指纹，临时凭据无法调度。数据库端口绑定回环地址。部署内置包时，备份和恢复钩子会触发默认的 `package.script` 审批。请另一位有权限人员在「审批与审计 → 操作审批」批准「执行带钩子的包」，再按原参数继续部署，确认台账显示运行中。
2. **打开实例备份**　在「系统设置 → 交付与接入策略 → 菜单显示」将「导航模块范围」设为「全部（含高级配置）」并保存，再进入「应用实例 → 实例备份」。标准模式隐藏此标签，也可直接访问 `/instance-backups`。查看需要 `deployment.read`，保存、运行、校验及恢复需要 `deployment.apply`，删除计划需要 `deployment.delete`。账户须覆盖相应部署、环境和节点组，执行时遵守变更窗口、冻结和实例锁。
3. **备份与核验**　先在业务库中创建合成测试表，记下行数、结构和有序摘要。「新建备份计划」中核对部署 ID、节点和库名，设置间隔至少 1 分钟、保留至少 1 份，确认同盘风险。只有标记「需编辑确认来源」的旧计划须重新选择来源。保存后点「立即备份」，在「备份记录」核对来源、类型、大小和 SHA-256，点「校验完整性」。手动校验结果只显示在当前页面。控制面每分钟检查到期计划，逐项执行，每项定时备份独立限时 1 小时。超时后取消本次执行，在 `instancebackup.scheduled` 审计中记录失败原因，清理后继续下一项。刷新可查看定时归档。换计划、重建同名部署都不会改变旧归档的来源。
4. **申请与执行**　选择 PostgreSQL 数据归档，点「恢复到新库」。目标库名以小写字母开头，只允许小写字母、数字、下划线，最长 63 字符，须与源库、系统库和其他已有库不同。「申请恢复」后等待审批。另一位有效且具备相同目标范围和 `deployment.apply` 权限的人员在「操作审批」核对 `instance.restore` 的申请人、部署、节点、备份 ID、摘要及目标库后批准。申请人回到原页面点「确认执行恢复」。改名须重新申请，可在「操作审批」撤回不用的申请。审批过期或已消费后不能复用。
5. **复核结果**　执行前自动为当前源库创建保护性备份，失败即停止建库。恢复期间即使只保留 1 份，也不会删去所选归档，后续正常调度仍按计划轮转。预留保护副本和新库空间。只在原容器中创建新库，不覆盖原库，不自动切流。归档完整性校验无法证明业务正确。恢复检查要求新库可读且有用户关系对象，例如表、视图或序列。空表可以，没有用户关系对象的空库会报错。请按[Linux 验收场景六](../acceptance/e2e-linux-checklist.md)分别核对新库和源库的行数、摘要、索引、中文和 NULL。

本流程不含集群角色、跨库对象、时间点恢复或原库覆盖，导入跳过原所有者和权限设置。若建库后导入失败、连接中断或响应不明确，请先停止重试，通过审计中的 `instance.restore.create`、`instance.restore` 和保护副本 ID 核对执行进度，由 DBA 检查目标库是否已存在、是否可读、有无连接或新增写入。系统不会自动删除库。保留证据和归档，仅在确认是本次演练的残留且获准后由 DBA 清理。无法确认时保留原状，改用另一个新库名重新申请。

### 5.4 MySQL 8.0 实例备份与新库恢复（仅限合成数据演练）

沿用 §5.3 的 SSH 托管凭据、主机指纹、回环端口、菜单和权限要求。使用隔离控制面和专用测试凭据。只支持内置 `mysql-8.0.40-1` 的 SSH 单节点 Compose 部署。确认服务为 `mysql`，镜像与部署记录一致，数据目录绑定到 `/var/lib/mysql`，容器内客户端能够通过本地套接字连接 8.0.40。仅容器运行或 TCP 端口开放不足以判断就绪。恢复前还须确认服务器的 `mandatory_roles` 为空，否则恢复流程会拒绝创建受限账号。

**先确认对象范围**　OPSX 通过容器内的 `mysqldump` 和 `mysql` 命令行客户端处理 `MYSQL_DATABASE` 指定的一个业务库。至少要有一张 InnoDB 基表。演练期间禁止并发 DDL。单事务导出前后会比对对象清单，清单变化或以下任一条件不满足时，整次备份失败。

- 基表均为 InnoDB，索引使用普通列，视图仅直接依赖同库基表。排除跨库外键、跨库视图、嵌套视图、表达式索引、触发器、存储过程、存储函数及事件。无法安全转换的视图定义也会被拒绝，例如有歧义的同名库和表别名。
- 源库、表、索引、索引列、视图及视图定义中引用的标识符使用简单 ASCII 名称，符合 `^[A-Za-z_][A-Za-z0-9_]{0,63}$`。系统库不可作为来源。对象清单和归档清单头各有 4 MiB 上限。

不支持 systemd、外部库、集群、MariaDB、账号和授权迁移、时间点恢复或覆盖恢复。

1. **新建计划**　在「应用实例 → 实例备份」核对 MySQL 引擎、部署 ID、节点与源库，间隔至少 1 分钟，保留至少 1 份。新归档加密保存在控制面 `<data-dir>/instance-backups/`（目录 `0700`、文件 `0600`）。确认同盘故障可能同时损坏控制面和归档。预留保护副本及目标新库空间。
2. **备份与校验**　点「立即备份」，再等待一次调度并刷新。每项定时备份独立限时 1 小时。核对两份「MySQL 数据」归档的来源、大小及 SHA-256，逐份点「校验完整性」。`mysql_sql` 包含 OPSX 清单、基表转储和校验尾部，视图由恢复流程重建。直接导入 SQL 无法完成整套恢复。校验通过仍需实际演练。修改或删除计划不会改变既有归档的类型和来源。旧部署元数据仅可查看和校验。
3. **双人恢复**　选择归档并点「恢复到新库」。同一实例上的目标必须尚不存在，符合 `^[a-z][a-z0-9_]{0,63}$`，不得与源库同名（忽略大小写），排除 `mysql`、`sys`、`performance_schema`、`information_schema`。若目标库名与视图中用来限定列的表名或别名相同，系统会在建库前拒绝恢复。按 §5.3 第 4 步申请、由另一账号核准并由申请人确认执行。改名需重新申请。执行遵守变更冻结、窗口、主备状态和实例锁。保护性备份或来源复核失败时停止建库。即使保留 1 份，恢复期间也会保留选中的恢复点和保护副本。后续调度仍会轮转。
4. **核对数据与权限**　按[Linux 验收场景七](../acceptance/e2e-linux-checklist.md)比较两库数据、列、索引和视图。系统将实际导入的归档流长度和 SHA-256 与备份记录比对，不符时恢复失败。新库视图改用 `SQL SECURITY INVOKER`，调用者须具备相应的新库基表权限。系统复核每个视图的 `IS_UPDATABLE`。只读视图统一用 `ALGORITHM=TEMPTABLE` 重建，不保证沿用源视图的执行算法。缺少可更新性标记的测试版视图归档无法恢复，需重新备份。视图的 `DEFINER` 元数据可能仍显示随机导入账号。导入和视图检查分别使用按表、按视图授权的临时本地账号，正常完成后删除。检查账号是否实际存在时以账号清单为准。系统自动检查视图能否以受限权限查询（`LIMIT 0`），请另外核对返回值。

**中断或导入失败**　立即暂停重试，按 §5.3 核对审计、保护副本及目标库状态。系统不会自动删除已有库或建库后残留的新库。容器被强制终止或清理失败时，可能残留本次 `opsx_i_`（导入）或 `opsx_v_`（视图检查）账号。请 DBA 按错误信息中的完整账号名和主机 `localhost` 逐一核查权限、会话及写入，确认归属并获准后清理。禁止按前缀批量删除。验证完成前保留现场，不切换业务连接。

### 5.5 Redis 7.4 整实例备份与隔离恢复（仅限合成数据演练）

**适用范围**　沿用 §5.3 的菜单、权限、SSH 托管凭据和指纹要求。源端须为内置 `redis-7.4.2-1` 单节点 Compose 部署，服务 `redis` 正在运行，单个数据目录绑定至 `/data`，密码已托管且有效。确认实际版本为 Redis 7.4、镜像 ID 与台账一致，源端口仅绑定回环。排除 systemd、外部实例、集群、哨兵、主从、模块和函数库。RDB 覆盖全部逻辑库，不支持按库号、前缀或键恢复。归档不含源密码、ACL、配置文件、AOF 历史或宿主机目录。隔离实例仅供人工检查，不能直接切换业务连接。

1. **预留空间**　仅用小规模合成数据演练。全量同步会触发 fork，写时复制会增加内存使用量。备份时记录源实例 `INFO memory` 中的 `used_memory`，恢复前据此人工核对原节点和容器的可用内存，给源实例、隔离实例和 AOF 重写的峰值留足余量。压缩后的 RDB 可能远小于载入所需内存。平台在载入前按文件大小估算余量，载入后才按实际内存用量复核，未给加载和目标容器单独设置内存上限。容量无法确认时暂停恢复，避免内存耗尽影响源实例。检查节点与控制面的磁盘空间，计入新快照、保护副本和隔离实例的 RDB、AOF 文件。避开源端持久化重写，核对节点时钟，键按原绝对时刻自然过期。
2. **备份与校验**　在「应用实例 → 实例备份」新建计划，核对「Redis 全部逻辑库」、部署 ID 和节点。间隔至少 1 分钟，保留至少 1 份。新归档加密保存在控制面 `<data-dir>/instance-backups/`，目录 `0700`、文件 `0600`。确认同盘故障可能同时丢失控制面数据与归档。点「立即备份」，再等一次调度并刷新。逐份核对「Redis RDB」的来源、长度和 SHA-256，点「校验完整性」。校验只证明文件一致，另须演练恢复。旧 JSON 部署元数据仅可校验。
3. **双人审批**　选择归档，点「恢复到隔离实例」。输入尚未使用的短名（`^[a-z][a-z0-9-]{0,31}$`），核对容器 `opsx-redis-restore-<短名>` 和原节点，点「申请恢复」。按 §5.3 第 4 步由另一账号核对来源、归档 ID、摘要及 `target_instance` 后批准。申请人点「确认执行恢复」，改名需重新申请。审批不可重放。执行受变更窗口、冻结、主备状态和实例锁约束。保护性备份或来源复核失败即停止。每次备份和整次恢复分别最长 1 小时，恢复包含保护副本耗时。保留 1 份时本次恢复仍保护所选归档，后续调度会继续轮转。
4. **核对归属**　在原节点用 `docker ps -a --no-trunc --filter "label=opsx.redis.backup=$backup_id" --format '{{.ID}} {{.Names}}'` 查候选容器，`backup_id` 取所选归档 ID。将候选的完整容器 ID 赋给 `cid`，逐个核对下列输出。标签应依次对应源 Compose 项目（部署目录末级名）、归档 ID、本次操作标识。结合创建时间、审批、任务和审计排除先前同名或同一归档的其他演练。目标和临时加载容器共用本次操作标识。镜像须与源镜像 ID 一致，网络为 `none`，无端口绑定，仅将独立目录 `/var/lib/opsx-redis-restores/<短名>` 绑定至 `/data`。

```bash
docker inspect --type container --format '{{.Id}} {{.Name}} {{.Created}} {{.Image}} {{index .Config.Labels "opsx.redis.source"}} {{index .Config.Labels "opsx.redis.backup"}} {{index .Config.Labels "opsx.redis.operation"}} {{.HostConfig.NetworkMode}} {{json .HostConfig.PortBindings}} {{json .Mounts}}' "$cid"
```

**检查数据与持久化**　系统先用临时容器载入 RDB 并生成 AOF，校验后启动目标，再重启目标复核。成功后目标保留，不注册为正式部署。确认 `cid` 为本次目标的完整 ID 后，仅通过容器内 Unix 套接字检查。以下命令只读取状态，不需要源密码。

```bash
docker exec "$cid" redis-cli -s /tmp/opsx-redis.sock -e INFO server persistence keyspace
docker exec "$cid" redis-cli -s /tmp/opsx-redis.sock -e CONFIG GET appendonly port
docker exec "$cid" redis-cli -s /tmp/opsx-redis.sock -e -n 0 DBSIZE
docker exec "$cid" redis-cli -s /tmp/opsx-redis.sock -e -n 2 DBSIZE
```

确认 `loading=0`、`appendonly=yes`、`port=0`、`aof_enabled=1`、`aof_rewrite_in_progress=0`、`aof_rewrite_scheduled=0`，`aof_last_bgrewrite_status` 和 `aof_last_write_status` 均为 `ok`。按 [Linux 验收场景八](../acceptance/e2e-linux-checklist.md)逐库核对类型、有序数据摘要及 `PEXPIRETIME`。未到期键的毫秒时刻不变，已过期键不存在，永久键 `PTTL` 为 `-1`。仅在隔离目标追加合成对照键，复核归属后执行 `docker restart --timeout -1 "$cid"`。待加载完成，复查 `run_id` 已变化、AOF 正常、原数据与对照键均可读且源库未变。禁止把键值、凭据或 RDB 正文写入命令行、日志或报告。

**失败与清理**　取消请求、断连或结果不明时立即暂停重试，保留现场。客户端停止等待后服务端可能仍在收尾。先核对任务、审批、审计、归档及保护副本，检查目标、临时容器 `opsx-redis-loader-<操作标识>` 和专属目录是否残留。确认没有在途任务，按上述完整 ID、标签和挂载重新核对归属。即使演练成功也需人工清理。经授权后逐个正常停止并按完整 ID 移除本轮专属容器，再确认专属目录没有其他挂载或引用、路径无软链接且与源目录分离，才可清理该目录。遇到同名容器、已有目录、旧 AOF 或归属不清，保持原状。禁止按名称、前缀或通配符批量清理。回退按 §5.7 执行，保留源实例和业务连接。

### 5.6 Nginx 站点文件备份与隔离恢复（仅限合成数据演练）

**核对来源**　沿用 §5.3 的菜单、权限、SSH 托管凭据、指纹和部署审批要求。仅支持内置 `nginx-1.27.3-1`，通过 SSH 部署到单个 Linux 节点，Compose 项目只运行一个 `nginx` 服务容器。准备 Python 3.10+、可读取挂载信息的 `/proc` 和 Docker，镜像使用 `nginx:1.27-alpine` 或已登记镜像源的对应镜像，仅在回环地址发布端口。只备份受信模板生成、只读绑定的 `shared/default.conf` 和挂到 `/usr/share/nginx/html` 的整棵站点树，两项必须同时存在。

| 部署参数 | 源站点范围 | 隔离副本 |
|---|---|---|
| `html_storage=bind`（默认） | 独占 `/data/opsx-nginx/html` 或 `/data/opsx-sites/<项目>/html` | 新目录下的 `html` |
| `html_storage=volume` | 本项目唯一使用的 `<项目>_site_html` 卷，`local` 驱动，无驱动选项 | 新卷 `opsx-app-restore-<短名>` |

禁止另选路径、卷名或模式。拒绝配置漂移、来源身份变化、额外挂载、嵌套挂载、路径别名及共享目录。部署、容器、镜像、配置绑定、站点根或卷被替换时，旧副本仍可离线校验，但不能据此向新来源恢复。排除 Agent、外部服务、远程卷、数据库目录和跨节点恢复。数据库继续使用原生导出或由外部 DBA 确认。

**先审核内容并停写**　仅允许公开静态合成数据。禁止生产数据、凭据、私钥和密钥托管材料。每次手动备份、调度和恢复前暂停发布及外部写入，直至操作完成。源 Nginx 可继续响应只读请求。扫描发现变化会失败，无法保证在线一致性。无法确保定时停写时，勿启用周期计划。

- 原始 USTAR 归档含头和填充最多 256 MiB，按 gzip 压缩和加密前的字节数计算。配置最多 64 KiB，单文件最多 64 MiB。含范围标识在内最多 10,000 项，深度最多 32 层。归档路径（目录含末尾斜杠）和链接文本各最多 100 个 UTF-8 字节。权限限 `0000–0777`，数值 UID/GID 限 0–2097151，mtime 保留到秒。
- 仅允许目录、普通文件和直接指向同树普通文件的相对软链接。拒绝绝对路径、空段、点段、反斜杠、控制字符、无效 UTF-8、悬空或链式链接、硬链接、设备、FIFO、套接字、特权位和扩展属性（含 ACL、能力）。
- 任一路径段以点开头、名为 `PG_VERSION` 或 `ibdata1`，或后缀为 `.key`、`.pem`、`.p12`、`.pfx`、`.sqlite`、`.db`、`.ibd`、`.rdb`，整次拒绝，名称匹配忽略大小写。发现 PEM 私钥头也拒绝。这些规则无法识别所有秘密，仍需人工审核。

**估算容量并执行**　在控制面为已有归档、下一份完整归档和每次恢复的保护副本预留空间。可按每份 256 MiB 估算，另留加密开销和文件系统余量。原节点须能同时暂存一份归档并写出配置和站点树，另计小文件分配块、目录及 inode。卷模式另查 Docker 数据盘和实际卷的空间与 inode。若共用磁盘，应合并计算。先用 `df -h` 和 `df -i` 核实，不确定时暂停。

1. 在「应用实例 → 实例备份」新建计划，核对部署 ID、节点与「站点目录」或「站点命名卷」。间隔至少 1 分钟，保留至少 1 份。确认新归档加密保存在控制面 `<data-dir>/instance-backups/`（目录 `0700`、文件 `0600`），同盘故障可同时损坏数据与归档。点「立即备份」，再等一次真实调度，刷新并逐份核对「Nginx 站点文件」的来源、长度、SHA-256 和「校验完整性」结果。
2. 选定归档，点「恢复到隔离副本」。输入未用过的短名（`^[a-z][a-z0-9-]{0,31}$`），核对原节点上的 `/var/lib/opsx-app-restores/<短名>/config/default.conf` 和同根 `html` 或新卷。点「申请恢复」后由另一账号在「操作审批」核对 `instance.restore` 的申请人、来源、范围、归档 ID、摘要和短名并批准。申请人点「确认执行恢复」。改名须重新申请。申请阶段不建目标。
3. 执行遵守实例锁、变更窗口、冻结及主备状态。单次备份或恢复最长 1 小时，恢复包含保护性备份耗时。保护失败则停止。保护阶段不轮转，后续正常备份校验并登记成功才按保留数裁剪。即使删除计划，仍可按历史归档原来源申请恢复。系统在原节点独占创建隔离目录和所需的新卷，回读验证内容及元数据。不会覆盖已有资源、载入配置、启动服务或切流。

**独立验证**　先在原节点核对隔离根下 `.opsx-owner.json` 的操作标识、部署 ID、归档 ID、范围和短名。卷模式用 `docker volume inspect` 检查实际挂载点、驱动及 `opsx.app.operation`、`opsx.app.source`、`opsx.app.backup` 三个标签与记录一致，确认无其他使用者。独立比对恢复点和目标的逐项摘要，方法见 [Linux 验收场景九](../acceptance/e2e-linux-checklist.md#9-场景九--nginx-站点目录与命名卷隔离恢复m4)。

使用相同镜像 ID 创建一次性验证容器，指定 `--network none`，不发布端口。将恢复的配置只读绑定至 `/etc/nginx/conf.d/default.conf`，将恢复目录或已核实的新卷只读挂到 `/usr/share/nginx/html`，卷挂载另加 `volume-nocopy`。先运行 `nginx -t`，通过后仅在隔离容器内启动 Nginx。从容器内访问回环地址的首页及二进制样本，确认 HTTP 200 并比对响应体 SHA-256。复查源站仍返回当前内容，改动源站后重启验证容器并重复检查。仅访问 `/healthz` 无法证明恢复点可用。

**恢复期间的连接要求**　上传后仍需保持 SSH 连接。远端在创建隔离资源前及写入期间向控制面核对授权和剩余时限。单次确认往返达到 2 秒即中止，失败时可能额外等待最多 2 秒释放任务锁。网络抖动时请先核实任务结果。

**中断、清理与回退**　取消、断连或失败时暂停重试，保留现场。客户端停止等待时目标可能已写入。按部署、节点和时间定位任务，核对 `instance.restore.create`、`instance.restore` 审计中的任务、审批、归档、保护副本 ID 和目标。检查专属目录及卷有无残留。确认任务结束后，复核完整容器 ID、操作记录、卷标签、真实挂载和引用，经授权只清理本次专属验证容器，再复核并逐个清理本次卷和目录。禁止按名称或前缀批量删除，同名冲突或归属不明时保留并报告。回退按 §5.7 执行，保持原站点与连接。

### 5.7 本机加密备份与控制面失盘演练（M5A）

§5.3–5.6 仅使用合成数据。手动、定时和恢复前保护备份均在控制面流式加密，发布到 `<data-dir>/instance-backups/`。本地文件系统须支持同目录硬链接，目录 `0700`、文件 `0600`，由服务账号独占。显式确认同盘风险，预留密文、保护副本和恢复空间。加密不能防止同盘故障。

| 备份记录 | 核对方法 |
|---|---|
| 已加密（`sealed_v1`） | 用文件实测字节数和 SHA-256 对照「密文」的 `stored_bytes` 和 `stored_sha256`。点「校验完整性」解密核对「原文」的 `size_bytes` 和 `sha256`。不要把 `.opsxbk` 交给原生工具直接导入。 |
| 历史明文（`plain_v0`） | 按原文大小和摘要核对，沿用原校验和审批恢复入口。密文字段为 0 和空字符串。 |
| 部署元数据 | 仅可校验，不含业务数据。 |
| 未知格式 | 仅可查看，先核对版本和台账。 |

**异盘留存**　等副本登记后，停止写入和轮转，等在途任务结束。另存完整台账、对应归档文件、程序和配置，按 ID、绝对路径和摘要逐一核对。SQLite 用 §5.1 的控制面备份，外置 PostgreSQL 单独做一致性备份。控制面备份不含实例归档。解密所需的受保护密钥集在台账中，只有密文和主密钥无法恢复。按 §3.3 独立离线托管主密钥，托管文件和口令分开保管。

**原地升级与回退**

1. 停派新任务，等在途任务结束，停止全部旧写入节点。按上文保全升级前整组快照并验证可读，禁止新旧版本混写。外置 PostgreSQL 的 0045 迁移会将启动、登录、审计和备份恢复相关的毫秒时间列扩为 `BIGINT`，请为锁表和可能的表重写预留维护时间及磁盘空间。
2. 仅启动一台新版控制面，在原 `opsx server` 启动参数中追加 `--pause-instance-backups`。核对迁移 0045、密钥和历史记录。页面应显示“已暂停自动备份和清理，仍可手动执行”。该参数只暂停实例备份调度和裁剪，手动备份只增不删。已绑定来源的计划无需重存，原地升级不改变有效旧审批的内容和期限。
3. 手动生成首份密文，按对应引擎完成双人审批、独立恢复和数据核验。另存回退材料后去掉维护参数重启。计划沿用原间隔和最近成功时间，手动备份也参与计时。下次正常备份成功后按原保留份数轮转，旧明文逐步淘汰。回退材料按原留存策略另管，禁止按后缀批删。
4. 回退时停新写入，另存升级后数据、归档和审计。隔离网络，用对应旧程序、配置、台账、归档和密钥恢复升级前整组快照。禁止旧版写新库。按下文等待快照审批过期并重新申请。旧版无暂停参数时保持业务节点隔离，确认调度安全后才恢复连接。

**原控制面磁盘离线后**

1. 使用独立环境，隔离生产网络、Agent 和人员访问，确保原控制面无法再写。仅验证控制面失盘，原业务节点、SSH 身份和保护备份目的地须可用。校准时钟，等快照内所有在途审批过期才开放人员访问。
2. 文件密钥站点清除 `OPSX_MASTER_KEY`，按 §3.3 用 `key-import` 导入到新路径，启动时用 `--master-key-file` 指向它。口令错误、密钥缺失或不匹配立即停止，禁止生成替代密钥。环境密钥站点沿用原托管流程。
3. SQLite 清除 `OPSX_META_DSN`，用 `opsx restore --backup-file "${archive:?}" --data-dir "${isolated_dir:?}"` 将已核验的台账包恢复到隔离空目录，暂不启动服务。`restore --drill` 仅作离线检查，禁止删除演练标记来启动服务。外置 PostgreSQL 恢复到独立库并核对连接配置。单独放回归档，在隔离环境复现原数据目录的绝对路径，核对权限与摘要。
4. 同版本控制面带 `--pause-instance-backups` 启动。核对站点身份和维护提示，跨过一个到期周期，确认无自动备份或清理。先逐份「校验完整性」，再只放通本轮测试节点。快照中的旧审批不得复用。重新申请，由第二账号批准、原申请人执行，按 §5.3–5.6 独立核对源与目标、保护副本和审计，记录残留并清理。仅校验通过无法证明可恢复。

---

## 6. 常见故障排查

| 现象 | 排查与处置 |
|---|---|
| `opsx.service` 启动失败报 `--advertise` 缺失 | 使用新版 `opsx install --advertise <IP:PORT>` 重新生成 `/etc/systemd/system/opsx.service`。 |
| SSH 节点重装系统或更换 IP 后连接报 HostKey mismatch | 在「节点详情 → SSH 配置」或 `PUT /api/v1/nodes/{id}/ssh` 传 `clear_host_key_fp: true` 重置指纹后重新「测试连通」。 |
| 预检报 `port_free: target host lacks both ss and netstat` | 目标机过于精简，安装 `iproute2`（`ss`）或 `net-tools`（`netstat`）后重试。 |
| openEuler / 麒麟 V10 / 龙芯在线装 Docker 失败 | openEuler/麒麟已自动映射兼容 CentOS 源；若内网断网或龙芯 `loong64` 无在线源，请切换 `install_mode: offline` 并导入对应架构的 `docker-<ver>-<arch>.tgz` 离线静态包。 |
| 离线交付包 `./install.sh` 退出码为 1（健康检查超时） | 执行 `./status.sh` 查看容器日志；如确需忽略就绪探测继续，可设置 `OPSX_SKIP_HEALTH=1 sudo -E ./install.sh`。 |
| Agent 已离线需要强制在控制面解绑卸载 | 调用 `POST /api/v1/nodes/{id}/uninstall-agent` 时若 SSH 也不可达，可传 `{"force": true}` 强制吊销控制面证书记录。 |
