# OPSX 真实 Linux 环境端到端验收清单（E2E Acceptance Checklist）

本文档用于在实际客户现场或上线前的真实 Linux 目标主机上，对 **多模式应用交付、无 Agent SSH、跳板机穿透、离线交付包、版本台账与控制面高可用/备份** 进行逐项回归验收。

---

## 0. 验收前置准备

建议准备以下 2 台测试 Linux 主机（Ubuntu 22.04/24.04 或 Rocky/AlmaLinux 9 / 麒麟 / 欧拉）：

| 角色 | 建议配置 | 用途 |
|---|---|---|
| **Host A（直连/非 root sudo）** | 2C4G，普通用户 `ops`（加入 `sudo` 组），已开启主机安全/云镜 | 验证非 root sudo、SSH 无 Agent 部署、HIDS 零告警、SSH ↔ Agent 双向切换 |
| **Host B（隔离内网 + 跳板机）** | 2C4G，仅允许从跳板机 `bastion` 访问 22 端口，无外网访问 | 验证 ProxyJump 跳板机连通、仅推包与离线 `.tar.gz` `install.sh` 交付 |

启动控制面示例（生产建议使用 `opsx install` 注册 systemd 服务、配置正式 HTTPS 证书并开启定期数据目录备份）：
```bash
sudo ./opsx install \
  --listen 0.0.0.0:8443 \
  --advertise <控制面可达地址>:8443 \
  --data-dir /var/lib/opsx/server \
  --master-key-file /etc/opsx/server/master.key
sudo systemctl start opsx
```

---

## 1. 场景一：SSH 无 Agent 接入 + 非 root sudo + Docker 应用完整生命周期

1. **添加 SSH 主机**：进入「服务器 → 添加 SSH 主机」，填入 Host A（用户 `ops`，先测 **临时凭据** 与 **加密托管** 两种模式）。
2. **测试连通与 TOFU 指纹锁定**：点击「测试连通」，确认返回 OS / 架构 / Docker 版本，且「节点详情 → SSH 连接配置」已自动记录 `SHA256:...` 主机指纹。
3. **无 Docker 环境安装 Docker**：若 Host A 尚未安装 Docker，在「应用商店 → 运行环境 → Docker 引擎」选择 Host A，验证在线镜像源安装并配置 `/etc/docker/daemon.json`。
4. **应用商店部署 v1.0.0**：
   - 选择业务应用或 Nginx，自定义端口（例如 `8088`），执行「环境预检 → 立即部署」。
   - 在「任务中心」确认实时步骤日志（`ssh.connect` → `preflight` → `file.write` → `compose.up`）全部成功，且日志中**无任何明文密码或私钥泄露**。
   - 核查目标机：`ps aux | grep opsx` 确认**零常驻 Agent 进程**；检查 `/tmp` 无遗留可执行文件；检查云镜/HIDS 控制台无高危告警。
5. **三处安装台账一致性核查**：
   - **应用商店卡片**：显示 `已装 1 台`，悬停展示 Host A、实例名、当前版本 `v1.0.0`。
   - **节点详情 → 概览 → 已安装应用**：显示应用、实例名、当前版本、状态 `运行中`、部署目录。
   - **应用实例**：显示实例记录、节点状态 `运行中`，可查看实时容器状态与日志。
6. **发新版 + 升级参数自动继承 + 回滚**：
   - 在应用商店卡片点击「发新版」，发布 `v1.1.0` 并审核上架。
   - 卡片下拉切换到 `v1.1.0` 点击「安装 / 升级」，选中 Host A，确认弹窗**自动继承上次实例名与自定义端口 `8088`**，同时自动保留 `v1.1.0` 新镜像。
   - 升级完成后确认台账显示 `v1.1.0 ← v1.0.0`。
   - 在「应用实例 → 详情抽屉」点击「回滚」，确认目标机恢复 `v1.0.0` 容器配置并重新拉起，台账版本切回 `v1.0.0`。
7. **停止 / 重启 / 卸载闭环**：
   - 在「节点详情 → 已安装应用」或「应用实例 → 详情抽屉」依次点击「停止 → 启动 → 重启」，在 Host A 用 `docker ps -a` 核对容器状态一致。
   - 点击「卸载」（勾选「同时删除数据卷和目录」），确认目标机容器与部署目录均已清理，控制面实例台账同步移除。

---

## 2. 场景二：跳板机（Bastion / ProxyJump）穿透 + 仅推送部署包 + 离线 `.tar.gz`

1. **配置跳板机**：添加 Host B，展开「跳板机 / Bastion」填入跳板机地址、端口、用户与凭据；点击「测试连通」确认成功穿透访问隔离内网 Host B。
2. **仅推送部署包（`push_bundle`）**：
   - 在应用商店部署弹窗切换至「仅推送部署包」，勾选「包含离线容器镜像」，选择 Host B 推送。
   - 确认控制面未在 Host B 执行任何 `docker` 命令，台账状态显示 **`已推送包`（`pushed`）**。
   - 登录 Host B 执行提示命令：`cd /opt/apps/<实例名> && sudo ./install.sh`，确认自动完成 `docker load` 与 `docker compose up -d`（重复执行 `install.sh` 验证幂等）。
   - 回到控制面「节点详情」或「应用实例」点击 **「探测状态」**，确认台账状态从 `已推送包` 自动收敛为 **`运行中`（`running`）**。
3. **导出离线交付包（`export_bundle`）**：
   - 切换至「导出离线交付包」，导出 `.tar.gz` 到本地，拷贝至断网 Host B：
     ```bash
     mkdir -p demo-delivery && tar -xzf <bundle>.tar.gz -C demo-delivery
     cd demo-delivery && sudo ./install.sh
     ```
   - 验证在完全断网环境下正常导入镜像并拉起服务。

---

## 3. 场景三：SSH ↔ 常驻 Agent 双向切换与干净卸载

1. **SSH 节点升级安装监控 Agent**：在 Host A 点击「安装监控 Agent」，安装完成后确认：
   - Host A 的 `node_id` 保持不变（未产生重复节点），接入方式切换为「常驻 Agent」。
   - 监控看板、实时日志、主机信息正常上报。
2. **远程卸载 Agent（零残留 & 同机保护验收）**：
   - 点击「远程卸载 Agent」（勾选清理数据与配置），确认节点状态切换回 `SSH 无 Agent` 或按选项删除，且原证书立即被拒绝重连（`403`）。
   - 登录 Host A 验证零残留（若为同机控制面宿主机，同时确认 `/var/lib/opsx/server` 与 `/etc/opsx/server/master.key` 完好无损）：
     ```bash
     systemctl status opsx-agent       # 应提示 Unit opsx-agent.service could not be found
     ps aux | grep opsx-agent          # 无进程
     ls /opt/opsx/bin/opsx-agent       # 文件不存在
     ls /etc/opsx/agent.yaml /etc/opsx/pki /var/lib/opsx/agent  # 已清理
     ```

---

## 4. 场景四：控制面全局策略开关与界面模式联动

1. **禁用常驻 Agent**：在「系统设置 → 交付与接入策略」仅勾选「SSH 无 Agent」保存：
   - 验证左侧菜单即时隐藏「监控与告警」「实时日志」。
   - 验证 API 调用 `POST /api/v1/tokens`、`POST /api/v1/nodes/{id}/install-agent` 返回 `403 Forbidden`。
2. **仅允许导出离线包**：将「允许的应用交付方式」设为仅「导出离线交付包」，验证部署弹窗禁用直接部署与推包，且 `POST /api/v1/packages/deploy` 返回 `403`。
3. **控制台界面模式切换**：在「系统设置 → 控制台界面模式」切换 `标准` / `全部（含高级配置）`，验证菜单和子标签页即时生效且无页面报错。

---

## 5. 场景五：生产控制面安全与备份基线核查

- [ ] 控制面已通过 `opsx install --advertise ...` 注册 systemd 服务并稳定运行，`/readyz` 返回 `200 ready`，正式 TLS 证书（支持热重载）已就绪，主密钥 `/etc/opsx/server/master.key` 权限为 `0600` 并已完成口令加密离线备份。
- [ ] 已在「系统设置 → 控制面备份」执行一次手动备份并在测试机演练恢复，确认 SQLite 数据库、`artifacts/` 与审计哈希链校验通过（`POST /api/v1/audit/verify` 返回 `ok: true`）。
- [ ] 管理员账号已开启 TOTP 二次验证，普通运维账号按节点分组配置最小权限范围（`scope`）。
- [ ] 审计日志检索确认所有 SSH 节点创建/修改/部署/推包/回滚/启停/卸载均有记录，且**不包含任何密码、私钥或密文片段**。

---

## 6. 场景六 · PostgreSQL 16 实例备份与新库恢复（M1）

本场景单独运行。使用 Mac 上的隔离控制面、独立数据目录、两名测试人员和 Ubuntu 上的专用 SSH 账号。只使用合成数据，数据库端口仅绑定回环地址。同一时间只运行一个测试数据库容器，不改动现有 Agent、服务、凭据或业务数据。执行前备份迁移前的控制面，主密钥分开保管。访问条件与审批入口见[运维手册 §5.3](../operations/production-deployment-guide.md#53-postgresql-16-实例备份与新库恢复仅限合成数据演练)。

| 顺序 | 操作 | 通过标准 |
|---|---|---|
| 1 | 在 Mac 启动独立测试控制面，登记 Ubuntu SSH 节点并核对主机指纹，部署专用内置 PostgreSQL Compose 实例，完成默认的 `package.script` 审批 | 台账显示运行中，数据库端口只监听回环地址，既有 Agent 未受影响 |
| 2 | 按下方 SQL 建表，插入 100 行，记录按主键排序的摘要 A | 可复查 PostgreSQL 版本、主键、唯一索引、中文、NULL、行数和摘要 |
| 3 | 在「应用实例 → 实例备份」新建计划，间隔 1 分钟，保留至少 3 份。立即备份并校验，等待定时执行后刷新「备份记录」 | 两份归档的部署、节点和库名正确，手动校验均通过。用 PostgreSQL 16 的 `pg_restore --list` 读取两份归档，核对表和索引 |
| 4 | 先把间隔调长，避免等待审批时轮转。源库追加第 101 行并记摘要 B，选择第一份「恢复到新库」。另一账号批准后，由申请人确认执行 | 等待审批时无新库。恢复后新库 100 行、摘要 A，索引有效。源库 101 行、摘要 B。两库连接独立，业务连接未切换 |
| 5 | 用独立计划设置保留 1 份，间隔长于本轮操作，重复恢复。分别测试坏副本、断连、保护性备份失败、目标已存在、越权和审批复用 | 恢复期间选中归档与保护副本均在。每项异常均被拒绝或明确报错，核对审计与任务记录。源库、已有目标和上一份可用备份保持完整 |
| 6 | 检查任务日志、审计、Web 响应和服务器资源。删除测试计划，停止本轮测试服务 | 未泄露凭据和业务行，无残留测试监听端口。记录保留的测试数据及其路径 |

### 合成数据和核对方法

先在全新的测试源库中用 `psql` 执行以下脚本。若表已存在，停止并检查是否连接到了正确的隔离库。

```sql
\set ON_ERROR_STOP on
SHOW server_version;
CREATE TABLE opsx_probe (id integer PRIMARY KEY, label text UNIQUE NOT NULL, note text);
INSERT INTO opsx_probe
SELECT i, '样本-' || i, CASE WHEN i % 4 <> 0 THEN '中文' END
FROM generate_series(1, 100) AS i;
```

在步骤 2、4 分别连接对应的库，复用下列查询。步骤 4 只在源库执行一次 `INSERT INTO opsx_probe VALUES (101, '样本-101', NULL);`。100 行应有 25 个 NULL，101 行应有 26 个 NULL。

```sql
SELECT current_database(), count(*), count(*) FILTER (WHERE note IS NULL) AS nulls,
       encode(sha256(convert_to(string_agg(row_to_json(t)::text, E'\n' ORDER BY id), 'UTF8')), 'hex') AS digest
FROM opsx_probe AS t;
SELECT indexrelid::regclass, indisprimary, indisunique, indisvalid, pg_get_indexdef(indexrelid)
FROM pg_index WHERE indrelid = 'opsx_probe'::regclass;
```

故障演练每次只改变一个条件，先留好可用副本。只损坏独立测试计划的牺牲归档，只中断测试连接。保护失败可使用独立测试卷限额，避免填满宿主机磁盘。恢复前后分别核对源库、已有目标和上一份可用归档的摘要。复用已消费的审批应失败，改名须重新申请。

**记录与放行**　每一步记录执行时间和时区、OPSX 构建版本、数据库版本、部署与节点 ID、备份与保护副本 ID、归档 SHA-256、审批结果、摘要 A/B、实际结果和失败原因。未执行项写明原因，记录中不保留地址、凭据或业务行。六步均有实测证据且通过后才放行。原生工具演练与模拟接口测试只作对照。

**中止与回退**　若出现结果不一致、错误成功提示或越权写入，停止扩大范围，保留归档和审计，修复后重测。回退时停用新调度，保留实例归档，使用旧二进制和迁移前的控制面副本，禁止旧版本直接处理新格式。未通过验收不切换连接。

---

## 7. 场景七 · MySQL 8.0 实例备份与新库恢复（M2）

与场景六分开执行。先备份迁移前的控制面，主密钥分开保管。使用独立测试控制面、两个操作账号、专用 SSH 凭据和一个临时 MySQL 容器。仅用合成数据，禁止并发 DDL。对象范围、访问权限及异常处置见[运维手册 §5.4](../operations/production-deployment-guide.md#54-mysql-80-实例备份与新库恢复仅限合成数据演练)。

| 顺序 | 操作 | 通过标准 |
|---|---|---|
| 1 | 记录测试机 CPU、内存、磁盘余量、监听和原 Agent 状态。平台登记 SSH 并核对指纹，完成包脚本审批，部署内置 `mysql-8.0.40-1` 单节点 Compose 实例 | 台账、镜像、实际版本、`mysql` 服务和 `/var/lib/mysql` 绑定挂载一致。仅监听回环地址，原服务正常 |
| 2 | 按下方方法建表，事务提交样本，另插入一行后回滚，记录有序摘要 A | 源表和视图各有 100 行、20 个 NULL，中文、emoji、二进制、主键和唯一索引符合预期，回滚行不存在 |
| 3 | 页面新建计划，间隔 1 分钟，保留至少 3 份。立即备份，再等待一次真实调度。刷新并逐份校验。调长间隔后在源库提交第 101 行，记录摘要 B | 两份均为 `mysql_sql`，分别记录 ID、时间、来源、大小和 SHA-256，核对文件权限及磁盘摘要。B 与 A 不同 |
| 4 | 用首份归档申请「恢复到新库」。第二账号核对部署、节点、归档 ID、摘要和目标后批准，申请人确认执行。再单独修改源表第 1 行 | 批准前无新库。恢复后新库 100 行、摘要 A，源库 101 行、摘要 B。逐项核对列、索引和视图。源库修改后，新库视图仍返回原值，仅依赖新库基表 |
| 5 | 分别执行下列故障与隔离测试，每项只改变一个条件 | 对应拒绝或报错可复核，无误报成功、越权写入或可用副本丢失。逐次核对已有库、临时账号和残留新库 |
| 6 | 核对任务、审批、审计和响应，验证审计链。清理本次临时计划、容器、账号、文件和监听，再核对测试机状态 | 不含密码、私钥、归档正文或业务行。原 Agent、SSH 配置、服务和数据不变 |

### 合成数据和有序摘要

仅在空的演练业务库内，用容器自带的 `mysql` 客户端执行。凭据通过受限配置提供，避免出现在参数和日志中。以下脚本将 DDL 放在事务外。

```sql
SET NAMES utf8mb4;
CREATE TABLE opsx_probe (
  id INT PRIMARY KEY,
  label VARCHAR(64) NOT NULL,
  note VARCHAR(64),
  payload VARBINARY(8) NOT NULL,
  UNIQUE KEY uq_label (label)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE VIEW opsx_probe_v AS SELECT id, label, note, payload FROM opsx_probe;
START TRANSACTION;
INSERT INTO opsx_probe (id, label, note, payload)
WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<100)
SELECT i, CONCAT('样本🌱', i), IF(MOD(i,5)=0, NULL, '中文'), UNHEX(LPAD(HEX(i),8,'0')) FROM seq;
COMMIT;
START TRANSACTION;
INSERT INTO opsx_probe VALUES (102, '回滚', NULL, X'00FF');
ROLLBACK;
```

步骤 2、3、4 分别在对应库执行下列查询，再把表名换成 `opsx_probe_v` 复核。摘要按主键排序，统一将二进制字段转为十六进制。确认查询无截断警告。步骤 3 只在源库提交一次 `INSERT INTO opsx_probe VALUES (101, '新增', '中文', X'00FF');`。步骤 4 核对 A/B 后仅在源库提交 `UPDATE opsx_probe SET label='源库已变更' WHERE id=1;`。

```sql
SET NAMES utf8mb4;
SET SESSION group_concat_max_len=16384;
SELECT DATABASE(), COUNT(*), SUM(note IS NULL), SUM(id=102),
       SHA2(GROUP_CONCAT(SHA2(JSON_ARRAY(id,label,note,HEX(payload)),256) ORDER BY id),256)
FROM opsx_probe;
SHOW WARNINGS;
```

在 `information_schema` 中按库核对 `COLUMNS` 的顺序、类型、可空性、默认值及字符集，`STATISTICS` 的索引名、唯一性与列顺序，`VIEW_TABLE_USAGE` 的依赖库和表。检查 `VIEWS` 中新库视图为 `INVOKER`。随机 `DEFINER` 元数据可能保留，另查临时账号确已删除。

### 故障与隔离

- **保留与来源**　独立计划保留 1 份，恢复期间核对选中归档和保护副本均完整。删除计划后仍可按归档原来源校验和申请恢复。更换同名部署、容器镜像或挂载不能将历史归档导入其他实例。
- **导出与保护**　分别加入 MyISAM 表、跨库视图，模拟未就绪、凭据失效、断连、受限测试卷写满。失败不能产生成功记录或轮转上个可用副本。截断独立测试归档后校验和恢复均须失败。保护性备份失败或来源复核失败时不得建库。
- **授权与导入**　分别验证越权、过期、改名、审批重放和已有目标均被拒绝。对含下划线的目标和相似库名，核对导入账号仅有目标库逐对象授权，相似库拒绝写入且内容不变。模拟导入失败，检查审计及错误提示，按完整账号名核查 `opsx_i_`、`opsx_v_` 和可能残留的新库。保留现场，确认归属并获准后才清理。

**记录与放行**　沿用场景六的证据、停调度和回退要求。注明每项为真机、替身测试或未执行，分开记录失败及修复后复测结果。不得记录测试机地址、凭据、归档正文或行内容。六步实测全部通过前不切换业务连接。

## 8. 场景八 · Redis 7.4 整实例备份与隔离恢复（M3）

使用隔离控制面、两名测试人员、专用 SSH 凭据和合成样本。按[运维手册 §5.5](../operations/production-deployment-guide.md#55-redis-74-整实例备份与隔离恢复仅限合成数据演练)核对权限、资源与隔离范围。保留原 Agent、SSH 配置、服务及数据。提前备份迁移前的控制面，分开保管主密钥。

| 步骤 | 操作 | 通过标准 |
|---|---|---|
| 1 | 记录构建提交、Agent、监听、容器、内存与磁盘基线。经平台完成 SSH 指纹确认、登记及部署审批，部署内置 `redis-7.4.2-1` | 单节点 Compose 服务为 `redis`，端口仅绑定回环，单个目录绑定至 `/data`。核实托管密码可用，记录实际补丁版本、镜像 ID 和持久化状态 |
| 2 | 在 DB 0、DB 2 分别创建 String、Hash、List、Set、ZSet 各 10 个永久键。包含跨库同名键、中文、二进制和不同分值。另设长短 TTL 键，校对时钟 | 共 100 个永久键。按下方方法记录摘要 A，另记 TTL 键的 `PEXPIRETIME` 毫秒时刻和一个永久键的 `PTTL` |
| 3 | 在「实例备份」新建 1 分钟计划，保留至少 3 份。页面手动备份后等一次真实调度，刷新并逐份校验。调长间隔，再在源库追加第 101 个永久键并改写一个原值 | 两份均为「Redis RDB」，记录各自来源、ID、时间、权限、长度与独立 SHA-256，逐份与台账比对。短 TTL 键在手动快照时仍有效。修改后源库摘要 B 与 A 不同 |
| 4 | 选择手动归档，申请「恢复到隔离实例」。检查尚无目标容器或目录。第二账号核对来源、摘要、归档 ID 和短名后批准。短 TTL 到期后由申请人确认执行 | 保护副本存在。目标无网络和发布端口，独立挂载，无残留探针。通过容器内套接字核对各库类型、值与摘要，目标为 A、源库为 B。长 TTL 绝对到期时刻不变，短 TTL 键已不存在，永久键 `PTTL` 为 `-1` |
| 5 | 核实 AOF 状态，在目标追加合成对照键并正常重启目标。重读数据后再单独修改源库。另测空库及全部键已到期的快照 | 目标 `run_id` 改变，AOF 开启且写入、重写正常，原数据与新增对照均可读。两端互不影响。空库与全过期库同样核对实际载入、重启持久化和无残留探针 |
| 6 | 逐项执行下方故障测试，记录注入方法、结果与残留 | 无误报成功、越权、覆盖或丢失已保护恢复点的情况 |
| 7 | 核对任务、日志、审批、响应和审计链，按手册确认归属并清理本轮专属资源，复核基线 | 审计链有效，无凭据、键值或归档正文泄漏，原 Agent、SSH 配置、服务、端口和数据不变 |

**有序摘要**　由受控测试程序按逻辑库号和原始键字节排序。将库号、键、类型和规范化值用可区分字段边界的二进制编码输入 SHA-256。String 保留原始字节，Hash 按字段排序，List 保留顺序，Set 对成员排序，ZSet 记录成员和分值并固定顺序。A、B 及恢复后摘要只覆盖基准永久数据，单独检查到期键、目标追加的对照键和探针。记录摘要和计数，不保存原始键值。

**故障与隔离**

- 分别测试损坏或截断的独立归档、源认证失败、源端重写、保护副本写盘失败、传输中断。失败后不得发布虚假成功记录或轮转上一份可用副本。保护失败不得启动目标。
- 预置同名容器、空目录、带旧 AOF 的目录和软链接，逐个验证冲突时原资源未被复用或修改。单独模拟 AOF 重写失败及恢复断连，暂停重试并保留现场，核查任务、审计、目标和临时容器完整 ID、标签与目录。
- 验证跨组、自批、过期、改名和重放被拒绝。独立计划保留 1 份，核对恢复期间所选归档和保护副本均可校验。删除计划后按归档原来源再做校验和双人恢复。

**记录与回退**　逐项区分本地替身、真实脚本、完整平台流程和未执行项，记录失败与修复后复测结果。报告不含主机地址、凭据、键值或 RDB 正文。回退时遵循手册 §5.5，禁止让旧控制面直接接管升级后的数据库。隔离实例仅供检查，禁止切换业务。
