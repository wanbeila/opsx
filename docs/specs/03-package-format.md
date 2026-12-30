# 03 清单格式

> 状态：草案 v0.1 · 更新：2026-11-17 · 相关：D-06～D-10、[06-vendor-pipeline.md](06-vendor-pipeline.md)

本文定义平台里所有声明式对象的格式。示例里的 `system-server` 端口、探针和环境变量取自 agora 仓库现有的 `system/system-server/k8s/deployment.yaml`；网关路径等少数细节是示意，落地时以实际配置为准。

## 1. 设计原则

1. **一套格式覆盖三类东西**：中间件、系统组件（Docker、containerd、JDK）、自有服务。
2. **定义和实例分开**：包描述「一个软件的某个版本怎么装」，部署描述「装到哪、用什么参数、用哪种运行方式」。
3. **同一个包可以带多种运行方式**，部署时选择。
4. **能声明就不写脚本**：健康检查、预检、指标、回滚方式都用字段声明，脚本只作兜底（D-10）。
5. **诚实声明回滚能力**：哪些操作之后不能再靠切换目录回滚，必须在清单里写明。

## 2. 对象一览

| kind | 谁来写 | 作用 |
|---|---|---|
| `Package` | 发布方 | 一个软件某个版本的完整描述 |
| `Bundle` | 发布方 | 产品版本：一组包的版本、部署阶段、升级路径、拓扑模板 |
| `ConfigGroup` | 站点管理员 | 多个包共用的站点级配置，如 Cookie 域名、跨域白名单 |
| `ExternalService` | 站点管理员 | 客户已有、平台不运维的资源 |
| `Deployment` | 站点管理员，或由 Bundle 生成 | 把某个包装到某些服务器上的声明 |
| `GatewayRoute` | 站点管理员 | 客户自定义的网关路由，与包声明的路由一起做冲突检查（第 12 节） |

所有对象共用以下外层字段：

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: system-server
```

`apiVersion` 的组名固定为 `opsx.suaniao.tech`（D-56），版本部分的演进规则（D-40）：

| 阶段 | 兼容承诺 |
|---|---|
| `v1alpha1` | 可以做不兼容变更，当前处于这个阶段 |
| `v1beta1` | 旧格式至少在下一个平台大版本内继续可用；提供 `opsx pkg convert` 自动转换 |
| `v1` | 只增加可选字段，不修改、不删除已有字段 |

控制面导入时识别 `apiVersion`，旧格式在内部转换为当前格式处理；即将停止支持的格式，导入时给出警告。

## 3. 包文件结构

```text
system-server-1.4.0-1.opsx         # tar.gz，外加独立的签名文件
  package.yaml                     # 主清单
  templates/                       # 配置模板
  scripts/                         # 可选：钩子脚本，只有受信签名包才会被执行
  artifacts.lock                   # 各架构制品的文件名、大小、sha256
  artifacts/                       # 只有离线包才带：jar、镜像 tar、二进制、资源包
  LICENSES/                        # 第三方许可证与 NOTICE
```

- 在线环境的包只带清单，制品按 `artifacts.lock` 从控制面制品库获取。
- 签名覆盖 `package.yaml`、`artifacts.lock` 和 `scripts/`；制品本身靠 `artifacts.lock` 中的 sha256 保证完整性。
- 包版本号由软件版本和 `revision` 组成，例如 `1.4.0-1`。只改打包、不改软件时递增 `revision`。

## 4. Package 字段

| 字段 | 必填 | 说明 |
|---|---|---|
| `metadata.name`、`version`、`revision` | 是 | 包名、软件版本、打包修订号 |
| `metadata.title`、`category` | 否 | 多语言标题、分类 |
| `platforms` | 是 | 支持的 `os/arch` 列表 |
| `scope` | 否 | `instance`（默认，可以多实例）或 `node`（每台机器一份，用于系统组件） |
| `provides` | 否 | 提供的能力名，默认等于包名；外部服务也可以声明同名能力，从而互相替代 |
| `requires` | 否 | 依赖的其他实例，部署时绑定（第 9 节） |
| `uses` | 否 | 引用的配置组（第 8 节） |
| `params` | 否 | 参数定义，JSON Schema 子集（第 5 节） |
| `outputs` | 否 | 暴露给依赖方的值 |
| `runtimes` | 是 | `systemd`、`compose`，或用于前端静态资源的 `static`（第 7 节、第 17.3 节） |
| `jobs` | 否 | 一次性任务（第 10 节） |
| `preflight` | 否 | 预检项 |
| `health` | 是 | 启动、就绪、存活三类检查（第 11 节） |
| `stop` | 否 | 优雅停止 |
| `resources` | 否 | 内存、CPU 限制，映射到两种运行方式 |
| `metrics` | 否 | 抓取目标 |
| `gateway` | 否 | 向网关贡献的路由（第 12 节） |
| `cluster` | 否 | 集群型软件的角色定义（第 13 节） |
| `bind` | 否 | 被其他实例绑定时执行的动作（第 9 节） |
| `upgrade` | 否 | 升级路径和回滚方式（第 15 节） |
| `hooks` | 否 | 钩子脚本，例如 `backup`、`restore` |

### 4.1 内置应用文件钩子

内置 `nginx-1.27.3-1` 声明两项必须一起处理的备份内容。

```yaml
hooks:
  backup:  { builtin: nginx.files.dump, roots: [site_config, site_html] }
  restore: { builtin: nginx.files.restore }
```

`hooks.backup.roots` 仅接受内置逻辑名。列表必须同时包含 `site_config` 和 `site_html`，每项恰好一次。前者指实例的 `shared/default.conf`，后者指 Nginx 的 HTML 挂载。清单不能通过该字段指定宿主机路径、卷名或脚本。只有白名单中的原始内置包可以执行对应操作，平台核对包标识、信任级别、签名标识、原始清单和模板来源。复制钩子声明不会授予执行权限。带钩子的包部署沿用 `package.script` 审批策略。

## 5. 参数

参数用 JSON Schema 子集描述，界面表单、校验和文档都从这里生成（D-09）。

支持的标准关键字：`type`（string、integer、number、boolean、array、object）、`default`、`enum`、`minimum`、`maximum`、`pattern`、`required`、`items`、`properties`、`description`。

扩展关键字：

| 扩展 | 含义 |
|---|---|
| `title: { zh: ..., en: ... }` | 多语言标题 |
| `secret: true` | 密钥：保存后不能读出，日志中自动打码 |
| `generate` | 留空时自动生成。取值：`random32`、`random64`、`hex64`、`pkcs12`、`tls-cert` 等 |
| `type: file` | 文件型参数，例如密钥库、证书 |
| `scope: site` | 站点级：同一站点只生成一次，所有引用方共享（第 6 节） |
| `siteKey` | 站点级参数的全局名字，多个包用同一个 `siteKey` 即共享同一份 |
| `immutable: true` | 生成后禁止修改或重新生成 |
| `rotate: dual` | 轮换时保留上一把，模板中可以同时取 `.current` 和 `.previous` |
| `backup: required` | 必须纳入站点备份 |

## 6. 站点级密钥

有一类密钥不能当普通密码处理。以 `system-server` 为例：

| 现有配置 | 性质 | 要求 |
|---|---|---|
| `jwt.p12`（`JWT_KEY_STORE`）及其口令 | 二进制密钥库文件 | 每个站点生成一次；不进离线包；随数据备份 |
| `META_MANIFEST_HMAC_CURRENT_KEY` / `PREVIOUS_KEY` | 新旧两把密钥轮换 | 轮换时保留上一把 |
| `MYBATIS_ENCRYPTOR_PWD` | 数据库字段加密密钥 | **永不重新生成**；丢失或被重新生成后，库里的加密数据无法解开 |

统一规则：

1. 首次安装时在控制面生成，用主密钥加密保存。
2. 永远不放进离线包，也不出现在任何导出的诊断信息里。
3. 重装、迁移实例时复用原值，绝不重新生成。
4. 必须纳入控制面备份，并纳入密钥托管流程（见 [04-security-model.md](04-security-model.md) 第 10 节）。
5. 标记了 `rotate: dual` 的密钥，轮换分两步：先把新密钥作为 current、旧密钥作为 previous 下发；确认所有引用方都已更新后，再清除 previous。

## 7. 运行方式

### 7.1 systemd

```yaml
runtimes:
  systemd:
    needs: [jdk21]                       # 依赖本机已安装的 scope: node 组件
    artifacts:
      - src: system-server-{{ .Version }}.jar
        dest: app.jar
    files:
      - template: templates/application-site.yaml.tmpl
        dest: config/application-site.yaml
    unit:
      exec: >-
        {{ .Needs.jdk21.home }}/bin/java -Xmx{{ .Params.jvm_heap }}
        -jar app.jar --spring.config.additional-location=file:config/
      user: agora
      env_file: shared/env                # 渲染后的环境变量文件，权限 0600
      restart: on-failure
```

平台生成的 unit 名一律带 `opsx-` 前缀，以满足 agent 本地策略的限制。

### 7.2 compose

```yaml
runtimes:
  compose:
    images:
      - ref: hbt/system-server:{{ .Version }}
        artifact: images/system-server-{{ .Version }}-{{ .Arch }}.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
```

镜像通过 `docker load` 从制品导入，部署过程中不执行 `docker pull`。compose 项目名固定为实例名。

内置 Nginx 的 SSH 快装始终只读绑定配置文件。参数 `bind` 为空时沿用原有端口发布方式，设为 `127.0.0.1` 时仅在回环地址发布。`html_storage` 默认为 `bind`，旧实例沿用 `<data_dir>/html`。选择 `volume` 时，Compose 创建本地卷 `<项目名>_site_html`，设置 `volume.nocopy: true` 防止填入镜像默认站点，不允许外部卷和驱动参数。SSH 快装禁止同实例切换存储模式。首次部署遇到同名卷时拒绝启动，重复部署只复用项目、卷标签、唯一使用者和挂载均匹配的本地卷。

### 7.3 资源限制的映射

| 清单字段 | systemd | compose |
|---|---|---|
| `resources.memory.limit` | `MemoryMax` | `deploy.resources.limits.memory` |
| `resources.cpu.limit` | `CPUQuota` | `deploy.resources.limits.cpus` |
| `resources.memory.request` | 不生效，仅用于容量预检 | 不生效，仅用于容量预检 |

部署前做容量预检：把一台机器上所有实例的 `request` 加起来，与机器内存比较，超出时警告或阻止。

## 8. 配置组

多个服务共用的配置放进配置组，由站点管理员维护一次：

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: ConfigGroup
metadata: { name: agora_web }
schema:
  type: object
  properties:
    cookie_domain:        { type: string }
    cookie_secure:        { type: boolean, default: true }
    cors_allowed_origins: { type: string }
values:
  cookie_domain: agora.example.gov.cn
  cors_allowed_origins: https://agora.example.gov.cn
```

包通过 `uses: [agora_web]` 引用，模板中写作 `{{ .Config.agora_web.cookie_domain }}`。配置组名只能用字母、数字和下划线，以便在模板里直接访问。修改配置组会触发所有引用方重新渲染，并按第 16 节的流程生效。

## 9. 依赖、绑定和外部服务

### 9.1 声明依赖

```yaml
requires:
  db:        { provides: postgres, version: ">=15" }
  shared_db: { provides: postgres, version: ">=15" }
  cache:     { provides: redis }
  file_api:  { provides: agora-file-server, optional: true }
```

部署时把每个依赖名绑定到一个具体实例或外部服务。模板中通过 `.Deps.<依赖名>.<输出名>` 引用，例如 `{{ .Deps.db.host }}`。

### 9.2 绑定时的动作

被依赖方可以声明「被绑定时」要做什么。例如 Postgres 为每个使用方创建独立的库和账号，只授予必要权限：

```yaml
bind:
  provision:
    builtin: postgres.create_database_and_user
    with:
      database: "{{ .Consumer.Instance.Name }}"
  outputs: [host, port, database, username, password]
```

优先使用平台内置动作，避免脚本。解除绑定时默认不删除库，只禁用账号。

### 9.3 外部服务

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: customer-pg }
provides: postgres
version: "16.4"
outputs:
  host: 10.20.0.15
  port: 5432
  database: agora
  username: agora_app
  password: { secretRef: customer-pg-password }
health:
  tcp: { host: 10.20.0.15, port: 5432 }
```

外部服务可以被绑定、被健康检查，但平台不安装、不升级、不备份它。外部服务没有 `bind.provision` 能力，库和账号需要客户 DBA 提前建好（D-26）：

1. 平台根据产品版本和绑定关系，生成建库清单和 SQL 脚本：要建哪些库、哪些账号、授予哪些权限。脚本按数据库类型生成，第一版支持 PostgreSQL 和 MySQL。
2. 客户 DBA 执行脚本，把账号口令交给交付人员。
3. 登记外部服务时，平台立即校验连通性、库是否存在、账号权限是否满足，不满足就拒绝登记并列出缺少的权限。

平台不接触外部数据库的管理员账号。

### 9.4 服务之间的寻址

Kubernetes 里靠 Service 域名解析，裸机上需要稳定的地址：

- 单实例：直接使用依赖实例输出的 `host:port`。
- 多实例：平台为该部署生成一个 Nginx upstream，依赖方拿到的是这个统一地址。实例增减时，平台只更新 upstream，不需要重新渲染依赖方的配置。

## 10. 一次性任务

```yaml
jobs:
  - name: meta-seed
    when: [install, upgrade]       # 首次安装、每次升级
    before: start                  # 在主进程启动之前
    run:
      extract:
        artifact: meta-seeds-{{ .Version }}.tar.gz
        dest: "{{ .Instance.Shared }}/meta-seeds"
  - name: db-migrate
    when: [install, upgrade]
    before: start
    run:
      command: ["{{ .Needs.jdk21.home }}/bin/java", "-jar", "app.jar", "--migrate-only"]
    rollback_boundary: true        # 执行成功后，本次升级不能再自动回滚
```

- `meta-seed` 对应现有部署里的 initContainer `meta-seed-init`：它从纯资源镜像解压种子 JSON。厂商侧出包时把这个资源镜像转换成 tar 包（见 [06-vendor-pipeline.md](06-vendor-pipeline.md)），这样 systemd 和 compose 两种方式都能使用。
- `db-migrate` 只是示意，`system-server` 目前的结构迁移方式以实际实现为准。
- `run` 支持 `extract`、`command`、`container`、`builtin` 四种形式，`script` 要受 D-10 约束。
- 任务按声明顺序执行，失败即停止本次部署。

## 11. 健康检查和优雅停止

现有部署配了启动、就绪、存活三类探针，还有一个停止前等待 15 秒的 `preStop`。清单与之一一对应：

```yaml
health:
  startup:
    http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/liveness" }
    period: 5s
    failures: 36                   # 最长约 3 分钟启动时间
  readiness:
    http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/readiness" }
    period: 10s
    timeout: 3s
    failures: 3
  liveness:
    http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/liveness" }
    period: 20s
    timeout: 3s
    failures: 3
    action: restart
stop:
  drain: 15s                       # 先从网关摘除，等待这么久再发停止信号
  timeout: 60s                     # 超时后强制终止
```

| 检查 | 用途 |
|---|---|
| 启动检查 | 给慢启动的服务留足时间，期间不做存活判断 |
| 就绪检查 | 决定升级能否进入下一批，以及能否重新挂回网关 |
| 存活检查 | 运行期间由 agent 持续执行，失败后重启。systemd 的 `Restart=on-failure` 只管崩溃，管不了卡死 |

检查方式支持 `http`、`tcp`、`exec`、`systemd`（unit 处于 active）、`compose`（容器为 healthy）。

## 12. 网关路由

agora 的统一网关只做 `proxy_pass`，配置由多个片段组合而成。包可以声明自己需要的路由，由网关包统一汇总：

```yaml
gateway:
  routes:
    - path: /system-api/                     # 示意路径
      port: "{{ .Params.http_port }}"
    - path: /system-api/ws/
      port: "{{ .Params.http_port }}"
      snippet: templates/edge-ws.conf.tmpl   # 需要特殊配置时提供 location 片段
```

网关包（例如 `agora-edge`）声明 `role: gateway`。它收集同一站点内所有部署的路由，渲染出 `conf.d` 下的配置，先执行 `nginx -t` 校验，通过后再热加载。这相当于把现在 `pnpm verify:edge-extra` 的约束检查搬进平台。

**路由冲突检查**（D-32），在预检阶段执行，不等到渲染后才发现：

| 情况 | 处理 |
|---|---|
| 主机和路径完全相同 | 冲突，阻止部署 |
| 路径前缀嵌套，例如 `/system/` 与 `/system/api/` | 允许，预检时提示，由操作人确认 |
| 客户自定义路由 | 必须登记到平台（`kind: GatewayRoute`），参与同样的检查。手工写进网关目录的片段会被漂移检测发现 |

`nginx -t` 作为最后一道检查保留。

**入口高可用**（D-33）：多个网关实例本身不能给用户一个统一入口。小型模板默认只部署 1 个网关；需要高可用时，优先由客户的负载均衡器指向各网关实例，平台另提供可选的 `keepalived` 包，在同网段且网络允许 VRRP 时提供虚拟 IP。

前端静态包也通过同样的方式声明路由，见第 17 节示例。

## 13. 集群型软件

中间件可能以多成员形态部署。为此，包可以声明角色：

```yaml
cluster:
  roles:
    master:   { count: 1 }
    replica:  { count: 2 }
    sentinel: { count: 3 }
  placement: spread                 # 同一角色的成员尽量分散到不同机器
  init:
    after: all_started
    run: { builtin: redis.sentinel_init }
outputs:
  sentinels: "{{ range $i, $m := .Members.sentinel }}{{ if $i }},{{ end }}{{ hostport $m.Node.ip 26379 }}{{ end }}"
```

一个集群部署对应多个成员实例，平台负责按角色放置、按顺序初始化，并对外输出整体连接地址。升级时按角色逐个滚动，先从后主。

第一版支持的集群形态（D-42）：

| 中间件 | 形态 | 故障切换 |
|---|---|---|
| Redis | 一主多从加哨兵 | 由哨兵自动完成；依赖方通过哨兵地址连接 |
| PostgreSQL | 主从流复制 | 由人在平台上一键执行：检查从库延迟、提升从库、把依赖方的连接地址切到新主库并滚动重启依赖方 |

不支持 Redis Cluster 分片模式和 PostgreSQL 自动故障切换。

## 14. 模板

- 模板语言：Go `text/template`，在控制面渲染（D-08）。
- **可用的上下文**：

| 变量 | 内容 |
|---|---|
| `.Params` | 实例参数（已合并默认值和站点级密钥） |
| `.Config` | 引用的配置组 |
| `.Deps` | 依赖实例或外部服务的输出 |
| `.Needs` | 本机系统组件，例如 `.Needs.jdk21.home` |
| `.Node` | `ip`、`hostname`、`arch`、`os` |
| `.Instance` | `name`、`release`（版本目录）、`shared`（共享目录） |
| `.Members` | 仅集群部署可用：按角色分组的成员列表 |
| `.Consumer` | 仅 `bind` 中可用：使用方的信息 |
| `.Site` | 站点名、站点域名 |
| `.Version`、`.Arch` | 包版本、目标架构 |

- **允许的函数**：`default`、`required`、`quote`、`squote`、`b64enc`、`b64dec`、`toYaml`、`toJson`、`indent`、`nindent`、`join`、`upper`、`lower`、`trim`、`replace`、`contains`、`hasPrefix`、`hasKey`、`list`、`dict`，以及平台提供的 `hostport`：把地址和端口拼成 `host:port`，IPv6 地址自动加方括号（D-47）。凡是拼接地址和端口的地方都必须用它，lint 会检查。
- **不提供** `env`、`exec`、读文件、当前时间、随机数等函数。渲染结果必须是确定的，这样变更对比才有意义；需要随机值的地方一律通过参数的 `generate` 生成。

## 15. 升级和回滚

```yaml
upgrade:
  from: ">=1.2.0 <1.4.0"            # 允许从哪些版本升级上来
  before: [backup]                   # 升级前必须执行的动作
  rollback: switch                   # 回滚方式
```

| `rollback` 取值 | 含义 | 失败时平台的行为 |
|---|---|---|
| `switch` | 无状态，切回上一个版本目录即可 | 自动回滚 |
| `restore_required` | 数据格式可能变化，回滚必须恢复备份 | 停止，等待人工确认后恢复 |
| `none` | 不支持回滚 | 停止，只能修复后继续升级 |

即使包声明了 `switch`，只要本次升级执行过 `rollback_boundary: true` 的任务，也按 `restore_required` 处理。

## 16. 一次部署或升级的执行流程

1. **生成计划**：渲染全部模板，与当前版本对比，列出变化的文件、镜像、参数、任务。
2. **预检**：端口、磁盘、架构、容量、依赖是否健康、时钟偏差。
3. **前置动作**：例如 `backup`。
4. **分批执行**，每一批依次：
   1. 从网关摘除（如果有路由），等待 `stop.drain`；
   2. 下发制品，agent 下载并校验；
   3. 写入新版本目录，执行 `before: start` 的任务；
   4. 切换软链接，重启服务；
   5. 等待启动检查和就绪检查通过；
   6. 挂回网关，进入下一批。
5. **失败处理**：按第 15 节的规则处理。

**只改配置、不升版本**时走同一流程，但跳过制品下发和 `when: upgrade` 的任务。

**人为改动的检测**：每次渲染都会记录文件哈希。agent 定期比对，发现有人手工改了文件时告警，界面展示差异，由操作人选择覆盖回去还是接受现状（D-29）。接受时，平台把手工改动转换为参数或补丁记录下来。下一次部署的预览中，会明确列出哪些手工改动将被覆盖。

## 17. 完整示例

### 17.1 自有服务 `system-server`

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: system-server
  version: 1.4.0
  revision: 1
  title: { zh: 系统服务 }
platforms: [linux/amd64, linux/arm64]

requires:
  db:        { provides: postgres, version: ">=15" }
  shared_db: { provides: postgres, version: ">=15" }
  cache:     { provides: redis }
  file_api:  { provides: agora-file-server, optional: true }
uses: [agora_web]

params:
  type: object
  properties:
    http_port: { type: integer, default: 48085 }
    mgmt_port: { type: integer, default: 48086 }
    jvm_heap:  { type: string, default: 768m, pattern: "^[0-9]+[mg]$" }
    workflow_enable: { type: boolean, default: true }
    jwt_keystore:
      type: file
      secret: true
      scope: site
      siteKey: agora-jwt-keystore
      generate: pkcs12
      immutable: true
      backup: required
    jwt_keystore_password:
      type: string
      secret: true
      scope: site
      siteKey: agora-jwt-keystore-password
      generate: random32
      immutable: true
      backup: required
    manifest_hmac:
      type: string
      secret: true
      scope: site
      siteKey: agora-meta-manifest-hmac
      generate: hex64
      rotate: dual
      backup: required
    mybatis_encryptor_pwd:
      type: string
      secret: true
      scope: site
      siteKey: agora-mybatis-encryptor
      generate: random32
      immutable: true
      backup: required

runtimes:
  systemd:
    needs: [jdk21]
    artifacts:
      - src: system-server-{{ .Version }}.jar
        dest: app.jar
    files:
      - template: templates/env.tmpl
        dest: shared/env
        mode: "0600"
      - template: templates/jwt.p12.tmpl
        dest: shared/jwt/jwt.p12
        mode: "0600"
    unit:
      exec: "{{ .Needs.jdk21.home }}/bin/java -Xmx{{ .Params.jvm_heap }} -jar app.jar"
      user: agora
      env_file: shared/env
  compose:
    images:
      - ref: hbt/system-server:{{ .Version }}
        artifact: images/system-server-{{ .Version }}-{{ .Arch }}.tar
    files:
      - template: templates/env.tmpl
        dest: shared/env
        mode: "0600"
      - template: templates/jwt.p12.tmpl
        dest: shared/jwt/jwt.p12
        mode: "0600"
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml

jobs:
  - name: meta-seed
    when: [install, upgrade]
    before: start
    run:
      extract:
        artifact: procurement-meta-definition-{{ .Version }}.tar.gz
        dest: "{{ .Instance.Shared }}/meta-seeds"

resources:
  memory: { request: 1Gi, limit: 1Gi }
  cpu:    { request: "0.25", limit: "1" }

preflight:
  - port_free: "{{ .Params.http_port }}"
  - port_free: "{{ .Params.mgmt_port }}"

health:
  startup:   { http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/liveness" },  period: 5s,  failures: 36 }
  readiness: { http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/readiness" }, period: 10s, timeout: 3s, failures: 3 }
  liveness:  { http: { url: "http://127.0.0.1:{{ .Params.mgmt_port }}/actuator/health/liveness" },  period: 20s, timeout: 3s, failures: 3, action: restart }
stop:
  drain: 15s
  timeout: 60s

metrics:
  - port: "{{ .Params.mgmt_port }}"
    path: /actuator/prometheus

gateway:
  routes:
    - path: /system-api/
      port: "{{ .Params.http_port }}"

upgrade:
  from: ">=1.2.0 <1.4.0"
  rollback: switch
```

`templates/env.tmpl` 的片段：

```text
DB_URL=jdbc:postgresql://{{ hostport .Deps.db.host .Deps.db.port }}/{{ .Deps.db.database }}
DB_USERNAME={{ .Deps.db.username }}
DB_PASSWORD={{ .Deps.db.password }}
SHARED_DB_URL=jdbc:postgresql://{{ hostport .Deps.shared_db.host .Deps.shared_db.port }}/{{ .Deps.shared_db.database }}
REDIS_HOST={{ .Deps.cache.host }}
REDIS_PORT={{ .Deps.cache.port }}
REDIS_PASSWORD={{ .Deps.cache.password }}
JWT_KEY_STORE=file:{{ .Instance.Shared }}/jwt/jwt.p12
JWT_KEY_STORE_PASSWORD={{ .Params.jwt_keystore_password }}
META_MANIFEST_HMAC_CURRENT_KEY={{ .Params.manifest_hmac.current }}
META_MANIFEST_HMAC_PREVIOUS_KEY={{ .Params.manifest_hmac.previous }}
MYBATIS_ENCRYPTOR_PWD={{ .Params.mybatis_encryptor_pwd }}
META_SEED_DIR={{ .Instance.Shared }}/meta-seeds
COOKIE_DOMAIN={{ .Config.agora_web.cookie_domain }}
COOKIE_SECURE={{ .Config.agora_web.cookie_secure }}
CORS_ALLOWED_ORIGINS={{ .Config.agora_web.cors_allowed_origins }}
WORKFLOW_ENABLE={{ .Params.workflow_enable }}
{{- if .Deps.file_api }}
AGORA_RPC_FILE_URL=http://{{ hostport .Deps.file_api.host .Deps.file_api.port }}
{{- end }}
```

### 17.2 中间件 Postgres

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: postgres, version: 17.5.0, revision: 1 }
platforms: [linux/amd64, linux/arm64]

params:
  type: object
  required: [superuser_password]
  properties:
    superuser_password: { type: string, secret: true, generate: random32 }
    port:     { type: integer, default: 5432 }
    data_dir: { type: string, default: /data/postgres }

outputs:
  host: "{{ .Node.ip }}"
  port: "{{ .Params.port }}"

runtimes:
  compose:
    images:
      - ref: postgres:17.5
        artifact: images/postgres-17.5-{{ .Arch }}.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml

preflight:
  - port_free: "{{ .Params.port }}"
  - disk_free: { path: "{{ .Params.data_dir }}", min: 20Gi }

health:
  readiness: { exec: { command: ["pg_isready", "-h", "127.0.0.1", "-p", "{{ .Params.port }}"] }, period: 5s, failures: 24 }
  liveness:  { tcp: { port: "{{ .Params.port }}" }, period: 20s, failures: 3, action: restart }

metrics:
  - companion: postgres-exporter
    port: 9187

bind:
  provision:
    builtin: postgres.create_database_and_user
    with: { database: "{{ .Consumer.Instance.Name }}" }
  outputs: [host, port, database, username, password]

upgrade:
  from: ">=17.0.0 <17.6.0"
  before: [backup]
  rollback: restore_required

hooks:
  backup:  { builtin: postgres.dump }
  restore: { builtin: postgres.restore }
```

### 17.3 前端静态包

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: system-web, version: 2.3.0, revision: 1 }
platforms: [linux/amd64, linux/arm64]

params:
  type: object
  properties:
    basename: { type: string, default: /system }

runtimes:
  static:
    artifacts:
      - src: system-web-{{ .Version }}.tar.gz
        dest: html/

gateway:
  routes:
    - path: "{{ .Params.basename }}/"
      static: html/
      spa_fallback: index.html
      cache:
        assets: immutable            # 带哈希的资源长缓存
        index: no-cache              # 入口文件不缓存，保证切换版本后立刻生效

health:
  readiness: { http: { url: "http://127.0.0.1:8080{{ .Params.basename }}/" }, period: 5s, failures: 6 }

upgrade:
  rollback: switch
```

`static` 运行方式没有自己的进程：制品解压到版本目录，由网关包挂载并提供服务。

**缓存策略**（D-34）：

| 文件 | 响应头 | 原因 |
|---|---|---|
| `index.html`，以及 SPA 回退返回的入口页 | `Cache-Control: no-cache` | 文件名固定，必须每次校验，切换版本后立刻生效 |
| 文件名带内容哈希的资源（`assets/*-<hash>.*`） | `Cache-Control: public, max-age=31536000, immutable` | 内容变了文件名就变，长缓存不会拿到旧内容 |
| 其他文件 | 短缓存，默认 `max-age=300` | 例如 `favicon.ico` |

**升级后保留旧版本资源**：升级后，上一版本的 `assets/` 继续保留 7 天（可配置）。网关先在当前版本目录查找资源，找不到再到上一版本目录查找，因此用户已经打开的旧页面在懒加载时不会因为文件缺失而报错。保留期满后，旧版本目录按版本保留规则清理（[07-operations.md](07-operations.md) 第 10 节）。

### 17.4 系统组件 Docker

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: docker-engine, version: 29.9.3, revision: 1 }
platforms: [linux/amd64, linux/arm64, linux/loong64]
scope: node
provides: [docker, container-runtime]

params:
  type: object
  properties:
    data_root:        { type: string, default: /data/docker }
    registry_mirrors: { type: array, items: { type: string }, default: [] }
    log_max_size:     { type: string, default: 100m }
    log_max_file:     { type: integer, default: 3 }

runtimes:
  systemd:
    artifacts:
      - src: docker-{{ .Version }}-{{ .Arch }}.tgz
        dest: bin/
        extract: true
    files:
      - template: templates/daemon.json.tmpl
        dest: shared/daemon.json           # 不写 /etc/docker，留在本地策略允许的目录内
      - template: templates/containerd.service.tmpl
        dest: units/opsx-containerd.service
    unit:
      name: opsx-docker
      exec: "{{ .Instance.Release }}/bin/dockerd --config-file {{ .Instance.Shared }}/daemon.json"

preflight:
  - kernel: ">=4.18"
  - cgroup: v2_or_v1
  - conflicts: [docker-ce, podman-docker]     # 已存在系统包时停止并提示
  - disk_free: { path: "{{ .Params.data_root }}", min: 30Gi }

health:
  readiness: { exec: { command: ["{{ .Instance.Release }}/bin/docker", "info"] }, period: 3s, failures: 20 }

upgrade:
  rollback: switch
```

loong64 的制品来自社区维护的构建，不是 Docker 官方静态包，见 [06-vendor-pipeline.md](06-vendor-pipeline.md)。

## 18. 产品版本（Bundle）

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0

components:
  postgres:      { package: postgres,      version: 17.5.0, replaceable_by_external: true }
  redis:         { package: redis,         version: 6.2.14, replaceable_by_external: true }
  system-server: { package: system-server, version: 1.4.0 }
  system-web:    { package: system-web,    version: 2.3.0, independent_rollback: true }
  edge:          { package: agora-edge,    version: 2.3.0, independent_rollback: true }

config_groups: [agora_web]

bindings:                              # 组件之间的默认绑定
  system-server:
    db: postgres
    shared_db: postgres
    cache: redis

stages:                                # 按阶段顺序部署
  - name: middleware
    components: [postgres, redis]
  - name: backend
    components: [system-server]
  - name: frontend
    components: [system-web, edge]

upgrade:
  from: [">=2.1.0 <2.3.0"]
  rollback_boundary: after_stage backend   # 越过这个阶段后，只有 independent_rollback 的组件能单独回滚

topologies:                            # 部署规模模板（D-36）
  single:                              # 1 台，用于演示和测试，没有高可用
    nodes: 1
    place:
      postgres:      { count: 1 }
      redis:         { count: 1 }
      system-server: { count: 1 }
      edge:          { count: 1 }
  small:                               # 3 台服务器
    nodes: 3
    place:
      postgres:      { count: 1 }
      redis:         { count: 1 }
      system-server: { count: 2, spread: true }
      edge:          { count: 1 }      # 入口高可用见第 12 节
  medium:                              # 6 台
    nodes: 6
    place:
      postgres:      { cluster: { master: 1, replica: 1 }, spread: true }
      redis:         { cluster: { master: 1, replica: 1, sentinel: 3 }, spread: true }
      system-server: { count: 3, spread: true }
      edge:          { count: 2, spread: true }   # 需要客户负载均衡或 keepalived，见第 12 节
```

- 安装一个产品版本，会生成一条站点级的「已安装产品」记录和一组 `Deployment`。
- 升级产品版本时，按 `stages` 顺序逐个阶段升级。每个阶段内部按第 16 节的流程执行。
- `replaceable_by_external: true` 表示这个组件可以用外部服务替代，例如改用客户自己的 Postgres 集群。
- 部署规模模板只是起点，安装向导中可以调整每个组件的数量和位置。

### 18.1 跨服务回滚（D-31）

- **越过 `rollback_boundary` 之前失败**：所有已升级的组件按各自的 `rollback` 方式退回。
- **越过之后失败**：
  - 声明了 `independent_rollback: true` 的组件可以单独回滚。发布方声明这一项，表示保证该组件的旧版本与其他组件的新版本兼容，例如前端退回旧版本后仍能调用新版本后端的接口；
  - 其他组件只能修复后继续，或者恢复备份。
- **从失败的阶段继续**：修复问题后，可以从失败的阶段重新执行，已经成功的阶段不重复执行。
- **界面呈现**：升级计划以时间线展示各阶段，回滚边界在时间线上标出。越过边界后，界面只为允许单独回滚的组件显示回滚按钮，并提示其余组件的处理方式。

### 18.2 依赖外部服务时的升级前备份（D-35）

组件在 `upgrade.before` 中声明了 `backup`，而它绑定的是外部服务时，平台无法代为备份：

1. 升级流程暂停在「等待备份确认」状态，列出需要备份的外部服务和库名。
2. 由客户方人员确认已完成备份，并填写备份标识（如备份文件名或备份系统中的编号）。
3. 确认结果记入审计，流程继续。

确认人需要具有 `deployment.confirm_backup` 权限，可以授予客户 DBA。
- `replaceable_by_external: true` 表示这个组件可以用外部服务替代，例如改用客户自己的 Postgres 集群。

## 19. 部署实例

```yaml
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Deployment
metadata: { name: system-server }
package: { name: system-server, version: 1.4.0 }
runtime: systemd
targets: { group: app }                # 也可以用机器列表或标签
replicas: 2
bind:
  db: customer-pg                      # 绑定到外部服务
  shared_db: customer-pg
  cache: redis
values:
  jvm_heap: 768m
rollout:
  batch: 1
  max_failures: 0
```

## 20. 校验规则

出包和导入时都会执行以下检查，任何一项失败都拒绝：

1. 所有模板都能用默认参数和示例依赖渲染成功。
2. `artifacts.lock` 中每个架构的制品都存在，sha256 一致。
3. 声明了 `scope: site` 的参数必须带 `siteKey`；同一个 `siteKey` 在不同包里的类型和生成方式必须一致。
4. `immutable: true` 的参数不能有 `rotate`。
5. 至少声明一种运行方式和就绪检查。
6. 含 `scripts/` 的包必须签名。
7. 网关路由在同一个产品版本内不能冲突（第 12 节）。
8. 声明 `independent_rollback: true` 的组件，其包必须是 `rollback: switch`。

## 21. 与 Kubernetes 清单的关系

agora 在云上用 Kubernetes，私有化用本格式，同一个服务会有两份部署定义。如果给其中一份加了环境变量、另一份忘了加，客户现场就会启动失败。

M2 先在 CI 中检查两边是否一致，不一致就让构建失败；两份定义各自维护（D-28）。检查内容见 [06-vendor-pipeline.md](06-vendor-pipeline.md) 第 3 节。以后根据维护成本，再决定是否以安装包为源头生成 Kubernetes 清单。

## 22. 待定项

本文的待定项均已确定。全部待定项见 [09-open-issues.md](09-open-issues.md)。
