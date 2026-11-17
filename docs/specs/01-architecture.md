# 01 总体架构

> 状态：草案 v0.1 · 更新：2026-11-17 · 相关：[00-decisions.md](00-decisions.md)、[02-agent-protocol.md](02-agent-protocol.md)

## 1. 部署拓扑

整个体系分两侧：厂商侧在你们公司内部，客户侧是每个站点（客户现场）各一套。两侧之间只通过离线包、授权文件这类「文件」交换，不要求网络互通。

```mermaid
flowchart LR
  subgraph Vendor["厂商侧（公司内部）"]
    CI["GitLab CI：构建 jar 与镜像"]
    PKG["出包与签名"]
    REPO["包仓库"]
    LIC["授权签发工具"]
    CI --> PKG --> REPO
  end
  subgraph Site["客户侧：一个站点"]
    CP["控制面（单个二进制）"]
    subgraph ZoneA["业务区"]
      A1["agent"]
      A2["agent"]
    end
    subgraph ZoneB["隔离区"]
      R["中继（可选）"]
      B1["agent"]
    end
    A1 -- "WebSocket，mTLS，出站 443" --> CP
    A2 --> CP
    B1 --> R --> CP
  end
  REPO -. "离线包（U 盘或内网传输）" .-> CP
  LIC -. "授权文件" .-> CP
```

- 一个站点只有一个控制面（D-14）。
- agent 只发起出站连接，没有监听端口（D-04）。
- 隔离网段里的 agent 连不到控制面时，经中继转发（见 [02-agent-protocol.md](02-agent-protocol.md) 第 9 节）。

## 2. 控制面组成

控制面是一个 Go 二进制，对外只暴露一个 HTTPS 端口，同时承载界面、API 和 agent 连接。

| 组件 | 职责 |
|---|---|
| Web 界面与 API | React + antd 前端，嵌入二进制；REST API 带 OpenAPI 文档 |
| agent 网关 | 接收 agent 的 WebSocket 连接，完成证书校验，维护每台机器的会话 |
| 任务引擎 | 把部署、升级、基线等操作拆成步骤，按批次下发，跟踪状态，处理失败 |
| 渲染器 | 用参数、依赖输出和站点配置渲染模板，生成变更计划和差异 |
| 制品库 | 按 sha256 存放 jar、镜像 tar、二进制；导入离线包时验签 |
| 时序库与告警 | 内嵌 Prometheus TSDB 和 PromQL；执行告警规则；对外提供兼容 Prometheus 的查询接口 |
| 元数据存储 | SQLite（纯 Go 驱动） |
| 审计 | 只追加的审计表，哈希链串联，可转发 syslog |
| 内置 CA | 签发 agent 证书和控制面自身证书 |

规模变大后可替换的部分：元数据换外部 PostgreSQL；监控数据经 remote_write 写到外部 VictoriaMetrics 或 Prometheus。

## 3. agent 组成

agent 也是一个 Go 二进制，以 systemd 服务运行。

| 组件 | 职责 |
|---|---|
| 连接管理 | 建立并保持到控制面的连接，断线指数退避重连 |
| 模块执行器 | 执行控制面下发的有类型操作（D-06），每一步都检查本地策略 |
| 主机采集 | 采集 CPU、内存、磁盘、网络、进程、监听端口、systemd 服务、容器等 |
| 本机抓取 | 抓取本机业务应用和 exporter 的 Prometheus 指标 |
| 本地缓存 | 断线期间缓存指标和任务事件，恢复后补传，有容量上限 |
| 本地策略 | 读取 `/etc/opsx/policy.yaml`，控制面无法修改 |
| 本地审计 | 本机另存一份执行过的操作记录 |
| 应急命令行 | 控制面不可用时，在本机执行有限的应急操作（见 [07-operations.md](07-operations.md)） |

## 4. 服务器上的目录约定

```text
/opt/opsx/
  bin/opsx-agent                 # agent 二进制
  apps/<实例名>/
    releases/<版本>-<revision>/  # 每个版本独立目录
    current -> releases/...      # 软链接指向当前版本
    shared/                      # 跨版本保留的配置、站点级密钥文件、日志
  runtimes/<组件>/<版本>/        # Docker、containerd、JDK 等系统组件
  cache/artifacts/               # 按 sha256 缓存的制品
/etc/opsx/
  agent.yaml                     # 连接配置
  policy.yaml                    # 本地策略，权限 0600
  pki/                           # agent 私钥与证书
/var/lib/opsx/
  wal/                           # 断线期间的指标与事件缓存
  audit/                         # 本地审计日志
/data/...                        # 业务数据目录，由包参数指定，不放在 releases 下
```

## 5. 低侵入承诺

这些承诺写进对外文档，作为产品约束：

1. 服务器上只有一个二进制、一个 systemd 服务，以及 `/opt/opsx`、`/etc/opsx`、`/var/lib/opsx` 三个目录。
2. 不安装内核模块，默认不启用 eBPF。
3. 除非用户显式执行任务，否则不修改任何系统配置。
4. 通过 systemd 的 `CPUQuota`、`MemoryMax` 限制 agent 自身的资源占用。
5. 平台安装的软件统一放在约定目录下，并带有归属标记。
6. 对服务器上已有的服务默认只做只读发现，接管需要用户显式操作。
7. agent 没有任何监听端口。
8. 提供 `uninstall` 命令，可以选择是否保留平台装过的软件。
9. 控制面或 agent 宕机，都不影响任何业务进程（D-13）。
10. 默认不向厂商或任何外部地址回传数据；离线模式下不检查更新。

## 6. 规模目标

压测目标（D-25）：

| 部署方式 | 控制面资源 | 服务器数 | 活跃时间序列 |
|---|---|---|---|
| 独占机器 | 4 核 8 GB | 200 台 | 50 万条 |
| 与业务同机 | 1 核 1.5 GB（D-22） | 20 台 | 按比例缩小 |

压测必须包含「全部 agent 断线 24 小时后同时恢复补传」的场景（D-17）。超出时：元数据切换外部 PostgreSQL，监控数据写到外部时序库，制品分发经中继缓存分流。

## 7. 功能清单

| 功能 | 做法 | 借用或参考 | 阶段 |
|---|---|---|---|
| 控制面安装 | 单个二进制，内嵌 SQLite 和界面 | k3s 的单二进制形态 | M1 |
| 纳管服务器 | agent 外连，加入令牌加 CA 指纹 | Teleport、k3s、Komodo v2 | M1 |
| 主机信息和监控 | agent 内置采集，控制面内嵌时序库 | gopsutil；Prometheus TSDB、PromQL | M1 |
| 实时日志查看 | 经 agent 连接流式回传 journald 和容器日志 | 自研 | M1–M2 |
| 制品库和离线包 | 本地存放，sha256 校验加签名 | 自研 | M2 |
| 最小服务器基线 | 主机名、时间同步、用户、内核参数、swap、防火墙、数据盘挂载 | Ansible 的幂等模块思路 | M2 |
| 分发 Docker、containerd | 静态二进制包加生成的 systemd 服务 | Docker 官方静态包 | M2 |
| 中间件和应用目录 | 包清单；中间件容器优先，PostgreSQL、Redis、Nginx 另提供原生方式（D-38） | 参考 1Panel 应用商店、Coolify 模板（只借鉴设计） | M3 |
| 发布自有服务 | systemd 或 compose，版本目录，健康检查，失败回滚 | Kamal、qqd 的回滚流程 | M3 |
| 产品版本 | Bundle 描述一组包的版本、顺序、迁移和回滚边界 | Helm 的 Chart 与 Release 关系 | M3 |
| 业务指标接入 | 本机抓取，接收 remote_write 和 OTLP | Grafana Alloy、Prometheus agent 模式 | M3 |
| 告警 | PromQL 规则，Webhook、钉钉、企业微信、飞书 | Prometheus 规则格式 | M3 |
| 授权 | 签发记录、下发、到期提醒 | 自研 | M3 之后 |
| 中继 | 隔离网段转发连接、缓存制品 | Teleport 代理、Portainer Edge | M3 |
| 定时备份与恢复 | 计划、保留、异地存储、校验、演练 | 自研 | M3–M4 |
| 环境基线差异检查 | 声明期望状态，检查后修正 | Ansible 的检查模式 | M4 |
| 用户、权限、二次验证 | M1 只做管理员登录 | 自研 | M1 起，M4 补全 |
| Web 终端和会话录制 | 走 agent 连接，本地策略可关闭 | Teleport、Komodo | M4 |
| 两人审批 | 高危操作 | 自研 | M4 |

运维类功能的完整说明见 [07-operations.md](07-operations.md)。

## 8. 路线图

| 阶段 | 交付内容 |
|---|---|
| M1 | 控制面单二进制；agent 加入、mTLS、吊销；主机信息上报；主机监控与仪表盘；管理员登录；只追加审计；控制面备份与密钥托管导出 |
| M2 | 任务引擎和内置模块；制品库和离线包导入；最小服务器基线；批量分发 Docker 与 containerd；实时日志 |
| M3 | 包清单和应用目录；systemd 与 compose 发布、升级、回滚；产品版本；业务指标接入；告警；包签名与受信发布者；中继 |
| M4 | 基线差异检查；Web 终端和录制；角色权限、TOTP、OIDC、LDAP；两人审批；审计哈希链和外部留底；定时备份 |
| M5 | 外部 PostgreSQL 与外部时序库；agent 升级（人工发起、分批推送、失败自动回退，D-55）；插件机制；控制面主备（D-54） |
| 开源 1.0 前 | agent 双进程（D-50） |

M1 加 M2 做完，就是一个可以独立使用的「服务器纳管 + 容器运行时分发 + 主机监控」工具，可以作为第一个开源版本发布。

**第一版（M3 结束）的验收场景**：在离线的麒麟虚拟机环境里纳管 3 台服务器；批量装好 Docker；用 compose 拉起 Postgres 和 Redis；用 systemd 部署 `system-server`；完成一次升级和一次失败回滚；在界面上看到它的 JVM 指标。

## 9. 外部依赖

| 依赖 | 用途 | 许可证 |
|---|---|---|
| `google.golang.org/grpc`、protobuf | 接口与 RPC | Apache-2.0、BSD-3 |
| `hashicorp/yamux` | 多路复用 | MPL-2.0（原样依赖可以；修改其源文件需公开改动） |
| `coder/websocket` 或 `gorilla/websocket` | WebSocket | ISC、BSD-2 |
| `prometheus/prometheus` 的 tsdb、promql 包 | 内嵌时序库与查询 | Apache-2.0 |
| `shirou/gopsutil` | 主机信息采集 | BSD-3 |
| `modernc.org/sqlite` | 纯 Go 的 SQLite | BSD-3 |
| `rancher/remotedialer`（备选） | 反向隧道参考实现 | Apache-2.0 |

只参考设计、不复制代码的项目：Komodo（GPL-3.0）、Coder（AGPL-3.0）、Teleport 社区版（AGPL-3.0）、1Panel（GPL-3.0）。
