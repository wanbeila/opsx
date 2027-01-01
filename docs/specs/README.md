# opsx 规格总览

> 状态：草案 v0.1 · 更新：2026-11-17 · 项目名 opsx，仓库 `suaniao-tech/opsx`，`apiVersion` 组名 `opsx.suaniao.tech`（D-56）

opsx 是一个面向私有化交付的轻量运维平台：一个控制面加每台服务器上的一个 agent，用来纳管多台服务器、维护环境与中间件、部署和升级业务服务（systemd 或 docker compose 两种方式），并接收主机、中间件和业务应用的监控指标。项目计划以 Apache-2.0 开源。

## 背景

agora 平台需要部署到客户机房。客户环境的典型特征是：内网、经常不能访问外网、操作系统和 CPU 多样（麒麟、统信、openEuler；amd64、arm64、loong64），客户方通常没有专职的平台团队。

调研过的现成方案都只覆盖一部分需求：

| 方案 | 不满足的地方 |
|---|---|
| Ansible + Semaphore Community | 能用，但只是「跑剧本」，没有产品、版本、授权、监控的模型；作为过渡方案继续使用 |
| AWX | 要 Kubernetes、PostgreSQL、Redis；2024-07 之后暂停发版 |
| 1Panel 社区版 | 单机面板；多机管理、内网代理、纯离线适配在付费版；只管容器；GPL-3.0 |
| Coolify、Dokploy | 目标机必须有 Docker，不能部署 systemd 服务；交付模型是 Git 构建 |
| Komodo | 只管容器；Rust 二开门槛高；GPL-3.0 |

因此决定自研，详见 [00-decisions.md](00-decisions.md)。平台做出来之前，现有客户继续用 Ansible + Semaphore Community 交付。

## 目标

1. **产品本身足够轻**：控制面和 agent 各是一个二进制，没有外部依赖，一条命令启动。
2. **纳管多台服务器**：维护服务器环境，查看监控指标。
3. **维护常用中间件**：Docker、containerd、MySQL、PostgreSQL、Redis、Nginx 等，能管理版本，能把容器运行时批量分发到各台服务器。
4. **安全性足够高**：任何单点失守都不应直接变成「所有服务器的 root」。
5. **对服务器侵入少**：一个二进制、一个 systemd 服务、三个固定目录。
6. **接收监控数据**：Spring Boot 等应用暴露的指标可以直接接入。
7. **部署和升级业务服务**：同时支持 systemd 原生部署和 docker compose，带健康检查和回滚。
8. **维护自有产品的授权**：签发记录、下发、到期提醒。
9. **完全免费开源**。

## 非目标

- 不做 Kubernetes 平台，不做 CI 系统。
- 不做完整的日志平台、CMDB、堡垒机。实时日志查看和带审计的终端除外。
- 不负责操作系统补丁和内核升级，只报告软件包版本和已知漏洞（D-53）。
- 不支持 Windows 服务器。

## 术语

| 术语 | 含义 |
|---|---|
| 站点（Site） | 一个客户现场。每个站点独立安装一套控制面 |
| 控制面（Control Plane） | 站点内的管理端：界面、API、任务引擎、制品库、时序库、审计 |
| agent | 每台被管服务器上的常驻程序，主动连回控制面 |
| 中继（Relay） | 部署在隔离网段内、替其他 agent 转发连接并缓存制品的节点 |
| 包（Package） | 一个软件某个版本的完整描述：参数、运行方式、健康检查、升级规则 |
| 产品版本（Bundle） | 一组包的版本组合及部署顺序，例如「agora 2.3」 |
| 部署（Deployment） | 把某个包以某种运行方式、某组参数装到某些服务器上的声明 |
| 实例（Instance） | 部署在服务器上实际运行的结果 |
| 外部服务（ExternalService） | 客户已有、平台只登记不运维的资源，例如客户自己的数据库集群 |
| 制品（Artifact） | jar、镜像 tar、二进制包等文件，按 sha256 寻址 |
| 离线包（Offline Bundle） | 包清单、制品、签名、许可证清单打在一起的可导入文件 |
| 站点级密钥 | 每个站点首次安装时生成一次、永不重新生成的密钥材料，如 JWT 密钥库 |
| 本地策略（Policy） | 每台服务器上限制 agent 行为的配置，只能在本机修改 |
| 受信发布者 | 本地策略中登记的包签名公钥，只有它们签名的包才能带脚本 |
| 厂商侧 | 你们公司内部：CI、包仓库、签名、授权签发 |

## 文档索引

单机生产 P0 从[部署与监控规格](../superpowers/specs/2027-01-01-opsx-p0-readiness-design.md)开始，按[实施计划](../superpowers/plans/2027-01-01-opsx-p0-readiness.md)分项验证，用[Linux 验收表](../acceptance/opsx-p0-linux.md)记录同一候选包的结果。

| 文件 | 内容 |
|---|---|
| [00-decisions.md](00-decisions.md) | 关键决策：结论、理由、被否掉的选项 |
| [01-architecture.md](01-architecture.md) | 总体架构、部署拓扑、低侵入承诺、功能清单、路线图 |
| [02-agent-protocol.md](02-agent-protocol.md) | agent 与控制面的通信协议 |
| [03-package-format.md](03-package-format.md) | 包、产品版本、部署、外部服务的清单格式 |
| [04-security-model.md](04-security-model.md) | 威胁模型、密钥、身份、本地策略、审计、等保与国密 |
| [05-licensing.md](05-licensing.md) | 产品授权（草案） |
| [06-vendor-pipeline.md](06-vendor-pipeline.md) | 厂商侧出包、签名、离线包、合规、信创制品来源 |
| [07-operations.md](07-operations.md) | 运维功能：监控、告警、日志、备份、基线、诊断等 |
| [08-delivery-walkthrough.md](08-delivery-walkthrough.md) | 一次完整私有化交付的纸面演练 |
| [09-open-issues.md](09-open-issues.md) | 待定项和漏项跟踪表 |

## 阅读顺序

第一次阅读按 README → 00 → 01 → 08 的顺序，先建立整体印象；开发时再按模块查阅 02 到 07。所有未决事项统一记在 09，其他文件里出现的「待定」都在那里有编号。
