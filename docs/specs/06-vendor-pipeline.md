# 06 厂商侧发布流水线

> 状态：草案 v0.1 · 更新：2026-11-17 · 相关：[03-package-format.md](03-package-format.md)、[04-security-model.md](04-security-model.md) 第 9 节

本文描述「一次代码发布」如何变成「能交给客户现场的、已签名的离线包」。站点侧怎么导入和部署，见 [07-operations.md](07-operations.md) 和 [08-delivery-walkthrough.md](08-delivery-walkthrough.md)。

## 1. 总体流程

```mermaid
flowchart LR
  A[打 v* 标签] --> B[编译与测试]
  B --> C[多架构镜像与二进制]
  C --> D[生成安装包]
  D --> E[静态检查与一致性检查]
  E --> F[签名]
  F --> G[发布到包仓库]
  G --> H[组装产品版本]
  H --> I[按架构导出离线包]
```

| 步骤 | 产出 | 说明 |
|---|---|---|
| 编译与测试 | jar、前端 dist | 沿用现有的 GitLab CI 构建阶段 |
| 多架构镜像与二进制 | amd64、arm64 镜像；必要时 loong64 | 沿用 Kaniko，推送到华为云 SWR |
| 生成安装包 | 包目录（`package.yaml`、模板、`artifacts.lock`） | 用 `opsx pkg build` 从仓库内的包模板生成，自动填入镜像摘要和 sha256 |
| 静态检查 | 检查报告 | `opsx pkg lint`：结构、参数 schema、模板只用了白名单函数、引用的制品都存在 |
| 一致性检查 | 差异报告 | 与 `k8s/deployment.yaml` 对比环境变量、端口、探针，防止两套部署描述各自演变（第 3 节） |
| 签名 | 签名文件 | 调用受保护的签名服务，流水线本身拿不到私钥（第 4 节） |
| 发布到包仓库 | 版本化的包 | 以 OCI 制品形式推送到 SWR 或 Harbor（第 5.1 节） |
| 组装产品版本 | `agora` Bundle | 锁定各组件的包版本，见 [03-package-format.md](03-package-format.md) 第 18 节 |
| 导出离线包 | 每种架构一个离线包 | 内容见第 5 节 |

## 2. 包模板放在哪里

每个服务仓库自己维护包模板，跟随代码一起改动：

```text
system/system-server/
├── k8s/deployment.yaml        # 现有
└── opsx/                      # 新增：包模板
    ├── package.yaml
    └── templates/
        ├── env.tmpl
        └── system-server.service.tmpl
```

新增环境变量时，开发人员需要同时修改 `k8s/deployment.yaml` 和 `opsx/`。第 3 节的一致性检查会拦住忘记改其中一个的情况。

## 3. 与 Kubernetes 清单的一致性检查（D-28）

现在 `system-server` 已有一份 Kubernetes 清单。私有化部署时又多一份安装包描述，两份很容易各自演变。

检查内容：

| 对比项 | k8s 清单来源 | 安装包来源 |
|---|---|---|
| 环境变量名集合 | `env` | `templates/env.tmpl` 渲染出来的变量名 |
| 端口 | `containerPort` | `ports` |
| 探针路径和端口 | `startupProbe` 等 | `health` |
| 资源请求 | `resources` | `resources` |
| 初始化任务 | `initContainers` | `jobs` |

允许有意的差异，但需要在包模板里显式声明豁免；未声明的差异让流水线失败。

**长期方向**（D-28）：M2 只做检查，两份各自维护。以后如果维护成本明显上升，再考虑以安装包为源头生成 k8s 清单。不考虑反方向转换，因为 k8s 清单里没有站点级密钥、升级规则、回滚边界这些信息。

## 4. 签名服务

- 签名私钥放在一个独立的签名服务里，可以是一台受控的服务器，后续可接入 HSM。GitLab Runner 上不存放私钥。
- 流水线把待签名内容的摘要提交给签名服务。签名服务只接受来自受保护分支和受保护标签的请求，并记录日志。
- **三类签名密钥相互独立**：包签名、opsx 发布签名、产品授权签名（见 [05-licensing.md](05-licensing.md) 第 5 节）。

## 5. 离线包

每种 CPU 架构导出一个离线包，比如 `agora-2.3.0-linux-arm64.opsx-bundle.tar`：

```text
agora-2.3.0-linux-arm64/
├── bundle.yaml                # 产品版本描述
├── packages/                  # 各组件的安装包（已签名）
├── artifacts/                 # 镜像 tar、二进制、前端 dist、资源包
├── LICENSES/                  # 第三方许可证文本，以及源码获取说明
├── sbom/                      # 每个制品的 SBOM（SPDX 或 CycloneDX）
├── SHA256SUMS
└── SHA256SUMS.sig
```

- 离线包里**不包含 opsx 平台本身**。opsx 有自己的安装包，单独分发，版本也单独管理。
- 支持增量离线包：只包含与上一个版本相比发生变化的制品，用于升级时减小传输量。

### 5.1 包仓库（D-39）

- 包、制品和签名以 OCI 制品的形式存放，用 ORAS 推送和拉取，与镜像共用同一个仓库。
- 仓库优先用现有的华为云 SWR。落地前先验证 SWR 对非镜像 OCI 制品的支持，不支持就改用 Harbor。
- 导出离线包时，从包仓库按产品版本拉取所需的包和制品，再按第 5 节的结构打包。
- 客户站点不需要 OCI 仓库，只导入离线包。

## 6. 资源镜像转为解压类制品

`system-server` 在 Kubernetes 里用一个初始化容器，从资源镜像 `procurement-meta-definition` 复制元数据种子文件到共享目录。

私有化部署时，如果目标机器不装 Docker，就不能直接运行这个镜像。处理方式：

1. 流水线把资源镜像中的种子目录导出为 tar 包，作为普通制品记入 `artifacts.lock`。
2. 安装包中对应的任务改用 `extract` 类型，把 tar 解压到 `META_SEED_DIR` 指定的目录。

这样无论目标机器是否装了 Docker，都能用同一个安装包。

## 7. 信创环境的制品来源

| 组件 | amd64 / arm64 | loong64 | 说明 |
|---|---|---|---|
| Docker 引擎 | 官方静态二进制 | 社区项目 `loong64/docker-ce-packaging`（Apache-2.0） | 官方静态构建没有 loong64 |
| JDK | Eclipse Temurin 或毕昇 JDK | 龙芯 JDK（Loongson JDK） | 不能使用 Oracle JDK，它的许可证不允许再分发 |
| PostgreSQL、Redis、Nginx | Docker 官方镜像；也可选原生二进制 | 流水线从源码构建的原生二进制 | 多数没有 loong64 官方镜像，见下文 |
| 达梦、人大金仓 | 由客户提供 | 由客户提供 | 只作为外部服务接入：连通性检查、生成建库脚本、有 exporter 时接入监控；不提供安装包（D-52） |

**核心中间件的原生运行方式**（D-38）：

- PostgreSQL、Redis、Nginx 三个包同时提供 `compose` 和 `systemd` 两种运行方式。
- 原生二进制由流水线从上游源码构建，覆盖 amd64、arm64、loong64，与镜像使用同一上游版本，一并生成 SBOM 并做漏洞扫描。
- loong64 上默认使用原生方式；其他架构默认使用容器，客户不允许装 Docker 时可以改选原生方式。
- 其他中间件暂时只提供容器方式，有交付需求时再补充原生方式。

## 8. 第三方许可证合规

把第三方软件打进离线包交给客户，属于「再分发」，需要遵守各自的许可证：

| 组件 | 许可证 | 要求 |
|---|---|---|
| MySQL 社区版 | GPL-2.0 | 附许可证文本；提供对应源码，或者附上书面的源码获取方式 |
| PostgreSQL | PostgreSQL License | 附许可证文本 |
| Redis 6.2 / 7.2 及以下 | BSD-3-Clause | 附许可证文本。7.4 起改为 RSALv2 / SSPLv1 双许可，8.0 起增加 AGPLv3 选项，升级前需要重新评估 |
| Docker 引擎 | Apache-2.0 | 附许可证文本和 NOTICE |
| OpenJDK 构建 | GPL-2.0 加 Classpath 例外 | 附许可证文本 |

流水线自动从 SBOM 汇总许可证，生成 `LICENSES/` 目录；发现不在许可清单内的许可证就让流水线失败。

## 9. 漏洞跟踪与补丁

D-07 选择了打包静态二进制和镜像，代价是这些组件**不会**随操作系统的安全更新自动修补，漏洞跟踪的责任落在发布方身上。

- 流水线用 SBOM 做漏洞扫描（例如 Trivy 或 Grype），高危漏洞阻断发布。
- 对已发布的版本，每日用最新漏洞库重新扫描 SBOM，发现新漏洞时通知负责人。
- 补丁版本通过增量离线包下发，在站点按正常升级流程执行。

### 9.1 补丁时效（D-41）

| 等级 | 时效 |
|---|---|
| 严重 | 7 天内发布补丁版本 |
| 高危 | 30 天内发布补丁版本 |
| 中危、低危 | 随下一个常规版本 |

- 等级以 CVSS 为基础，结合漏洞在离线内网环境中是否实际可利用判定。例如，只能通过公网服务触发的漏洞，在完全离线的站点上可以降级处理。
- 评估后确认不可利用的，可以豁免，但豁免理由和评估人要记录在案，并写进该版本的版本说明。
- 时效从漏洞公开或厂商得知之日起算，以较晚者为准。

## 10. 版本号规则

| 对象 | 规则 | 例子 |
|---|---|---|
| 服务包 | 跟随服务自身版本 | `system-server` 2.3.1 |
| 中间件包 | 上游版本加包修订号 | `postgres` 17.5.0-2 |
| 产品版本（Bundle） | 产品版本号 | `agora` 2.3.0 |
| opsx 平台 | 平台自己的语义化版本 | opsx 0.4.0 |

包修订号用来区分「上游版本没变、但模板或脚本改了」的情况。

## 11. 待定项

本文的待定项均已确定。全部待定项见 [09-open-issues.md](09-open-issues.md)。
