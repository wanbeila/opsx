# opsx

面向私有化与离线机房交付的轻量运维与多模式应用交付平台（Apache-2.0）。

## 核心特性

- **零外部依赖单二进制**：控制面 `opsx` 内嵌 SQLite、轻量时序库、内容寻址制品库与 React 管理控制台，一条命令即可启动；支持切换外置 PostgreSQL 实现控制面主备高可用。
- **三种可切换应用交付模式**：
  1. **SSH 无 Agent 直连部署**：基于原生 `golang.org/x/crypto/ssh`，支持非 root `sudo`、ProxyJump 跳板机穿透、TOFU 主机指纹校验与 SHA-256 断点跳过传输，目标机零常驻进程。
  2. **仅推送部署包 / 导出离线交付包**：生成包含 `docker-compose.yml`、渲染配置、离线 OCI 容器镜像 `.tar`、`SHA256SUMS` 与幂等 `install.sh` / `upgrade.sh` / `rollback.sh` / `status.sh` 的独立交付包。
  3. **可选常驻 `opsx-agent`**：双向 mTLS + WebSocket/yamux + gRPC，支持主机/中间件/应用监控、告警、实时日志、配置漂移检测、离线批量升级及远程一键卸载（SSH ↔ Agent 双向无缝切换且保留 `node_id`）。
- **纵深安全模型**：AES-256-GCM 主密钥信封加密、本地策略双进程隔离（`opsx-agent run` / `opsx-agent exec`）、防篡改哈希链审计日志、RBAC + 节点分组作用域 + TOTP 二次验证 + 双人审批 + 三权分立。
- **多架构与信创适配**：支持 `linux/amd64`、`linux/arm64`、`linux/loong64`，Docker 引擎安装已适配 Ubuntu/Debian、Rocky/AlmaLinux、openEuler、麒麟 V10、统信 UOS（含离线静态包部署）。

## 快速开始

### 1. 构建

要求：Go 1.26+、Node.js 20+。

```bash
# 运行全量检查与测试
make test

# 编译本机控制面与 Agent
make build

# 打包多架构 Linux 发布制品（amd64 / arm64 / loong64 + SHA256SUMS）
make release VERSION=v0.1.0
```

### 2. 通过 SSH 安装或更新开发站点

在仓库根目录执行。将 `opsx-test` 换成已核验的 SSH 主机别名。

```bash
./scripts/deploy.sh opsx-test --check   # 只读预检
./scripts/deploy.sh opsx-test           # 确认后部署本地 HEAD
./scripts/deploy.sh opsx-test --status  # 查询上次任务
```

适用于单机 Linux、systemd、内置 SQLite 和文件主密钥。服务器需已有 Python 3、SQLite 和 TLS 标准库。默认首装只监听 `127.0.0.1:8443`。脚本重建前端并交叉编译控制面，升级前备份，目标制品相同且健康时跳过重启。不会定时拉取代码、更新 Agent 或替换正式渠道程序。[适用条件、首次访问和故障处理](docs/operations/production-deployment-guide.md#4-控制面升级-sop)。

### 3. Linux 控制面手工安装（systemd）

```bash
# 安装二进制、生成 /etc/opsx/server/server.env 与 /etc/systemd/system/opsx.service
sudo ./opsx install \
  --advertise 10.0.0.10:8443 \
  --listen 0.0.0.0:8443 \
  --data-dir /var/lib/opsx/server \
  --master-key-file /etc/opsx/server/master.key

sudo systemctl start opsx
sudo journalctl -u opsx -n 50 --no-pager
```

服务就绪后，在已核验的 SSH 终端执行 `sudo /opt/opsx/bin/opsx init-token --data-dir /var/lib/opsx/server`，访问 `https://<advertise>/init` 完成管理员初始化。systemd 日志只显示操作提示。

### 4. 前台直接启动（测试 / 演示）

```bash
./opsx server \
  --listen 0.0.0.0:8443 \
  --advertise 127.0.0.1:8443 \
  --data-dir /var/lib/opsx/server \
  --master-key-file /etc/opsx/server/master.key
```

## 文档导航

- **生产部署与运维 SOP**：[docs/operations/production-deployment-guide.md](docs/operations/production-deployment-guide.md)
- **真实 Linux 端到端验收清单**：[docs/acceptance/e2e-linux-checklist.md](docs/acceptance/e2e-linux-checklist.md)
- **架构与安全规格总览**：[docs/specs/README.md](docs/specs/README.md)

## 开源协议

[Apache License 2.0](LICENSE)
