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

1. 查看初始化令牌：`sudo journalctl -u opsx | grep "Initialization token"`。
2. 浏览器访问 `https://<advertise>/init` 设置管理员密码并开启 TOTP 二次验证。
3. **立即离线备份主密钥**：

```bash
sudo chmod 0600 /etc/opsx/server/master.key
# 使用口令加密导出主密钥用于离线保管：
sudo /opt/opsx/bin/opsx key export --master-key-file /etc/opsx/server/master.key --out master-key-custody.enc
```

---

## 4. 控制面升级 SOP

1. 在控制台「系统设置 → 控制面备份」执行一次手动备份（并记下备份路径），或执行 `opsx backup create`。
2. 校验备份包与审计哈希链（`POST /api/v1/audit/verify`）。
3. 替换二进制并平滑重启：

```bash
sudo install -m 0755 ./opsx-linux-amd64 /opt/opsx/bin/opsx.new
sudo mv -f /opt/opsx/bin/opsx.new /opt/opsx/bin/opsx
sudo systemctl restart opsx
curl -k https://127.0.0.1:8443/readyz
```

4. 检查新版本与状态：`/opt/opsx/bin/opsx version` 及 `systemctl status opsx`。

---

## 5. 备份与灾备恢复 SOP

### 5.1 常规备份（内嵌 SQLite 模式）

- 控制面支持在 Web「系统设置 → 控制面备份」手动触发或开启每日定时备份；归档内包含一致性 SQLite 快照（`VACUUM INTO`）、`tsdb/`、`artifacts/` 以及带每文件 SHA-256 的 `manifest.json`（**不含 `master.key`**）。
- **外置 PostgreSQL 模式（`OPSX_META_DSN`）**：请使用 `pg_dump` 备份元数据数据库，并同步备份 `/var/lib/opsx/server/artifacts/` 与 `/etc/opsx/server/master.key`。

### 5.2 恢复演练与正式恢复

```bash
# 1. 停止控制面（避免并发写入）
sudo systemctl stop opsx

# 2. 执行恢复（内部先同盘暂存校验再原子切换，不会中途损毁线上文件）
sudo /opt/opsx/bin/opsx backup restore \
  --archive /var/lib/opsx/server/backups/opsx-backup-YYYYMMDD-HHmmss.tar.gz \
  --data-dir /var/lib/opsx/server \
  --master-key-file /etc/opsx/server/master.key

# 3. 启动并校验就绪与审计链
sudo systemctl start opsx
curl -k https://127.0.0.1:8443/readyz
```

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
