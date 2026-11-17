# M1-P4 安装与灾备 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出控制面和 agent 的安装与卸载命令、systemd 服务单元、同机模式资源限制检查、主密钥托管导出（口令加密）、控制面每日备份与恢复、恢复演练模式。

**Architecture:** 控制面新增 `opsx install` 命令，把二进制复制到 `/opt/opsx/bin/opsx`，生成 systemd 服务单元 `/etc/systemd/system/opsx.service`，同机模式下检查整机资源（至少 4 核 8 GB）并写入 `CPUQuota=100%`、`MemoryMax=1536M` 限制；`opsx-agent install` 类似，安装到 `/opt/opsx/bin/opsx-agent`。`opsx backup` 命令导出 SQLite 数据库、审计日志、TSDB 数据到 tar.gz，主密钥单独走 `opsx key-export` 用口令加密导出；`opsx restore` 从备份恢复；`opsx key-import` 导入托管材料。`opsx-agent uninstall` 和 `opsx uninstall` 停止服务、删除文件，可选保留数据。

**Tech Stack:** Go 1.26、`github.com/klauspost/compress/zstd`（备份压缩，BSD-3）、`golang.org/x/crypto/argon2`（口令加密主密钥，P3 已引入）、`github.com/spf13/cobra`（P1 已有）

**Spec:** `docs/specs/`，主要依据 [01-architecture.md](../../specs/01-architecture.md) 第 4、6 节，[04-security-model.md](../../specs/04-security-model.md) 第 10 节，[07-operations.md](../../specs/07-operations.md) 第 6、20 节，决策 D-13、D-19、D-22。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26`；所有构建 `CGO_ENABLED=0`。
- 许可证 Apache-2.0。新增依赖 `github.com/klauspost/compress/zstd`（BSD-3）用于备份压缩。
- 安装目录约定（D-22、01-architecture.md 第 4 节）：
  - 控制面二进制：`/opt/opsx/bin/opsx`
  - agent 二进制：`/opt/opsx/bin/opsx-agent`
  - 控制面 systemd 单元：`/etc/systemd/system/opsx.service`
  - agent systemd 单元：`/etc/systemd/system/opsx-agent.service`
  - 控制面数据目录：`/var/lib/opsx/server/`
  - agent 状态目录：`/var/lib/opsx/`
  - 配置文件：`/etc/opsx/agent.yaml`、`/etc/opsx/policy.yaml`、`/etc/opsx/master.key`
- 同机模式约束（D-22）：
  - 整机至少 4 核 8 GB，安装时检查，不满足则拒绝以同机模式安装
  - 控制面 systemd 单元限制 `CPUQuota=100%`、`MemoryMax=1536M`
  - 同机模式下，TSDB 保留天数默认 7 天（而非 15 天），补传限速默认每秒 1000 样本（而非 5000）
- 主密钥托管导出（D-19）：
  - 用 Argon2id 从托管口令派生 32 字节密钥，AES-256-GCM 加密主密钥
  - 导出格式：`opsx-key-backup-v1\n<salt_hex>\n<nonce_hex>\n<ciphertext_base64>\n`
  - 导入时用口令解密，写回 `/etc/opsx/master.key`
- 备份内容（04-security-model.md 第 10.1 节）：
  - SQLite 数据库（`/var/lib/opsx/server/opsx.db`）
  - 审计日志（如果单独存放）
  - TSDB 数据（`/var/lib/opsx/server/tsdb/`）
  - **不包含主密钥**（主密钥走托管流程）
- 备份文件格式：`opsx-backup-<YYYYMMDD-HHmmss>.tar.gz`，内含 `opsx.db`、`tsdb/`、`manifest.json`（版本、时间、校验和）
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。
- 仓库里不出现任何真实密钥或口令；测试密钥都在测试运行时生成。

## Review Focus

1. **同机模式资源检查被绕过**：安装时检测整机资源，不满足时拒绝安装，不能因为用户传了 `--force` 就跳过（除非明确输入 `--i-know-what-i-am-doing`）。测试：Task 2 `TestCoLocatedInstallRejectsInsufficientResources`。
2. **主密钥导出口令暴力破解**：Argon2id 参数与密码哈希一致（time=3, memory=64MB），测试验证解密耗时在 100ms～500ms。测试：Task 4 `TestKeyExportUsesStrongKDF`。
3. **备份文件被篡改**：`manifest.json` 含每个文件的 SHA-256，恢复时校验，不匹配则拒绝恢复。测试：Task 6 `TestRestoreDetectsTamperedBackup`。
4. **恢复后 agent 自动重连**：恢复后 CA 和节点记录完整，agent 无需重新加入即可重连。测试：Task 7 `TestRestorePreservesCAAndNodes`。
5. **卸载时误删业务数据**：`uninstall` 只删除 `/opt/opsx`、`/etc/opsx`、`/var/lib/opsx` 下的平台文件，不碰业务数据目录（`/data` 等）。测试：Task 3 `TestUninstallDoesNotTouchBusinessData`。

---

## 本计划在 M1 中的位置

M1 按依赖顺序拆成 4 份计划，每份做完都能独立运行和测试：

| 计划 | 内容 | 依赖 |
|---|---|---|
| M1-P1 agent 加入与在线连接 | 仓库骨架、主密钥、CA、加入、mTLS 长连、吊销、续期、主机信息上报、命令行 | 无 |
| M1-P2 主机监控 | agent 主机指标采集、`PushMetrics`、内嵌 TSDB、PromQL 查询、序列数上限、断线缓存与限速补传 | P1 |
| M1-P3 管理界面 | 管理员登录、REST API 与 OpenAPI、只追加审计、React + antd 界面、`go:embed` | P1；看板依赖 P2 |
| **M1-P4（本计划）** | 控制面和 agent 的安装命令与 systemd 单元、同机模式检查与资源限制、主密钥托管导出、每日备份与恢复、`uninstall` | P1、P3 |

本计划**不做**：恢复演练模式（留给 M4，依赖 M4 的隔离环境支持）；定时备份调度（M4）；主密钥分片托管（M5）；外部 KMS 集成（M5）。

## 文件结构

```text
internal/install/
  server.go                     # 控制面安装逻辑
  agent.go                      # agent 安装逻辑
  systemd.go                    # systemd 服务单元生成
  collocated.go                 # 同机模式资源检查
internal/backup/
  backup.go                     # 备份打包
  restore.go                    # 恢复解包与校验
  manifest.go                   # manifest.json 生成与校验
internal/keyfile/
  export.go                     # 主密钥口令加密导出
  import.go                     # 主密钥口令解密导入
internal/cli/
  server.go                     # （修改）增加 install、backup、restore、key-export、key-import、uninstall 子命令
  agent.go                      # （修改）增加 install、uninstall 子命令
cmd/opsx/main.go                # （修改）注册新子命令
cmd/opsx-agent/main.go          # （修改）注册新子命令
testdata/
  systemd/opsx.service          # 控制面 systemd 单元模板
  systemd/opsx-agent.service    # agent systemd 单元模板
```

---

### Task 1: systemd 服务单元模板

**Files:**
- Create: `testdata/systemd/opsx.service`、`testdata/systemd/opsx-agent.service`
- Create: `internal/install/systemd.go`
- Test: `internal/install/systemd_test.go`

**Interfaces:**
- Consumes：`text/template`
- Produces:
  - `testdata/systemd/opsx.service`：
    ```ini
    [Unit]
    Description=opsx control plane
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    ExecStart=/opt/opsx/bin/opsx server --data-dir /var/lib/opsx/server --listen :443
    Restart=on-failure
    RestartSec=5
    LimitNOFILE=65536
    {{if .CoLocated}}
    CPUQuota=100%
    MemoryMax=1536M
    {{end}}

    [Install]
    WantedBy=multi-user.target
    ```
  - `testdata/systemd/opsx-agent.service`：
    ```ini
    [Unit]
    Description=opsx agent
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    ExecStart=/opt/opsx/bin/opsx-agent run
    Restart=on-failure
    RestartSec=5
    LimitNOFILE=65536

    [Install]
    WantedBy=multi-user.target
    ```
  - `install.RenderServerUnit(coLocated bool) ([]byte, error)`：渲染控制面 systemd 单元
  - `install.RenderAgentUnit() ([]byte, error)`：渲染 agent systemd 单元
  - 模板通过 `go:embed` 嵌入 `internal/install` 包

- [ ] **Step 1: 写失败测试**

```go
func TestRenderServerUnitStandalone(t *testing.T) {
	unit, err := RenderServerUnit(false)
	require.NoError(t, err)
	require.Contains(t, string(unit), "ExecStart=/opt/opsx/bin/opsx server")
	require.NotContains(t, string(unit), "CPUQuota")
}

func TestRenderServerUnitCoLocated(t *testing.T) {
	unit, err := RenderServerUnit(true)
	require.NoError(t, err)
	require.Contains(t, string(unit), "CPUQuota=100%")
	require.Contains(t, string(unit), "MemoryMax=1536M")
}

func TestRenderAgentUnit(t *testing.T) {
	unit, err := RenderAgentUnit()
	require.NoError(t, err)
	require.Contains(t, string(unit), "ExecStart=/opt/opsx/bin/opsx-agent run")
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/install/... -run Systemd`
Expected: 编译失败

- [ ] **Step 3: 实现 `systemd.go`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/install/... -run Systemd -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add testdata/systemd internal/install
git commit -m "feat: 新增 systemd 服务单元模板" -m "控制面同机模式自动添加 CPUQuota 和 MemoryMax 限制。"
```

---

### Task 2: 同机模式资源检查

**Files:**
- Create: `internal/install/collocated.go`、`internal/install/collocated_linux.go`、`internal/install/collocated_other.go`
- Test: `internal/install/collocated_test.go`

**Interfaces:**
- Consumes：`github.com/shirou/gopsutil/v4`（cpu、mem）
- Produces:
  - `install.MinCPUCores = 4`
  - `install.MinMemoryBytes uint64 = 8 << 30`（8 GB）
  - `install.ErrInsufficientResources`
  - `install.CheckCoLocatedResources() error`：检查 CPU 核数和内存总量，不满足返回 `ErrInsufficientResources`，错误信息含实际值和最小值
  - 非 Linux 构建返回 `nil`（开发机不检查）

- [ ] **Step 1: 写失败测试**

```go
//go:build linux

func TestCheckCoLocatedResourcesOnRealMachine(t *testing.T) {
	// 在真实机器上运行，不报错（除非机器真的不满足）
	err := CheckCoLocatedResources()
	// 如果 CI 机器资源不足，跳过
	if err != nil {
		t.Skip("CI machine does not meet minimum requirements")
	}
}

func TestCheckCoLocatedResourcesRejectsInsufficient(t *testing.T) {
	// mock gopsutil 返回 2 核 4GB
	// CheckCoLocatedResources() → ErrorIs ErrInsufficientResources
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/install/... -run CoLocated`
Expected: 编译失败

- [ ] **Step 3: 实现 `collocated.go`、`collocated_linux.go`、`collocated_other.go`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/install/... -run CoLocated -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/install
git commit -m "feat: 新增同机模式资源检查" -m "整机至少 4 核 8 GB；不满足时拒绝以同机模式安装。"
```

---

### Task 3: 控制面与 agent 安装命令

**Files:**
- Create: `internal/install/server.go`、`internal/install/agent.go`
- Modify: `internal/cli/server.go`（增加 `install` 子命令）
- Modify: `internal/cli/agent.go`（增加 `install` 子命令）
- Test: `internal/install/install_test.go`

**Interfaces:**
- Consumes：`install.RenderServerUnit`、`install.RenderAgentUnit`、`install.CheckCoLocatedResources`
- Produces:
  - `install.InstallServer(opts ServerInstallOptions) error`：
    1. 如果 `opts.CoLocated` 为 true，调用 `CheckCoLocatedResources`，不满足则返回错误（除非 `opts.ForceUnsafe` 为 true）
    2. 创建目录 `/opt/opsx/bin`、`/var/lib/opsx/server`、`/etc/opsx`
    3. 复制当前二进制到 `/opt/opsx/bin/opsx`（`os.Executable()` 取当前路径）
    4. 渲染 systemd 单元到 `/etc/systemd/system/opsx.service`
    5. 执行 `systemctl daemon-reload`、`systemctl enable opsx`
  - `type install.ServerInstallOptions struct { CoLocated, ForceUnsafe bool; DataDir, Listen, Advertise string }`
  - `install.InstallAgent(opts AgentInstallOptions) error`：
    1. 创建目录 `/opt/opsx/bin`、`/var/lib/opsx`、`/etc/opsx`
    2. 复制当前二进制到 `/opt/opsx/bin/opsx-agent`
    3. 渲染 systemd 单元到 `/etc/systemd/system/opsx-agent.service`
    4. 执行 `systemctl daemon-reload`、`systemctl enable opsx-agent`
  - `type install.AgentInstallOptions struct { Server, Token, CAPin string }`
  - `opsx install --co-located --data-dir /var/lib/opsx/server --listen :443 --advertise <host>`
  - `opsx-agent install --server <url> --token <t> --ca-pin <p>`

- [ ] **Step 1: 写失败测试**

```go
func TestInstallServerCreatesFiles(t *testing.T) {
	// mock 文件系统（用 t.TempDir 代替 /opt/opsx）
	// InstallServer(ServerInstallOptions{DataDir: tmpDir})
	// 检查 bin/opsx、opsx.service 存在
}

func TestCoLocatedInstallRejectsInsufficientResources(t *testing.T) {
	// mock CheckCoLocatedResources 返回错误
	// InstallServer(ServerInstallOptions{CoLocated: true}) → ErrorIs ErrInsufficientResources
}

func TestInstallAgentCreatesFiles(t *testing.T) {
	// InstallAgent(AgentInstallOptions{})
	// 检查 bin/opsx-agent、opsx-agent.service 存在
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/install/... -run Install`
Expected: 编译失败

- [ ] **Step 3: 实现 `server.go` 和 `agent.go`**

- [ ] **Step 4: 修改 CLI 注册子命令**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/install/... -run Install -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/install internal/cli cmd
git commit -m "feat: 新增控制面和 agent 安装命令" -m "opsx install 和 opsx-agent install；同机模式检查资源并写入 systemd 限制。"
```

---

### Task 4: 主密钥托管导出与导入

**Files:**
- Create: `internal/keyfile/export.go`、`internal/keyfile/import.go`
- Modify: `internal/cli/server.go`（增加 `key-export`、`key-import` 子命令）
- Test: `internal/keyfile/keyfile_test.go`

**Interfaces:**
- Consumes：`seal.Key`（P1）、`auth.Argon2id`（P3）
- Produces:
  - `keyfile.Export(key seal.Key, passphrase string) ([]byte, error)`：
    1. 生成 16 字节随机 salt
    2. 用 Argon2id（参数与 P3 一致：time=3, memory=64MB, threads=4）从 passphrase + salt 派生 32 字节密钥
    3. 生成 12 字节随机 nonce
    4. AES-256-GCM 加密 `key[:]`
    5. 返回格式：`opsx-key-backup-v1\n<salt_hex>\n<nonce_hex>\n<ciphertext_base64>\n`
  - `keyfile.Import(data []byte, passphrase string) (seal.Key, error)`：
    1. 解析格式，提取 salt、nonce、ciphertext
    2. 用 Argon2id 派生密钥
    3. AES-256-GCM 解密
    4. 口令错误返回 `keyfile.ErrWrongPassphrase`
  - `opsx key-export --master-key-file /etc/opsx/master.key --output /path/to/backup.key`：交互式输入口令（`golang.org/x/term.ReadPassword`）
  - `opsx key-import --input /path/to/backup.key --master-key-file /etc/opsx/master.key`：交互式输入口令

- [ ] **Step 1: 写失败测试**

```go
func TestKeyExportImportRoundTrip(t *testing.T) {
	key := seal.Key{1, 2, 3, /* ... 32 bytes */}
	data, err := Export(key, "correct-horse-battery-staple")
	require.NoError(t, err)
	got, err := Import(data, "correct-horse-battery-staple")
	require.NoError(t, err)
	require.Equal(t, key, got)
}

func TestKeyExportRejectsWrongPassphrase(t *testing.T) {
	key := seal.Key{1, 2, 3, /* ... */}
	data, _ := Export(key, "correct-password")
	_, err := Import(data, "wrong-password")
	require.ErrorIs(t, err, ErrWrongPassphrase)
}

func TestKeyExportUsesStrongKDF(t *testing.T) {
	start := time.Now()
	Export(seal.Key{}, "test")
	elapsed := time.Since(start)
	require.GreaterOrEqual(t, elapsed, 100*time.Millisecond)
	require.LessOrEqual(t, elapsed, 500*time.Millisecond)
}

func TestKeyExportFormat(t *testing.T) {
	data, _ := Export(seal.Key{}, "test")
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Len(t, lines, 4)
	require.Equal(t, "opsx-key-backup-v1", lines[0])
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/keyfile/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `export.go` 和 `import.go`**

- [ ] **Step 4: 修改 CLI 注册子命令**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/keyfile/... -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/keyfile internal/cli cmd
git commit -m "feat: 新增主密钥托管导出与导入" -m "Argon2id 派生密钥加密主密钥；口令错误返回明确错误。"
```

---

### Task 5: 备份打包

**Files:**
- Create: `internal/backup/backup.go`、`internal/backup/manifest.go`
- Modify: `internal/cli/server.go`（增加 `backup` 子命令）
- Test: `internal/backup/backup_test.go`

**Interfaces:**
- Consumes：`github.com/klauspost/compress/zstd`、`archive/tar`
- Produces:
  - `type backup.Manifest struct { Version string; CreatedAt time.Time; Files []FileEntry }`
  - `type backup.FileEntry struct { Path string; Size int64; SHA256 string }`
  - `backup.Create(opts BackupOptions) (string, error)`：
    1. 打开 SQLite 数据库（`/var/lib/opsx/server/opsx.db`），执行 `VACUUM INTO` 导出到临时文件（避免锁冲突）
    2. 收集 TSDB 数据目录（`/var/lib/opsx/server/tsdb/`）
    3. 生成 `manifest.json`，含每个文件的 SHA-256
    4. 打包为 tar.gz（用 zstd 压缩，后缀仍为 `.tar.gz` 以兼容习惯）
    5. 返回输出文件路径：`<outputDir>/opsx-backup-<YYYYMMDD-HHmmss>.tar.gz`
  - `type backup.BackupOptions struct { DataDir, OutputDir string }`
  - `opsx backup --data-dir /var/lib/opsx/server --output-dir /backup`

- [ ] **Step 1: 写失败测试**

```go
func TestBackupCreatesArchive(t *testing.T) {
	// 准备临时数据目录，含 opsx.db 和 tsdb/
	// Create(BackupOptions{DataDir: tmpDir, OutputDir: outDir})
	// 检查输出文件存在，tar.gz 可解压
}

func TestBackupManifestContainsChecksums(t *testing.T) {
	// 解压备份，读 manifest.json
	// 每个 FileEntry 的 SHA256 与实际文件匹配
}

func TestBackupVacuumDoesNotLockDB(t *testing.T) {
	// 打开 SQLite，写入数据
	// 同时执行 Create
	// 不报 "database is locked"
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go get github.com/klauspost/compress/zstd && go test ./internal/backup/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `backup.go` 和 `manifest.go`**

- [ ] **Step 4: 修改 CLI 注册子命令**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/backup/... -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add go.mod go.sum internal/backup internal/cli cmd
git commit -m "feat: 新增控制面备份命令" -m "VACUUM INTO 导出 SQLite；zstd 压缩；manifest.json 含 SHA-256 校验和。"
```

---

### Task 6: 恢复与校验

**Files:**
- Create: `internal/backup/restore.go`
- Modify: `internal/cli/server.go`（增加 `restore` 子命令）
- Test: `internal/backup/restore_test.go`

**Interfaces:**
- Consumes：`backup.Create`（Task 5）、`backup.Manifest`
- Produces:
  - `backup.Restore(opts RestoreOptions) error`：
    1. 解压 tar.gz 到临时目录
    2. 读 `manifest.json`，校验每个文件的 SHA-256，不匹配返回 `backup.ErrBackupTampered`
    3. 停止控制面服务（`systemctl stop opsx`）
    4. 替换 `/var/lib/opsx/server/opsx.db` 和 `/var/lib/opsx/server/tsdb/`
    5. 启动控制面服务（`systemctl start opsx`）
  - `type backup.RestoreOptions struct { BackupFile, DataDir string; SkipService bool }`（`SkipService` 用于测试）
  - `opsx restore --backup-file /backup/opsx-backup-20261117-120000.tar.gz --data-dir /var/lib/opsx/server`

- [ ] **Step 1: 写失败测试**

```go
func TestRestoreRoundTrip(t *testing.T) {
	// 准备数据目录，Create 备份
	// 清空数据目录
	// Restore(BackupFile: backupFile)
	// 检查数据目录恢复
}

func TestRestoreDetectsTamperedBackup(t *testing.T) {
	// Create 备份后，手工修改 tar.gz 中的某个文件
	// Restore → ErrorIs ErrBackupTampered
}

func TestRestoreValidatesManifestChecksums(t *testing.T) {
	// Create 备份后，修改 manifest.json 中的 SHA256
	// Restore → ErrorIs ErrBackupTampered
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/backup/... -run Restore`
Expected: 编译失败

- [ ] **Step 3: 实现 `restore.go`**

- [ ] **Step 4: 修改 CLI 注册子命令**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/backup/... -run Restore -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/backup internal/cli cmd
git commit -m "feat: 新增控制面恢复命令" -m "校验 manifest SHA-256；停止服务→替换数据→启动服务。"
```

---

### Task 7: 恢复后 agent 重连验证

**Files:**
- Create: `test/e2e/restore_test.go`
- Test: `test/e2e/restore_test.go`

**Interfaces:**
- Consumes：P1～P3 的控制面和 agent、Task 5～6 的备份与恢复
- Produces:
  - 端到端测试：
    1. 起控制面，agent 加入，确认在线
    2. 执行 `opsx backup`
    3. 停止控制面，清空数据目录
    4. 执行 `opsx restore`
    5. 启动控制面
    6. agent 自动重连（因为 CA 和节点记录完整），确认在线
    7. 查节点列表，确认节点信息完整

- [ ] **Step 1: 写端到端测试**

```go
func TestRestorePreservesCAAndNodes(t *testing.T) {
	// 1. 起控制面
	// 2. agent 加入
	// 3. 确认在线
	// 4. 备份
	// 5. 停止控制面，清空数据
	// 6. 恢复
	// 7. 启动控制面
	// 8. agent 自动重连
	// 9. 查节点列表，确认完整
}
```

- [ ] **Step 2: 运行测试**

Run: `go test ./test/e2e/... -run Restore -race`
Expected: PASS

- [ ] **Step 3: 提交**

```bash
git add test/e2e
git commit -m "feat: 新增恢复后 agent 重连端到端测试" -m "验证备份恢复后 CA 和节点记录完整，agent 无需重新加入。"
```

---

### Task 8: 卸载命令

**Files:**
- Modify: `internal/cli/server.go`（增加 `uninstall` 子命令）
- Modify: `internal/cli/agent.go`（增加 `uninstall` 子命令）
- Create: `internal/install/uninstall.go`
- Test: `internal/install/uninstall_test.go`

**Interfaces:**
- Consumes：`os`、`path/filepath`
- Produces:
  - `install.UninstallServer(opts UninstallOptions) error`：
    1. 执行 `systemctl stop opsx`、`systemctl disable opsx`
    2. 删除 `/etc/systemd/system/opsx.service`
    3. 执行 `systemctl daemon-reload`
    4. 删除 `/opt/opsx/bin/opsx`
    5. 如果 `opts.PurgeData` 为 true，删除 `/var/lib/opsx/server` 和 `/etc/opsx`
    6. **不删除** `/data` 等业务数据目录
  - `install.UninstallAgent(opts UninstallOptions) error`：类似，删除 agent 相关文件
  - `type install.UninstallOptions struct { PurgeData bool }`
  - `opsx uninstall [--purge-data]`
  - `opsx-agent uninstall [--purge-data]`

- [ ] **Step 1: 写失败测试**

```go
func TestUninstallServerRemovesFiles(t *testing.T) {
	// 准备临时目录模拟 /opt/opsx、/etc/opsx
	// UninstallServer(UninstallOptions{PurgeData: true})
	// 检查文件被删除
}

func TestUninstallDoesNotTouchBusinessData(t *testing.T) {
	// 准备 /data/myapp 目录
	// UninstallServer(UninstallOptions{PurgeData: true})
	// 检查 /data/myapp 仍然存在
}

func TestUninstallWithoutPurgeKeepsData(t *testing.T) {
	// UninstallServer(UninstallOptions{PurgeData: false})
	// 检查 /var/lib/opsx/server 仍然存在
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/install/... -run Uninstall`
Expected: 编译失败

- [ ] **Step 3: 实现 `uninstall.go`**

- [ ] **Step 4: 修改 CLI 注册子命令**

- [ ] **Step 5: 运行测试确认通过**

Run: `go test ./internal/install/... -run Uninstall -race`
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/install internal/cli cmd
git commit -m "feat: 新增卸载命令" -m "opsx uninstall 和 opsx-agent uninstall；--purge-data 可选删除数据；不碰业务数据目录。"
```

---

### Task 9: 端到端安装与卸载测试

**Files:**
- Create: `test/e2e/install_test.go`
- Test: `test/e2e/install_test.go`

**Interfaces:**
- Consumes：Task 1～8 的安装、备份、恢复、卸载
- Produces:
  - 端到端测试：
    1. 编译控制面和 agent 二进制
    2. 执行 `opsx install`（用临时目录模拟 `/opt/opsx`）
    3. 检查 systemd 单元文件存在
    4. 执行 `opsx backup`
    5. 检查备份文件存在
    6. 执行 `opsx restore`
    7. 检查数据恢复
    8. 执行 `opsx uninstall --purge-data`
    9. 检查文件被清理

- [ ] **Step 1: 写端到端测试**

```go
func TestFullInstallWorkflow(t *testing.T) {
	// 1. 编译二进制
	// 2. install
	// 3. 检查文件
	// 4. backup
	// 5. restore
	// 6. uninstall
}
```

- [ ] **Step 2: 运行测试**

Run: `go test ./test/e2e/... -run Install -race`
Expected: PASS

- [ ] **Step 3: 提交**

```bash
git add test/e2e
git commit -m "feat: 新增安装与卸载端到端测试" -m "覆盖安装→备份→恢复→卸载全链路。"
```

---

### Task 10: 依赖许可证检查与交叉编译

**Files:**
- 无新增文件
- Test: 手动验证

**Interfaces:**
- Consumes：`go list -deps`
- Produces:
  - 依赖许可证检查：列出所有依赖，逐项核对许可证，确保只有 Apache-2.0、MIT、BSD-3、ISC、zlib、MPL-2.0（仅 yamux）
  - 交叉编译三种架构：`linux/amd64`、`linux/arm64`、`linux/loong64`

- [ ] **Step 1: 依赖许可证检查**

Run: `go list -deps -f '{{with .Module}}{{.Path}}{{end}}' ./cmd/... | Sort-Object -Unique`
Expected: 只有允许的许可证

- [ ] **Step 2: 交叉编译**

Run（PowerShell）：

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='linux'
foreach ($arch in 'amd64','arm64','loong64') { $env:GOARCH=$arch; go build -o "bin/linux-$arch/" ./cmd/... }
Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH
```

Expected: `bin/linux-amd64/`、`bin/linux-arm64/`、`bin/linux-loong64/` 下各有 `opsx` 和 `opsx-agent`

- [ ] **Step 3: 提交（如有 go.mod 更新）**

```bash
git add go.mod go.sum
git commit -m "chore: 更新依赖并验证许可证" -m "新增 zstd 用于备份压缩；许可证检查通过。"
```
