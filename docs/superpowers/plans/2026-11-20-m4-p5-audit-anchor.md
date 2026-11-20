# M4-P5 审计留底 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 审计哈希链的链头定期写到外部文件，审计记录可以转发给 syslog，保留时长不能低于 180 天，到期的记录会被清掉。

**Architecture:** 哈希链、`VerifyChain` 和 `PurgeOlderThan` 已经存在，本计划不重做。新增一个纯函数解析保留时长，设置接口拒绝低于 180 天的值。`Maintain` 读三项设置：有锚点路径就原子写链头，有 syslog 地址就把游标之后的新记录发出去，再按生效的保留时长清理。控制面每分钟调用一次。syslog 失败不回滚已经写入的审计，游标停在最后一条成功发送的记录。

**Tech Stack:** Go 1.26、现有 `internal/audit`、`internal/api`、`internal/server`。零新增 Go module。前端 React 18 + antd 5 浅色，不新增 npm 依赖。syslog 用标准库 `net` 发 UDP 或 TCP，不用 `log/syslog`，这样 Windows 上的测试也能听一个本地端口。

**Spec:** `docs/specs/`，主要依据 [04-security-model.md](../../specs/04-security-model.md) 第 11 节。同一节的 agent 本地审计目录、终端录像和第 12 节的厂商远程协助不在本计划。OIDC、LDAP 不在本计划。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交，PowerShell here-string 传提交说明。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。Go module `github.com/suaniao-tech/opsx`。许可证白名单不变。零新增 Go module，前端不新增 npm 依赖。
- 不重做哈希链、密码、会话、CSRF、角色、TOTP、两人审批。
- 保留时长用现有的写法：整天数加 `d`（如 `180d`），或者 Go 的 `time.ParseDuration`（如 `4320h`）。低于 `180 * 24h` 拒绝。等于 180 天和更长都接受。
- 设置键放进 `settingDefaults`：`audit_anchor_file` 默认 `""`，`audit_syslog` 默认 `""`。这两个键允许空字符串，空字符串表示关闭。其余键的「不能为空」规则不变。`audit_retention` 仍然默认 `180d`。
- 游标键 `audit_syslog_cursor` 不放进 `settingDefaults`。`PUT /api/v1/settings` 见到它仍然是 400 `unknown setting: audit_syslog_cursor`。缺行表示从 0 开始转发。
- 锚点文件只有一行 `sha256:<64 hex>\n`。空链写 64 个 `0`。用同目录临时文件写完再改名，避免读到半行。父目录不存在就返回错误，不创建目录。
- syslog 地址只接受 `udp://主机:端口` 和 `tcp://主机:端口`。其他写法在保存时返回 400 `audit syslog address`。
- 转发是尽力而为。`Maintain` 在发送失败时返回错误，但锚点写入和清理仍然执行。审计记录本身的 `audit.Log` 不拨号。
- 前端浅色。不新做页面，只在现有「审计与安全」卡片上加两个输入框。
- 提交 Conventional Commits，英文前缀，中文说明。
- 不新增迁移。

本计划明确不做：

- agent 上的 `/var/lib/opsx/audit/`。
- 终端、终端录像、厂商远程协助账号。
- 把 syslog 失败变成用户请求失败。
- 改哈希算法，或在清理之后重算剩余记录的 `prev_hash`。`VerifyChain` 已经把最老一条的 `prev_hash` 当作锚。

## Review Focus

1. **把保留改成 90 天**：`PUT /api/v1/settings` 返回 400，库里的 `audit_retention` 仍是原来的值——`TestAuditRetentionFloor`（Task 1）。
2. **锚点写到一半**：写完之后文件内容能被一次读完，并且等于当前链头；父目录不存在时文件不会出现在别的路径——`TestWriteAnchorReplacesHead`（Task 2）。
3. **syslog 地址为空仍去连**：地址是空字符串时 `DialForwarder` 返回 nil，不拨号——`TestDialForwarderOff`（Task 3）。
4. **对端没人听**：记录已经在库里，`Maintain` 返回错误，游标不变，下一次对端起来之后从同一条接着发——`TestForwardRetriesAfterDialError`（Task 3）。
5. **在系统设置里改游标**：`PUT` 带 `audit_syslog_cursor` 返回 400，游标不变——`TestSettingsCannotCarrySyslogCursor`（Task 4）。

---

## 文件结构

```text
internal/audit/anchor.go                 # 保留时长、链头、锚点文件、syslog
internal/audit/anchor_test.go
internal/api/settings.go                 # （修改）两个新键、180 天下限、空值例外
internal/api/settings_audit_test.go
internal/server/server.go                # （修改）每分钟调用 Maintain
web/src/pages/Settings.tsx               # （修改）两个输入框
test/e2e/audit_anchor_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M4-P5 审计留底实施计划`。之后每个 Task 的提交不再带上它。

## 接口

```go
func ParseRetention(s string) (time.Duration, error)
func ParseSyslogAddr(addr string) error
func ChainHead(ctx context.Context, st *store.Store) ([]byte, error)
func WriteAnchor(path string, head []byte) error
func FormatSyslog(e StoredEntry) string
func DialForwarder(addr string) (io.WriteCloser, error)
func ForwardNew(ctx context.Context, st *store.Store, w io.Writer, afterID int64) (int64, error)
func Maintain(ctx context.Context, st *store.Store) error
```

`ParseRetention` 的天数规则与 `internal/cli/server.go` 的 `parseRetention` 相同，但不返回中文错误。低于 180 天时错误字符串是 `audit retention below 180d`。空字符串同样是这个错误。

`ParseSyslogAddr("")` 返回 nil。非空值只接受 `udp` 和 `tcp`，并且 `Host` 不能为空；否则错误字符串是 `audit syslog address`。它不拨号。`DialForwarder` 用同一条规则。

`ChainHead` 返回最新一条的 `Hash`。没有记录时返回 32 个 0，且 `err == nil`。

`WriteAnchor` 把 `sha256:` 加上 `hex.EncodeToString(head)` 和换行写进 `path`。`head` 长度不是 32 时返回错误，不写文件。

`FormatSyslog` 是一行，字段用空格分开：记录 id、`Timestamp.UTC()` 的 RFC3339、`Actor`、`Action`、`TargetType`、`TargetID`、`Result`、`sha256:<hex>`。`Params` 里的换行换成空格后放在最后。行尾一个 `\n`。

`DialForwarder("")` 返回 `nil, nil`。scheme 不是 `udp` 或 `tcp` 时返回 `audit syslog address`。成功时返回 `net.Dial` 的连接。

`ForwardNew` 按 id 升序发送 `id > afterID` 的记录。每条 `Write` 成功才推进返回值。第一条失败时返回 `afterID` 和该错误。

`Maintain` 的顺序固定：先锚点，再转发，再清理。锚点路径为空就跳过写入。syslog 为空就跳过转发。转发失败仍然清理。清理的截止时间是 `time.Now()` 减去生效保留时长；设置缺行或空字符串时用 `DefaultRetention`。游标写在 `audit_syslog_cursor`，十进制。转发没有新进展时不写游标。

## 并行批次

A: Task 1。B: Task 2 与 Task 3 都只依赖 Task 1 的时长解析，可以按 2 然后 3 做。C: Task 4。D: Task 5。

---

### Task 1: 保留时长不得低于 180 天

**Files:**
- Create: `internal/audit/anchor.go`、`internal/audit/anchor_test.go`
- Modify: `internal/api/settings.go`
- Test: `internal/api/settings_audit_test.go`

**Interfaces:**
- Produces: `ParseRetention`。`validateSetting("audit_retention", val)` 在低于 180 天时返回 `audit retention below 180d`。

- [ ] **Step 1: 写失败测试**

`TestParseRetentionFloor`：`180d` 和 `4320h` 等于 `180 * 24h`；`365d` 更长；`90d`、`179d` 和 `""` 的错误包含 `audit retention below 180d`。

`TestAuditRetentionFloor`：用现有的设置测试助手。先保存 `audit_retention=180d`。再 `PUT` 只带 `{"settings":{"audit_retention":"90d"}}`，返回 400，正文含 `audit retention below 180d`。`GetSetting` 仍是 `180d`。再 `PUT` `365d`，返回 200，`GetSetting` 是 `365d`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/audit/ ./internal/api/ -count=1 -timeout 120s -run "TestParseRetentionFloor|TestAuditRetentionFloor"`。预期是未定义 `ParseRetention`，或者 90 天被接受。

- [ ] **Step 3: 实现 `ParseRetention`，并在 `validateSetting` 的 `audit_retention` 分支调用它。** 低于 180 天时把 `ParseRetention` 的错误原样返回。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 审计保留不得短于 180 天`

### Task 2: 链头写到外部文件

**Files:**
- Modify: `internal/audit/anchor.go`、`internal/audit/anchor_test.go`

**Interfaces:**
- Consumes: 现有 `audit.Log`。
- Produces: `ChainHead`、`WriteAnchor`。

- [ ] **Step 1: 写失败测试** `TestWriteAnchorReplacesHead`。空库的 `ChainHead` 是 32 个 0。`WriteAnchor` 到 `t.TempDir()` 下的 `head.txt` 后，文件是 `sha256:` 加 64 个 `0` 再加换行。`Log` 一条之后再写同一个路径，文件只含新链头的那一行。父目录不存在时返回错误，`os.Stat` 是不存在。`head` 长度不是 32 时返回错误，目标文件不存在。

- [ ] **Step 2: 运行确认失败** `go test ./internal/audit/ -count=1 -timeout 60s -run TestWriteAnchorReplacesHead`。预期是未定义 `WriteAnchor`。

- [ ] **Step 3: 实现 `ChainHead` 和 `WriteAnchor`。** 临时文件用 `os.CreateTemp(filepath.Dir(path), ".audit-anchor-*")`，写完 `Close` 再 `Rename`。失败时删除临时文件。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 把审计链头写到外部文件`

### Task 3: 转发到 syslog

**Files:**
- Modify: `internal/audit/anchor.go`、`internal/audit/anchor_test.go`

**Interfaces:**
- Consumes: `ChainHead` 不需要。记录来自现有查询；需要一条按 id 升序、`id > after` 的读取，放在 `internal/audit/store.go`，签名 `func entriesAfter(ctx context.Context, q querier, afterID int64) ([]StoredEntry, error)`。
- Produces: `FormatSyslog`、`DialForwarder`、`ForwardNew`。

- [ ] **Step 1: 写失败测试**

`TestDialForwarderOff`：`DialForwarder("")` 是 `nil, nil`。`DialForwarder("file:///tmp/x")` 的错误包含 `audit syslog address`。

`TestForwardRetriesAfterDialError`：`Log` 两条。`net.Listen("tcp", "127.0.0.1:0")` 后立刻 `Close`。`DialForwarder("tcp://"+ln.Addr().String())` 失败。对一个会在 `Write` 时失败的 `io.Writer`，`ForwardNew` 从 0 开始返回 `0` 和错误。换成 `bytes.Buffer` 再从 0 转发，返回第二条的 id，缓冲区含两条以 `\n` 结尾的行，且含各自的 `sha256:`。

- [ ] **Step 2: 运行确认失败** `go test ./internal/audit/ -count=1 -timeout 60s -run "TestDialForwarderOff|TestForwardRetriesAfterDialError"`。预期是未定义 `DialForwarder`。

- [ ] **Step 3: 实现上面三个函数和 `entriesAfter`。** `DialForwarder` 用 `url.Parse`；`Host` 为空也是 `audit syslog address`。`ForwardNew` 对 `w == nil` 返回 `afterID, nil`。

- [ ] **Step 4: 运行确认通过** 同上。

- [ ] **Step 5: 提交** `feat: 转发新的审计记录到 syslog`

### Task 4: 每分钟留底并接到设置页

**Files:**
- Modify: `internal/audit/anchor.go`、`internal/api/settings.go`、`internal/server/server.go`、`web/src/pages/Settings.tsx`
- Test: `internal/audit/anchor_test.go`、`internal/api/settings_audit_test.go`

**Interfaces:**
- Consumes: Task 1 到 Task 3 的函数。
- Produces: `Maintain`。设置键 `audit_anchor_file`、`audit_syslog`。服务器在 `Start` 里多等一个 `auditMaintainLoop`，周期 `time.Minute`，退出条件与 `denySweepLoop` 相同。

- [ ] **Step 1: 写失败测试**

`TestMaintainWritesHeadAndForwards`：锚点路径指向临时文件，syslog 用 `net.Listen("udp", "127.0.0.1:0")`。先 `PutSetting` 这两个键。`Log` 一条，`Maintain` 返回 nil。文件内容是该记录的 `sha256:`。UDP 至少收到一行，含这个动作名。把监听关掉，再 `Log` 一条，`Maintain` 返回错误，`GetSetting(audit_syslog_cursor)` 仍是第一条的 id。重新监听同一地址不要求；断言游标没有变成第二条。

`TestSettingsCannotCarrySyslogCursor`：`PUT` 带 `audit_syslog_cursor` 返回 400 `unknown setting: audit_syslog_cursor`。

`TestAuditAnchorSettingsRoundTrip`：`PUT` `audit_anchor_file` 为一个路径、`audit_syslog` 为 `udp://127.0.0.1:514`，返回 200。再 `PUT` 这两个键为空字符串，返回 200，`GetSetting` 得到空字符串。`audit_syslog=http://127.0.0.1:514` 返回 400 `audit syslog address`，已保存的值不变。

- [ ] **Step 2: 运行确认失败** `go test ./internal/audit/ ./internal/api/ -count=1 -timeout 120s -run "TestMaintainWritesHeadAndForwards|TestSettingsCannotCarrySyslogCursor|TestAuditAnchorSettingsRoundTrip"`。预期是未定义 `Maintain`，或未知设置。

- [ ] **Step 3: 实现 `Maintain`、两个设置键、空值例外和 `auditMaintainLoop`。** `validateSetting` 对 `audit_syslog` 的非空值调用与 `DialForwarder` 相同的地址规则，但不拨号；抽出 `func ParseSyslogAddr(addr string) error`，空字符串返回 nil。`Start` 的 `wg.Add` 从 2 改成 3。设置页在审计保留下面加「链头文件」和「syslog 地址」，分别绑定这两个键；空字符串可以保存。保存请求里带上它们。

- [ ] **Step 4: 运行确认通过** 同上。然后 `npm --prefix web run build`，把 `web/dist` 同步到 `internal/ui/dist`，`go build ./internal/ui/...`。

- [ ] **Step 5: 提交** `feat: 每分钟写下审计链头并转发`

### Task 5: 端到端

**Files:**
- Create: `test/e2e/audit_anchor_test.go`

- [ ] **Step 1: 写失败测试** `TestAuditRetentionFloorE2E`。用 `startInitServerInDir` 初始化并登录。`PUT /api/v1/settings` 的正文是 `{"settings":{"audit_retention":"90d"}}`，返回 400。再读 `GET /api/v1/settings`，`audit_retention` 仍是 `180d`。

- [ ] **Step 2: 运行确认失败** `go test ./test/e2e/ -count=1 -timeout 180s -run TestAuditRetentionFloorE2E`。预期只可能是断言失败。Task 1 已经拒绝 90 天时，这一步会直接通过，那就把通过当作完成，不要为了制造失败去放宽接口。

- [ ] **Step 3: 全量验证** `go test ./... -count=1 -timeout 20m`，然后 `go vet ./...`。再 `CGO_ENABLED=0` 交叉编译 `linux/amd64`、`linux/arm64`、`linux/loong64` 的 `./cmd/...`。

- [ ] **Step 4: 提交** `feat: 覆盖审计保留下限的端到端测试`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
