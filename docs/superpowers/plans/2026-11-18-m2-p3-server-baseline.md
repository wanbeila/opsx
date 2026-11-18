# M2-P3 最小服务器基线 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出 Probe 预检机制和最小服务器基线包：主机名、chrony 时间同步（含 D-30 控制面时间源兜底）、运维用户、sysctl/ulimit、swap、防火墙、SELinux 检查、空闲磁盘识别（只识别不格式化）；加入时和部署前检查时钟偏差，超阈值阻止部署。基线本身是 scope:node 的内置包，用任务模型执行，可重复执行结果一致。

**Architecture:** 补全 Probe RPC 消息；agent 新增 `internal/agent/probe`（端口/磁盘/内核/cgroup/冲突/时钟/HTTP 探测，系统调用经注入变量可 mock）和一组基线任务模块（hostname.set、user.create、sysctl.set、ulimit.set、time.sync、swap.off、firewall.open、selinux.check、disk.identify），系统配置文件用标记段（marker block）幂等编辑。控制面内置基线包（embed YAML，启动时自动注册，trust=builtin），新增预检运行器（渲染 preflight 项 → Probe RPC → 全过才下发任务）和基线应用 API。时钟偏差：加入时记录并告警（P1 已有 ClockSkew），部署前 preflight clock 项硬阻断（阈值默认 2s）。

**Tech Stack:** Go 1.26、既有依赖，无新增第三方依赖。

**Spec:** `docs/specs/`，主要依据 [07-operations.md](../../specs/07-operations.md) 第 2、15 节，[03-package-format.md](../../specs/03-package-format.md) 第 7、17.4 节（preflight 示例），[02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 4 节（Probe），决策 D-30。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26.7`；所有构建 `CGO_ENABLED=0`，三架构交叉编译。
- 许可证 Apache-2.0；本计划不引入新依赖。
- **数据盘只识别不格式化**（用户确认的范围决策）：disk.identify 报告无文件系统的空闲磁盘，分区/格式化/挂载留 M4（两人审批）。
- **SELinux 只检查和提示，不自动关闭**（规格 07 第 2 节）。
- 防火墙只开放清单声明的端口；firewalld/ufw 都不存在时记录提示不报错。
- 系统配置文件编辑用标记段：`# BEGIN opsx-managed` / `# END opsx-managed`，段内内容整体替换，段外不动；重复执行结果一致（幂等）。
- 主机名解析兜底（规格 07 第 15 节）：本机主机名不可解析时，在 /etc/hosts 标记段写一条本机条目；这是唯一允许写 hosts 的场景。
- 时钟偏差阈值默认 2s（规格 07 第 4.1 节告警表），可配置；部署前超阈值 → 任务失败（preflight 不通过）；加入时超阈值 → 节点标记 + 告警日志，不拒绝加入。
- D-30：客户无 NTP 时，控制面所在机器的 chrony 配置为服务端（只允许站点内网段访问），其他机器指向它。time.sync 模块支持 serve 模式。
- 基线模块是独立模块名（不走 file.* 路径策略），受 mode=manage + Modules.Allow 门控；默认 allow 为空时 manage 模式全部放行。
- 基线任务用固定 instance="baseline"（实例锁防并发，不影响其他实例任务）。
- 内置包 trust="builtin"（新增取值，与 signed/unsigned 并列）；内置包无需签名验证。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。

## Review Focus

1. **基线重复执行**：同一基线任务跑两遍，系统配置文件内容必须完全一致（标记段幂等），第二遍不产生副作用。测试：Task 4 `TestBaselineModulesIdempotent`。
2. **时钟偏差阻断部署**：agent 时钟与服务器差 >2s 时，preflight clock 失败，任务不下发。测试：Task 7 `TestPreflightClockBlocksDeploy`。
3. **SELinux 不被自动关闭**：selinux.check 只读取状态，任何情况下不执行 setenforce。测试：Task 5 `TestSelinuxCheckNeverModifies`。
4. **磁盘不被误格式化**：disk.identify 只报告，不执行任何 mkfs/分区操作；有文件系统的磁盘不出现在空闲列表。测试：Task 5 `TestDiskIdentifyReadOnly`。
5. **hosts 文件被破坏**：主机名可解析时不写 hosts；不可解析时只追加标记段条目，原有内容不动。测试：Task 4 `TestHostnameHostsFallback`。

---

## 本计划在 M2 中的位置

| 计划 | 内容 | 依赖 |
|---|---|---|
| M2-P1 任务引擎 | 已完成 | M1 |
| M2-P2 制品库与包导入 | 已完成 | P1 |
| **M2-P3（本计划）** | Probe 预检、基线模块、内置基线包、时钟偏差门控 | P1、P2 |
| M2-P4 Docker 分发与实时日志 | docker-engine 包（用本计划的 preflight）、批量分发、TailLogs、任务 UI | P1-P3 |

本计划**不做**：磁盘分区/格式化/挂载（M4）、Loki 日志包（M2 可选，推迟）、告警通知渠道（M3）、基线 UI 页面（P4）。

## 文件结构

```text
proto/opsx/agent/v1/agent.proto        # （修改）ProbeRequest/ProbeItem/ProbeResult/ProbeOutcome
internal/agent/probe/probe.go          # 探测执行器
internal/agent/probe/probe_linux.go    # Linux 系统探测
internal/agent/probe/probe_other.go    # 非 Linux stub
internal/agent/task/marker.go          # 标记段编辑辅助
internal/agent/task/baseline_sys.go    # hostname.set/user.create/sysctl.set/ulimit.set
internal/agent/task/baseline_time.go   # time.sync/swap.off
internal/agent/task/baseline_net.go    # firewall.open/selinux.check/disk.identify
internal/pkgformat/preflight.go        # preflight 项类型化解析
internal/server/builtin/baseline.yaml  # 内置基线包（embed）
internal/server/builtin/builtin.go     # 启动注册
internal/task/preflight.go             # 预检运行器
internal/api/baseline.go               # 基线应用 API
internal/cli/baseline.go               # opsx baseline show
test/e2e/baseline_test.go              # 端到端
```

---

### Task 1: Probe 协议消息

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`、重新生成 `gen/`

**Interfaces:**
- Produces:

```protobuf
message ProbeRequest { repeated ProbeItem items = 1; }
message ProbeItem {
  string id = 1;
  string type = 2;    // port_free|disk_free|kernel|cgroup|conflicts|clock|http
  bytes args = 3;     // JSON
}
message ProbeResult {
  repeated ProbeOutcome outcomes = 1;
  int64 agent_time = 2;   // Unix 毫秒，时钟偏差用
}
message ProbeOutcome {
  string id = 1;
  bool ok = 2;
  string message = 3;
}
```

- [ ] **Step 1: 补全 proto**（替换空占位；服务 RPC 列表不变）
- [ ] **Step 2:** `go tool buf lint && go tool buf generate && go build ./...`
- [ ] **Step 3: 提交** `feat: 补全 Probe 预检协议消息`

---

### Task 2: agent 探测执行器

**Files:**
- Create: `internal/agent/probe/probe.go`、`probe_linux.go`、`probe_other.go`、`probe_test.go`

**Interfaces:**
- Consumes：Task 1 的 proto 消息
- Produces:

```go
func Run(ctx context.Context, req *agentv1.ProbeRequest) *agentv1.ProbeResult
// 逐项执行，agent_time = 当前时间；单项失败不影响其他项
// 类型与 args：
// port_free {"port":8080}：net.Listen("tcp", ":port") 成功即空闲（立即关闭）
// disk_free {"path":"/data","min":"30Gi"}：statfs 可用字节 >= min（解析 Ki/Mi/Gi/Ti 后缀）
// kernel {"constraint":">=4.18"}：uname release 前两段数字比较（支持 >= > <= < =）
// cgroup {"mode":"v2_or_v1"}：/sys/fs/cgroup/cgroup.controllers 存在 → v2；/sys/fs/cgroup/cpu 存在 → v1；v2_or_v1 两者其一即可
// conflicts {"packages":["docker-ce","podman-docker"]}：rpm -q / dpkg -s 检测已安装（经注入变量 packageInstalledFn，测试 mock）
// clock {}：恒 ok（偏差由控制面用 agent_time 计算）
// http {"url":"..."}：GET 2xx（复用 health.wait 的探测逻辑或独立实现，超时 5s）
// 系统调用经包级注入变量（statfsFn/unameFn/cgroupCheckFn/packageInstalledFn），非 Linux stub 返回 ok+提示
```

- [ ] **Step 1: 写失败测试**：`TestPortFree`（占用/空闲）、`TestDiskFreeParsesUnits`（mock statfs）、`TestKernelConstraint`（mock uname，">=4.18" 各边界）、`TestCgroupDetection`（mock）、`TestConflicts`（mock 已安装/未安装）、`TestProbeResultCarriesAgentTime`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 agent 预检探测执行器`

---

### Task 3: Probe RPC 接入

**Files:**
- Modify: `internal/agent/task/service.go`（或 run.go 的 agentService 包装）实现 Probe
- Create: `internal/agent/probe/service_test.go`

**Interfaces:**
- Consumes：Task 2 的 Run
- Produces：AgentService.Probe(ctx, req) → probe.Run；run.go 注册

- [ ] **Step 1: 写失败测试**：`TestProbeRPC`（bufconn 或真实连接，port_free 探测返回正确结果）
- [ ] **Step 2-4: TDD 循环** → **Step 5: 全量 agent 回归**
- [ ] **Step 6: 提交** `feat: 新增 Probe RPC 接入`

---

### Task 4: 基线模块（系统身份类）+ 标记段辅助

**Files:**
- Create: `internal/agent/task/marker.go`、`baseline_sys.go`、对应测试

**Interfaces:**
- Consumes：M2-P1 的 Module 接口
- Produces:

```go
// marker.go
func ApplyMarkerBlock(content, key, block string) string
// 替换 "# BEGIN opsx-managed <key>" 到 "# END opsx-managed <key>" 之间的内容；不存在则追加
func RemoveMarkerBlock(content, key string) string

// 模块（系统命令经注入变量执行，测试 mock；非 Linux 返回 ErrUnsupportedPlatform）
func NewHostnameSet() Module  // "hostname.set" args {"hostname"}
// hostnamectl set-hostname（或写 /etc/hostname）；检查本机主机名解析（net.LookupHost），
// 不可解析 → /etc/hosts 标记段追加 "127.0.1.1 <hostname>"（规格 07 第 15 节唯一例外）
// result {"hostname","hosts_entry_added":bool}
func NewUserCreate() Module   // "user.create" args {"name","system":true,"uid":0(可选)}
// id 检测已存在 → 跳过（幂等）；useradd --system（可选 --uid）
// result {"name","created":bool}
func NewSysctlSet() Module    // "sysctl.set" args {"key","value"}
// /etc/sysctl.d/99-opsx.conf 标记段内写 key = value（同 key 替换）；sysctl -w 立即生效
// result {"key","value"}
func NewUlimitSet() Module    // "ulimit.set" args {"domain","type","item","value"}
// /etc/security/limits.d/99-opsx.conf 标记段；result 同 args
```

- [ ] **Step 1: 写失败测试**：`TestApplyMarkerBlock`（追加/替换/段外不动/多 key 共存）、`TestBaselineModulesIdempotent`（四模块各执行两遍，文件内容一致、命令调用次数正确）、`TestHostnameHostsFallback`（可解析不写 hosts；不可解析只加标记段）、`TestUserCreateSkipsExisting`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增基线模块（主机名、用户、sysctl、ulimit）`

---

### Task 5: 基线模块（时间/swap/防火墙/SELinux/磁盘）

**Files:**
- Create: `internal/agent/task/baseline_time.go`、`baseline_net.go`、对应测试

**Interfaces:**
- Consumes：Task 4 的 ApplyMarkerBlock
- Produces:

```go
func NewTimeSync() Module   // "time.sync" args {"servers":["ntp1",...],"serve":false,"allow_subnet":"10.0.0.0/8"(serve 时)}
// chrony 配置 /etc/chrony.conf（或 /etc/chrony/chrony.conf，探测发行版路径）标记段：
// client 模式：server <s> iburst 逐行；serve 模式：local stratum 10 + allow <subnet>（D-30）
// 重启 chronyd（systemctl restart chronyd，注入变量）
// result {"mode","servers"}
func NewSwapOff() Module    // "swap.off" args {}
// swapoff -a；/etc/fstab 标记段注释 swap 行（原行移入标记段内加 # 前缀，幂等）
// result {"disabled":bool}
func NewFirewallOpen() Module // "firewall.open" args {"ports":[{"port":8080,"proto":"tcp"}]}
// 探测 firewalld（firewall-cmd --state）/ufw（ufw status）；都没有 → 提示不报错
// firewalld：--add-port 永久 + reload；ufw：allow；只开声明端口
// result {"backend","opened":[...]}
func NewSelinuxCheck() Module // "selinux.check" args {}
// 读 /sys/fs/selinux/enforce（或 getenforce）；只报告 enforcing/permissive/disabled
// **绝不执行 setenforce**；result {"status","warning":bool}
func NewDiskIdentify() Module // "disk.identify" args {}
// lsblk -J 或 /sys/block 扫描：无文件系统（blkid 无输出）且非可移动/只读的整盘
// **只报告不操作**；result {"empty_disks":[{"name","size_bytes"}]}
```

- [ ] **Step 1: 写失败测试**：`TestTimeSyncClientAndServe`（mock 命令，验证配置内容含 server/allow 行）、`TestSwapOffIdempotent`（fstab 标记段两遍一致）、`TestFirewallOpenOnlyDeclaredPorts`、`TestFirewallNoBackend`（提示不报错）、`TestSelinuxCheckNeverModifies`（断言注入的命令记录中无 setenforce）、`TestDiskIdentifyReadOnly`（mock lsblk/blkid：有文件系统的盘不出现；断言无 mkfs 类调用）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增基线模块（时间同步、swap、防火墙、SELinux、磁盘识别）`

---

### Task 6: preflight 解析与内置基线包

**Files:**
- Create: `internal/pkgformat/preflight.go`、`internal/server/builtin/baseline.yaml`、`builtin.go`、对应测试
- Modify: `internal/server/server.go`（启动注册内置包）、`internal/store/packages.go`（trust 支持 builtin，如需）

**Interfaces:**
- Consumes：pkgformat.Package（Preflight []yaml.Node 已有）
- Produces:

```go
// pkgformat
type PreflightItem struct {
    Type string          // port_free|disk_free|kernel|cgroup|conflicts|clock|http
    Args json.RawMessage // 规范化后的 JSON
}
func ParsePreflight(nodes []yaml.Node) ([]PreflightItem, error)
// 支持规格写法：
// - port_free: "8080"            → {"port":8080}
// - kernel: ">=4.18"             → {"constraint":">=4.18"}
// - cgroup: v2_or_v1             → {"mode":"v2_or_v1"}
// - conflicts: [a, b]            → {"packages":[a,b]}
// - disk_free: {path: /data, min: 30Gi} → 原样
// - clock: {}                    → {}
// 值可以是模板字符串（保留原文，渲染在 Task 7）

// builtin
//go:embed baseline.yaml
func Register(ctx context.Context, st *store.Store) error
// 解析内置包 → PutPackage（trust="builtin"，signer_key_id="builtin"）；已存在同 ID 则跳过
// baseline.yaml：scope:node，provides:[baseline]，params（ntp_servers 默认[]、hostname 默认空、
// ops_user 默认 ops、swap_off 默认 true、serve 默认 false、allow_subnet 默认 "10.0.0.0/8"、
// ports 默认[]、dry_run 默认 false、sysctl 列表默认含 vm.overcommit_memory=1 等），
// preflight: [clock: {}]，health.readiness: exec hostname 命令。
// 基线步骤由 Task 8 的 API 按 params 构造（包声明元数据/参数/预检，不含步骤定义）。
```

server.go New()：store 迁移后调用 builtin.Register。

- [ ] **Step 1: 写失败测试**：`TestParsePreflightSpecForms`（规格 17.4 的四种写法 + clock）、`TestBuiltinRegisterIdempotent`（两次 Register 一条记录、trust=builtin）、`TestBuiltinPackageValid`（pkgformat.Validate 通过）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 preflight 解析与内置基线包`

---

### Task 7: 预检运行器与时钟门控

**Files:**
- Create: `internal/task/preflight.go`、`preflight_test.go`
- Modify: `internal/task/service.go`（Create 支持 preflight 前置）、`internal/server/control.go` 或 gateway（加入时偏差告警）

**Interfaces:**
- Consumes：Task 1 proto、Task 6 ParsePreflight、render.Render、P1 的 ClockSkew
- Produces:

```go
// internal/task
type PreflightOptions struct {
    ClockSkewThreshold time.Duration // 默认 2s
}
func (s *Service) RunPreflight(ctx context.Context, nodeID string, items []pkgformat.PreflightItem, ctxData any) error
// 1. 每项 args 经 render.Render 渲染（模板字符串 → 值）
// 2. 组装 ProbeRequest → session.AgentClient().Probe
// 3. clock 项特殊：用 ProbeResult.agent_time 与服务器时间差绝对值 > 阈值 → 失败
// 4. 任一失败 → 返回错误（含项 ID 与 message）
// Create 增加变体 CreateWithPreflight(ctx, nodeID, instance, steps, preflightItems, ctxData)
// 预检失败 → 任务记录 failed + 事件说明（不锁实例，或短暂 pending→failed）

// 加入时门控（server 侧）：Hello 后 |ClockSkew| > 阈值 → slog.Warn 告警。
// nodes 表已有 clock_skew 字段（P1 记录），不拒绝加入；UI 展示留 P4。
```

- [ ] **Step 1: 写失败测试**：`TestPreflightAllPass`（fake Probe 全 ok）、`TestPreflightFailureBlocks`（一项失败 → 错误含项 ID）、`TestPreflightClockBlocksDeploy`（agent_time 偏移 3s → clock 失败；1s → 通过）、`TestPreflightRendersTemplates`（args 含 {{ .Params.x }} 渲染后探测）、`TestJoinClockSkewWarns`（偏差超阈值日志含告警）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增预检运行器与时钟偏差门控`

---

### Task 8: 基线应用 API 与 CLI

**Files:**
- Create: `internal/api/baseline.go`、`baseline_test.go`、`internal/cli/baseline.go`
- Modify: `internal/api/router.go`、`openapi.go`、`internal/cli/server.go`、`internal/server/server.go`（接线）

**Interfaces:**
- Consumes：Task 4/5 模块（agent 已注册）、Task 6 内置包、Task 7 CreateWithPreflight
- Produces:
  - agent run.go：注册全部基线模块（NewHostnameSet 等 9 个）
  - `POST /api/v1/baseline/apply`：body {"node_id","params":{"ntp_servers":[...],"hostname":"web-01","ops_user":"ops","swap_off":true,"serve":false,"allow_subnet":"10.0.0.0/8","ports":[...],"sysctl":{...},"dry_run":false}}
    - 读内置基线包 → 按 params 构造步骤序列：
      1. hostname.set（hostname 非空时）
      2. time.sync（ntp_servers 非空 → client；serve=true → serve+allow_subnet；都空 → 跳过）
      3. user.create（ops_user）
      4. sysctl.set × N
      5. ulimit.set（默认 nofile 65536）
      6. swap.off（swap_off=true 时）
      7. firewall.open（ports 非空时）
      8. selinux.check
      9. disk.identify
    - **dry_run=true 时只含第 8、9 步**（只读模块，供测试和无变更巡检）
    - 每步幂等键 = 模块名+关键参数哈希；instance="baseline"
    - CreateWithPreflight（包 preflight + 渲染上下文含 params）
    - 返回 task_id；锁冲突 409
  - `GET /api/v1/baseline/params?node_id=`：返回内置包参数 schema + 该节点最近基线任务状态
  - CLI：`opsx baseline show [--data-dir]`（内置包元数据 + 参数默认值，直读 store）；apply 走 API（P4 UI 一起做）
  - 控制面所在机器判定：params.serve=true 显式指定（M2 不做自动探测，向导提示人工确认——规格 15.1 第 1 步）

- [ ] **Step 1: 写失败测试**：`TestBaselineApplyCreatesTask`（fake 会话，验证步骤序列与幂等键）、`TestBaselineApplyLockConflict`、`TestBaselineParamsAPI`、`TestBaselineCLIShow`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增基线应用 API 与命令行`

---

### Task 9: 端到端测试与交叉编译

**Files:**
- Create: `test/e2e/baseline_test.go`

**Interfaces:**
- Consumes：全部前置 Task
- Produces: 完整闭环 e2e

- [ ] **Step 1: 写端到端测试**

`TestBaselineEndToEnd`：
1. 起控制面 + agent 加入上线（manage 策略）
2. POST /api/v1/baseline/apply {node_id, params:{dry_run:true}} → preflight clock 通过 → 任务下发
3. 5 秒内任务 succeeded（只含 selinux.check + disk.identify 两个只读步骤，WSL 非 root 可执行）
4. GET 任务事件含 selinux 状态与磁盘识别结果
5. 重复 apply → 第二次也 succeeded（幂等键重放）
6. 时钟阻断已由 Task 7 单元级覆盖（伪造 agent 时钟在 e2e 不可行），不重复

`TestProbeEndToEnd`：控制面没有 Probe 转发 API，用 agent 侧 gRPC 直连模式
（参考 internal/server/gateway_test.go 的 testNode/connect 辅助）：
向 agent 发 ProbeRequest（port_free 空闲端口 + disk_free 临时目录 + clock）→ 全 ok，
agent_time 与服务器时间差 <2s。

- [ ] **Step 2: 运行**：`go test ./test/e2e/... -run "Baseline|Probe" -v -count=3`
- [ ] **Step 3: 全量 + 三架构交叉编译**
- [ ] **Step 4: 提交** `feat: 新增基线与预检端到端测试`
