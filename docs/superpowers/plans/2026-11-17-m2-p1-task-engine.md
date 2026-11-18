# M2-P1 任务引擎 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出控制面下发、agent 执行的任务引擎最小闭环：任务由步骤组成，每步调用一个内置模块；步骤带幂等键、超时和取消；断线期间 agent 继续执行并缓存事件，重连后补报；控制面按实例加锁、核对状态，确认不了的标记 unknown；每个步骤执行前检查本地策略。

**Architecture:** 补全 proto 中的任务消息（TaskSpec/Step/TaskEvent/CancelRequest/PolicyDenial/LocalAuditRecord）。agent 新增 `internal/agent/task` 包：模块注册表（file.write、file.extract、exec.command、systemd.*、health.wait）+ 执行器（幂等结果与事件持久化到 `<StateDir>/tasks/<task_id>.json`）；RunTask 流式返回事件，CancelTask 取消步骤 context；重连后经 ReportTaskEvents 补报未确认事件。控制面新增 `internal/task` 服务：任务入库、按 (node_id, instance) 加锁、经会话下发、事件去重入库、重连核对（running 且无新事件 → unknown）。REST API 与 CLI 提供任务创建/查询/取消。

**Tech Stack:** Go 1.26、既有依赖（grpc/protobuf/buf、modernc.org/sqlite、cobra、chi），无新增第三方依赖。

**Spec:** `docs/specs/`，主要依据 [02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 4、5 节，[04-security-model.md](../../specs/04-security-model.md) 第 6 节（本地策略），决策 D-10、D-15。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26.7`；所有构建 `CGO_ENABLED=0`，必须能交叉编译 `linux/amd64`、`linux/arm64`、`linux/loong64`。
- 许可证 Apache-2.0；本计划不引入新依赖。
- 任务状态固定六种：`pending`、`running`、`succeeded`、`failed`、`cancelled`、`unknown`（规格 02 第 5 节）。
- 幂等：agent 重复收到同一幂等键的步骤时直接返回上次结果，不重复执行。
- 并发：同一 (node_id, instance) 同一时刻只允许一个 pending/running 任务（控制面加锁）；instance 为空时按 node 级加锁。agent 侧受本地策略 `max_concurrent_tasks` 限制（默认 2）。
- 本地策略：每个步骤执行前检查；monitor 模式拒绝一切变更类模块；被拒绝时任务失败并调用 `ReportPolicyDenial`。systemd 模块只允许操作带本地策略 `unit_prefix`（默认 `opsx-`）前缀的 unit；file 模块只允许写 `paths.writable` 内的路径。
- 断线：任务执行期间断线，agent 继续执行当前步骤，事件写入本地缓存；重连后经 `ReportTaskEvents` 补报。控制面重连核对后确认不了的任务标记 `unknown`。
- 事件序号：每个任务内 seq 从 1 单调递增；控制面按 (task_id, seq) 去重。
- 单条 RPC 消息上限 4 MiB（wire.MaxMessageBytes）；日志事件单条 message 超过 64 KiB 时截断。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。
- 测试密钥/口令都在测试运行时生成。

## Review Focus

1. **重复下发同一任务**：agent 进程重启后控制面重发同一任务，已成功的步骤不得重新执行（幂等键生效）。测试：Task 6 `TestExecutorIdempotentReplay`。
2. **取消正在运行的长命令**：CancelTask 后 exec 子进程必须被杀死，任务终态为 cancelled 而不是 succeeded。测试：Task 7 `TestCancelKillsRunningStep`。
3. **断线期间任务完成**：网络断开时任务跑完，重连后事件补报完整且控制面不重复计数。测试：Task 8 `TestOfflineEventsReplayedOnce`。
4. **agent 进程死亡**：任务 running 中 agent 被杀，重连后控制面必须把任务标记 unknown，不能永远卡在 running。测试：Task 10 `TestReconcileMarksUnknown`。
5. **越权步骤**：monitor 模式或路径/unit 前缀不符时步骤被拒绝，任务 failed，控制面收到 PolicyDenial 记录。测试：Task 7 `TestPolicyDenialReported`。

---

## 本计划在 M2 中的位置

| 计划 | 内容 | 依赖 |
|---|---|---|
| **M2-P1（本计划）** | 任务引擎与内置模块（不含 artifact.fetch） | M1 |
| M2-P2 制品库与包导入 | sha256 制品库、Range 下载、agent 缓存、package.yaml 校验、离线包导入、签名验证；artifact.fetch 模块在此接入 | P1 |
| M2-P3 最小服务器基线 | Probe 预检、基线包（主机名/chrony/用户/sysctl/swap/防火墙/SELinux 检查）；数据盘只识别不格式化（格式化留 M4） | P1、P2 |
| M2-P4 Docker 分发与实时日志 | docker-engine/containerd 包、按分组批量分发、TailLogs、前端日志页 | P1-P3 |

本计划**不做**：artifact.fetch（P2）、compose.up（P4）、批量目标选择（P4）、任务 UI 页面（P4 一起做）、厂商侧 pkg 工具。

## 文件结构

```text
proto/opsx/agent/v1/agent.proto      # （修改）补全任务消息
gen/opsx/agent/v1/                   # （重新生成）
internal/store/migrations/0007_tasks.sql
internal/store/tasks.go              # 任务与事件存储
internal/agent/task/module.go        # Module 接口、Registry、策略门
internal/agent/task/file.go          # file.write、file.extract
internal/agent/task/exec.go          # exec.command
internal/agent/task/systemd.go       # systemd.start/stop/restart（linux）+ stub
internal/agent/task/health.go        # health.wait
internal/agent/task/executor.go      # 执行器：幂等、超时、取消、持久化
internal/agent/task/service.go       # AgentService 的 RunTask/CancelTask 实现
internal/agent/task/replay.go        # 断线事件缓存与补报
internal/task/service.go             # 控制面任务服务：锁、下发、事件入库、核对
internal/api/tasks.go                # REST API
internal/cli/task.go                 # opsx task 子命令
test/e2e/task_test.go                # 端到端
```

---

### Task 1: 协议补全与代码生成

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`
- Regenerate: `gen/opsx/agent/v1/`

**Interfaces:**
- Produces（后续所有 Task 依赖这些消息）:

```protobuf
message TaskSpec {
  string task_id = 1;
  string instance = 2;          // 可空；控制面按 (node, instance) 加锁
  repeated Step steps = 3;
}
message Step {
  string id = 1;
  string idempotency_key = 2;
  string module = 3;            // "file.write" 等
  bytes args = 4;               // JSON
  int64 timeout_seconds = 5;    // 0 = 模块默认
}
message TaskEvent {
  string task_id = 1;
  string step_id = 2;           // 任务级事件为空
  int64 seq = 3;                // 任务内从 1 递增
  string type = 4;              // task_started|step_started|log|step_succeeded|step_failed|task_succeeded|task_failed|task_cancelled
  int64 timestamp = 5;          // Unix 毫秒
  string message = 6;
  int32 exit_code = 7;
  bytes result = 8;             // JSON，步骤结果（幂等重放用）
}
message CancelRequest { string task_id = 1; }
message PolicyDenial {
  string task_id = 1;
  string step_id = 2;
  string module = 3;
  string reason = 4;
}
message LocalAuditRecord {
  int64 timestamp = 1;
  string action = 2;
  string detail = 3;
}
```

- [ ] **Step 1: 补全 proto**（替换 P1 留下的空占位消息；服务定义不变）
- [ ] **Step 2: 生成与校验**

Run: `go tool buf lint && go tool buf generate && go build ./...`
Expected: 全部通过

- [ ] **Step 3: 提交**

```bash
git add proto gen
git commit -m "feat: 补全任务引擎协议消息"
```

---

### Task 2: 任务与事件存储

**Files:**
- Create: `internal/store/migrations/0007_tasks.sql`、`internal/store/tasks.go`、`internal/store/tasks_test.go`

**Interfaces:**
- Consumes：P1 的 `store.Store`
- Produces:

```go
var ErrTaskLocked = errors.New("instance already has an active task")

type Task struct {
    ID, NodeID, Instance, Status string
    Spec      []byte            // JSON 序列化的步骤列表
    CreatedAt, UpdatedAt time.Time
}
type TaskEventRecord struct {
    TaskID, StepID, Type, Message string
    Seq       int64
    Timestamp time.Time
    ExitCode  int32
    Result    []byte
}

func (s *Store) CreateTask(ctx context.Context, t Task) error
// 事务内检查：同 (node_id, instance) 存在 pending/running 任务 → ErrTaskLocked
// instance 为空按 node 级检查
func (s *Store) GetTask(ctx context.Context, id string) (Task, error)
func (s *Store) ListTasks(ctx context.Context, nodeID, status string) ([]Task, error) // 空参数不过滤
func (s *Store) UpdateTaskStatus(ctx context.Context, id, status string, now time.Time) error
func (s *Store) AppendTaskEvents(ctx context.Context, evs []TaskEventRecord) (inserted int, err error)
// INSERT OR IGNORE，唯一键 (task_id, seq)；返回实际插入数
func (s *Store) TaskEvents(ctx context.Context, taskID string) ([]TaskEventRecord, error) // seq 升序
func (s *Store) ActiveTasksByNode(ctx context.Context, nodeID string) ([]Task, error) // pending/running
```

表结构：`tasks(id PK, node_id, instance, status, spec BLOB, created_at, updated_at)` + 索引 (node_id, status)；`task_events(task_id, seq, step_id, type, timestamp, message, exit_code, result BLOB, PRIMARY KEY(task_id, seq))`。

- [ ] **Step 1: 写失败测试**：`TestCreateTaskLocksPerInstance`（同 instance 第二个 → ErrTaskLocked；不同 instance 成功）、`TestCreateTaskNodeLevelLock`（instance 空时按 node 锁）、`TestAppendTaskEventsDedup`（同 seq 重复插入 inserted=0）、`TestTaskLifecycle`（状态流转 + ListTasks 过滤 + ActiveTasksByNode）
- [ ] **Step 2: 运行确认失败** → **Step 3: 实现** → **Step 4: 运行确认通过**

Run: `go test ./internal/store/... -run Task -v`

- [ ] **Step 5: 提交** `feat: 新增任务与事件存储`

---

### Task 3: 模块注册表与文件模块

**Files:**
- Create: `internal/agent/task/module.go`、`internal/agent/task/file.go`、`internal/agent/task/module_test.go`、`internal/agent/task/file_test.go`

**Interfaces:**
- Consumes：P1 的 `agent.Policy`（Mode、Modules.Allow、Paths.Writable、Systemd.UnitPrefix、MaxConcurrentTasks）
- Produces:

```go
type Module interface {
    Name() string
    DefaultTimeout() time.Duration
    Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error)
}
type Registry struct{ ... }
// 注意：task 包不能 import internal/agent（会循环依赖），策略以值传入
func NewRegistry(mode string, allow []string, writable []string, unitPrefix string) *Registry
func (r *Registry) Register(m Module)
func (r *Registry) Get(name string) (Module, error) // 未注册 → ErrUnknownModule
func (r *Registry) CheckPolicy(name string, args json.RawMessage) error
// monitor 模式 → ErrPolicyDenied（一切模块）
// Modules.Allow 非空且不含 name → ErrPolicyDenied
// file.* → 目标路径必须在 Paths.Writable 前缀内（filepath.Clean 后比较，防 ..）
// systemd.* → unit 必须带 UnitPrefix 前缀
var ErrUnknownModule, ErrPolicyDenied

func NewFileWrite() Module   // args: {"path","content"(string),"mode"(octal string, 默认 "0644")}
                             // 经 fsutil.WriteFileAtomic；result: {"path","sha256"}
func NewFileExtract() Module // args: {"src","dest"}；tar.gz 解压，防 path traversal（拒绝 .. 与绝对路径条目）
                             // result: {"dest","files":N}
```

- [ ] **Step 1: 写失败测试**：`TestRegistryPolicyGate`（monitor 拒绝；allow 列表过滤）、`TestFileWriteRespectsWritablePaths`（越界路径 → ErrPolicyDenied；`../` 逃逸被拒）、`TestFileWriteAndExtract`（写入内容/权限正确；解压往返；恶意 tar 条目被拒）
- [ ] **Step 2-4: TDD 循环**

Run: `go test ./internal/agent/task/... -v`

- [ ] **Step 5: 提交** `feat: 新增任务模块注册表与文件模块`

---

### Task 4: 命令与 systemd 模块

**Files:**
- Create: `internal/agent/task/exec.go`、`internal/agent/task/systemd.go`、`internal/agent/task/systemd_other.go`、`internal/agent/task/exec_test.go`、`internal/agent/task/systemd_test.go`

**Interfaces:**
- Consumes：Task 3 的 `Module`、`Registry.CheckPolicy`
- Produces:

```go
func NewExecCommand() Module
// args: {"command":[]string,"workdir"(可选),"env"(可选 map)}
// exec.CommandContext；stdout/stderr 逐行 emit；DefaultTimeout 5m
// result: {"exit_code":N}；非零退出 → error（任务步骤失败）
// ctx 取消 → 进程被杀（CommandContext 默认行为），返回 ctx.Err()

func NewSystemd(action string) Module // action: start|stop|restart
// args: {"unit":"opsx-foo.service"}
// linux: systemctl <action> <unit>；unit 前缀检查在 CheckPolicy
// 非 linux: 返回 ErrUnsupportedPlatform
// result: {"unit","action"}
```

- [ ] **Step 1: 写失败测试**：`TestExecCommandStreamsOutput`（echo 两行 → emit 收到两行）、`TestExecCommandNonZeroFails`、`TestExecCommandCancelKills`（sleep 30 + cancel → 1 秒内返回）、`TestSystemdUnitPrefixEnforced`（`nginx.service` → ErrPolicyDenied；`opsx-x.service` 通过策略检查）、`TestSystemdUnsupportedPlatform`（非 linux）
- [ ] **Step 2-4: TDD 循环**（systemctl 调用经包级变量 `systemctlFn` 注入，测试 mock）
- [ ] **Step 5: 提交** `feat: 新增命令执行与 systemd 任务模块`

---

### Task 5: 健康等待模块

**Files:**
- Create: `internal/agent/task/health.go`、`internal/agent/task/health_test.go`

**Interfaces:**
- Consumes：Task 3 的 `Module`
- Produces:

```go
func NewHealthWait() Module
// args: {"type":"http|tcp|exec|systemd","url"/"addr"/"command"/"unit",
//        "period"(duration string, 默认 5s),"timeout"(总超时, 默认 3m),"failures"(连续失败容忍, 默认 3)}
// http: GET url，2xx 通过；tcp: Dial 成功通过；exec: 退出码 0；systemd: is-active
// 循环探测直到成功或总超时；每次失败 emit 一行
// result: {"type","attempts":N}
```

- [ ] **Step 1: 写失败测试**：`TestHealthWaitHTTPSuccess`（httptest 服务）、`TestHealthWaitHTTPTimeout`（永不就绪的服务 → 超时失败，耗时 ≈ timeout）、`TestHealthWaitTCP`、`TestHealthWaitExec`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增健康等待任务模块`

---

### Task 6: 任务执行器

**Files:**
- Create: `internal/agent/task/executor.go`、`internal/agent/task/executor_test.go`

**Interfaces:**
- Consumes：Task 3-5 的模块、Task 1 的 proto 消息
- Produces:

```go
type Executor struct{ ... }
func NewExecutor(reg *Registry, stateDir string, maxConcurrent int, logger *slog.Logger) *Executor
func (e *Executor) Run(ctx context.Context, spec *agentv1.TaskSpec, emit func(*agentv1.TaskEvent)) error
// 顺序执行步骤；每步：
// 1. 查本地幂等记录（<stateDir>/tasks/<task_id>.json），已成功 → 直接发 step_succeeded（带上次 result），不执行
// 2. CheckPolicy → 拒绝则步骤失败，error 为 ErrPolicyDenied 包装
// 3. 带步骤超时执行；emit log 行；成功/失败记录结果并持久化
// 事件 seq 任务内递增；task_started/step_started/.../task_succeeded|task_failed 完整序列
// 每个事件先写本地文件再 emit（断线不丢）
// 返回 nil 表示任务成功；步骤失败返回 error（任务失败事件已发）
func (e *Executor) Cancel(taskID string)
// 取消该任务正在执行的步骤 ctx；任务终态 task_cancelled
func (e *Executor) ActiveCount() int
func (e *Executor) LoadCached(taskID string) (*CachedTask, error) // Task 8 补报用
type CachedTask struct {
    Spec   *agentv1.TaskSpec
    Status string
    Events []*agentv1.TaskEvent
    AckSeq int64 // 控制面已确认的最大 seq
}
func (e *Executor) MarkAcked(taskID string, seq int64) error
```

并发限制：`ActiveCount() >= MaxConcurrentTasks` 时 Run 立即返回 `ErrTooManyTasks`。

- [ ] **Step 1: 写失败测试**：`TestExecutorRunsStepsInOrder`（事件序列完整、seq 连续）、`TestExecutorIdempotentReplay`（同 task_id 第二次 Run：已成功步骤不执行——用计数模块验证——直接重放结果）、`TestExecutorStepTimeout`（sleep 步骤 timeout_seconds=1 → 步骤失败）、`TestExecutorStepFailureStopsTask`（第二步失败则第三步不执行）、`TestExecutorConcurrencyLimit`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增任务执行器（幂等、超时、取消、持久化）`

---

### Task 7: agent 任务服务接入

**Files:**
- Create: `internal/agent/task/service.go`、`internal/agent/task/service_test.go`
- Modify: `internal/agent/run.go`（AgentService 注册真实 RunTask/CancelTask；Hello 能力列表加 `tasks.v1`）

**Interfaces:**
- Consumes：Task 6 的 Executor、P1 的 run.go AgentService 骨架
- Produces:

```go
type Service struct{ ... } // 实现 agentv1.AgentServiceServer 的 RunTask/CancelTask
func NewService(exec *Executor, denial func(*agentv1.PolicyDenial), logger *slog.Logger) *Service
// RunTask：exec.Run，事件逐条 stream.Send；ErrPolicyDenied 时调 denial 回调
// CancelTask：exec.Cancel，返回 Ack
```

run.go：构造 Registry（注册全部模块）+ Executor + Service，替换 P1 的 GetFacts-only 实现（保留 GetFacts）。

- [ ] **Step 1: 写失败测试**：`TestRunTaskStreamsEvents`（真实 gRPC over yamux，参考 P1 gateway_test 模式）、`TestCancelKillsRunningStep`（sleep 30 步骤 → CancelTask → 1 秒内收到 task_cancelled）、`TestPolicyDenialReported`（monitor 模式 → 任务 failed + denial 回调收到记录）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 运行全量 agent 测试确认无回归**：`go test ./internal/agent/... -v`
- [ ] **Step 6: 提交** `feat: 新增 agent 任务服务与策略拒绝上报`

---

### Task 8: 断线事件补报

**Files:**
- Create: `internal/agent/task/replay.go`、`internal/agent/task/replay_test.go`
- Modify: `internal/agent/run.go`（重连成功后触发补报）

**Interfaces:**
- Consumes：Task 6 的 CachedTask/MarkAcked、P1 的 ControlServiceClient
- Produces:

```go
func Replay(ctx context.Context, client agentv1.ControlServiceClient, exec *Executor, logger *slog.Logger) error
// 扫描 <stateDir>/tasks/ 下所有缓存：
// 发送 seq > AckSeq 的事件（ReportTaskEvents 流）
// 收到 Ack 后 MarkAcked(最大 seq)
// 终态任务全部确认后删除缓存文件
// 进程重启后缓存中 status=running 的任务：补发 task_failed（message="agent 重启，任务中断"）再补报
```

run.go：每次连接成功（Hello 之后）调用 Replay。

- [ ] **Step 1: 写失败测试**：`TestOfflineEventsReplayedOnce`（模拟断线：exec 跑完任务但 emit 目标不可用 → 缓存有事件；Replay 到 mock client → 事件完整；再次 Replay → 不重复发送）、`TestReplayResumesFromAck`（AckSeq 之前的事件不重发）、`TestRestartMarksRunningFailed`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增任务事件断线补报`

---

### Task 9: 控制面任务服务

**Files:**
- Create: `internal/task/service.go`、`internal/task/service_test.go`

**Interfaces:**
- Consumes：Task 2 的 store 方法、P1 的 `server.Session`（Session.Agent 是 AgentServiceClient）
- Produces:

```go
type Service struct{ ... }
// 注意：internal/task 不能 import internal/server（Task 10 会反向 import，循环依赖）
// 会话用接口抽象，server 在 Task 10 接线时提供适配
type AgentSession interface { AgentClient() agentv1.AgentServiceClient }
type SessionLookup interface { Session(nodeID string) (AgentSession, bool) }
func NewService(st *store.Store, sessions SessionLookup, logger *slog.Logger) *Service

func (s *Service) Create(ctx context.Context, nodeID, instance string, steps []*agentv1.Step) (store.Task, error)
// uuid 生成 task_id；store.CreateTask（锁检查）；节点在线则 go dispatch
func (s *Service) dispatch(t store.Task)
// session.Agent.RunTask；事件经 IngestEvents 入库；流结束按最终事件定终态
// 节点离线：任务留 pending；会话建立时由 Reconcile 触发下发
func (s *Service) IngestEvents(nodeID string, evs []*agentv1.TaskEvent) error
// 校验任务属于该 node；AppendTaskEvents 去重；按事件更新任务状态
func (s *Service) Cancel(ctx context.Context, taskID string) error
// 在线 → session.Agent.CancelTask；离线 → 直接置 cancelled（agent 未收到则幂等键保护）
func (s *Service) Get / List // 包装 store
```

- [ ] **Step 1: 写失败测试**：`TestCreateLocksInstance`、`TestDispatchStreamsToStore`（fake AgentServiceClient 发事件 → 任务 succeeded、事件入库）、`TestIngestRejectsForeignNode`（node A 报 node B 的任务 → 拒绝）、`TestCancelOfflineTask`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增控制面任务编排服务`

---

### Task 10: 事件接收与重连核对

**Files:**
- Modify: `internal/server/control.go`（ReportTaskEvents、ReportPolicyDenial 实现）
- Modify: `internal/server/server.go`（接线 task.Service；会话建立时触发核对与 pending 下发）
- Create: `internal/task/reconcile.go`、`internal/server/task_test.go`

**Interfaces:**
- Consumes：Task 9 的 Service
- Produces:

```go
func (s *Service) Reconcile(ctx context.Context, nodeID string)
// 会话建立时调用：
// 1. pending 任务 → dispatch
// 2. running 任务 → 等待核对窗口（默认 10s，可配）；窗口内无新事件 → UpdateTaskStatus(unknown)
func (s *Service) RecordDenial(nodeID string, d *agentv1.PolicyDenial)
// slog.Warn + 存 setting/表（M2 简单记审计日志 action="policy.denial"）
```

ControlService.ReportTaskEvents：Recv 循环 → IngestEvents（nodeID 取自会话）→ Ack。
ReportPolicyDenial：RecordDenial → Ack。
ReportAudit：Recv 循环 → 每条记录写控制面审计日志（actor="node:<nodeID>"，action 取自记录，result="success"）→ Ack。

- [ ] **Step 1: 写失败测试**：`TestReportTaskEventsIngests`、`TestReconcileMarksUnknown`（任务 running、agent 重连后无任何事件 → 窗口后 unknown）、`TestReconcileDispatchesPending`、`TestPolicyDenialAudited`、`TestReportAuditAppends`
- [ ] **Step 2-4: TDD 循环**（核对窗口测试用 100ms）
- [ ] **Step 5: 全量回归**：`go test ./... -count=1`
- [ ] **Step 6: 提交** `feat: 新增任务事件接收与重连状态核对`

---

### Task 11: 任务 API 与 CLI

**Files:**
- Create: `internal/api/tasks.go`、`internal/api/tasks_test.go`、`internal/cli/task.go`
- Modify: `internal/api/router.go`、`internal/api/openapi.go`、`internal/cli/server.go`、`internal/server/server.go`（RouterOptions 接 TaskService）

**Interfaces:**
- Consumes：Task 9/10 的 Service
- Produces:
  - `POST /api/v1/tasks`：`{"node_id","instance"(可选),"steps":[{"id","idempotency_key","module","args"(JSON对象),"timeout_seconds"}]}` → 201 + 任务 JSON；锁冲突 → 409
  - `GET /api/v1/tasks?node_id=&status=` → 列表
  - `GET /api/v1/tasks/{id}` → 任务 + 事件列表
  - `POST /api/v1/tasks/{id}/cancel` → 204
  - CLI：`opsx task list [--node] [--status] [--json]`、`opsx task get <id>`（直读数据目录，与 node list 一致）。`task run/cancel` 需要在线会话下发，M2 暂无 API Token 机制，推迟到 M2-P4 与批量分发一起经 REST API 实现；本计划 e2e 用 HTTP API 验证 run/cancel。
  - OpenAPI spec 同步补 4 个端点

- [ ] **Step 1: 写失败测试**：`TestTaskAPICreateAndGet`、`TestTaskAPILockConflict409`、`TestTaskAPICancel`、`TestTaskCLI`（进程内 cobra）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增任务管理 API 与命令行`

---

### Task 12: 端到端测试与交叉编译

**Files:**
- Create: `test/e2e/task_test.go`

**Interfaces:**
- Consumes：全部前置 Task
- Produces: 完整生命周期 e2e

- [ ] **Step 1: 写端到端测试**

`TestTaskEndToEnd`：起控制面 + agent 加入上线（manage 模式策略，writable 含临时目录）→ API 创建任务（file.write 写文件 + exec.command echo）→ 5 秒内任务 succeeded、目标文件内容正确、事件完整 → 重复创建同 instance 任务验证 409 → cancel 一个 sleep 任务验证 cancelled。

`TestTaskOfflineCompletion`：任务执行中切断 agent 连接（关 yamux 会话）→ agent 继续执行完成 → 重连 → 控制面任务 succeeded 且事件无重复。

- [ ] **Step 2: 运行**：`go test ./test/e2e/... -run Task -v -count=3`
- [ ] **Step 3: 全量 + 交叉编译**

Run: `go test ./... -count=1`；三架构 `go build ./cmd/...`
Expected: 全部通过

- [ ] **Step 4: 提交** `feat: 新增任务引擎端到端测试`
