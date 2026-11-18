# M2-P4 Docker 分发与实时日志 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出 systemd 运行时的包安装机制和 docker-engine 内置包定义，支持按节点/分组批量分发（含部署预览）；实现 TailLogs 实时日志（journald/容器，SSE 转发到界面，控制面不存储）；补齐任务管理 UI、日志查看 UI、部署对话框，以及 M2-P1 推迟的 CLI task run/cancel 和 pkg deploy。至此 M2 全部交付。

**Architecture:** 新增 `internal/deploy` 包：把包的 runtimes.systemd 声明（artifacts/files/unit）+ 参数渲染成任务步骤序列（artifact.fetch → file.extract → file.write 配置与 unit → systemd.install → systemd.start → health.wait），实例目录按规格第 4 节布局（releases/<version>-<revision>/、shared/）；current 符号链接切换属升级/回滚（M3），本计划 unit 直接引用 release 路径。agent 新增 systemd.install 模块（unit 文件装入 /etc/systemd/system + daemon-reload + enable，opsx- 前缀强制）。docker-engine 内置包 embed 规格 17.4 定义（制品来自离线 bundle 导入，不内置二进制）。控制面新增批量部署 API（每节点一个任务 + 预检）与预览 API（规格 6.6）、SSE 日志端点（TailLogs 流转发）。前端新增任务页、日志页、部署对话框；CLI 增加 login（会话保存）+ task run/cancel + pkg deploy。

**Tech Stack:** Go 1.26、既有依赖；前端 React 18 + antd 5（已就绪），无新增第三方依赖。

**Spec:** `docs/specs/`，主要依据 [03-package-format.md](../../specs/03-package-format.md) 第 4、7.1、17.4 节，[02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 4 节（TailLogs），[07-operations.md](../../specs/07-operations.md) 第 5 节，[08-delivery-walkthrough.md](../../specs/08-delivery-walkthrough.md) 第 5.3-5.4 节。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26.7`；所有构建 `CGO_ENABLED=0`，三架构交叉编译。
- 许可证 Apache-2.0；本计划不引入新依赖。
- 平台生成的 unit 名一律带 `opsx-` 前缀（规格 03 第 7.1 节）；systemd.install 拒绝无前缀 unit。
- 实例目录布局：`/opt/opsx/apps/<实例名>/releases/<version>-<revision>/`、`shared/`；scope:node 包实例名 = 包名。本计划不做 current 符号链接切换（M3 升级/回滚）。
- 部署只做 systemd 运行时；compose 运行时（docker load 镜像）留 M3。
- docker-engine 制品（静态二进制 tgz）不内置，经离线 bundle 导入；loong64 制品来自社区构建（规格 06）。
- 日志实时查看经 TailLogs 流式返回，**控制面不存储日志**（规格 07 第 5 节）；SSE 端点走管理员会话认证（GET 豁免 CSRF）。
- journald 日志源只允许 opsx- 前缀 unit（与本地策略一致）；容器日志源经 docker logs。
- 批量部署：每节点一个任务（instance=包名），节点级预检（M2-P3 机制），单节点失败不影响其他节点；部署预览返回渲染后的步骤与文件内容，不创建任务（规格 6.6）。
- CLI 会话：`opsx login` 保存会话 Cookie 到 `~/.opsx/session.json`（0600）；task run/cancel、pkg deploy 经 REST API。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。

## Review Focus

1. **unit 前缀绕过**：systemd.install 对无 opsx- 前缀的 unit 必须拒绝，路径穿越（src 含 ..）必须拒绝。测试：Task 3 `TestSystemdInstallPrefixEnforced`。
2. **批量部署单点失败扩散**：一个节点预检失败或离线，其他节点任务正常创建执行。测试：Task 5 `TestBatchDeployIsolatesFailures`。
3. **日志流泄漏**：SSE 客户端断开后，agent 侧 TailLogs 流必须被取消（journalctl 子进程退出）。测试：Task 7 `TestSSEDisconnectCancelsStream`。
4. **部署预览不产生副作用**：preview 端点不创建任务、不写任何状态。测试：Task 5 `TestDeployPreviewNoSideEffects`。
5. **渲染注入**：包模板渲染仍走白名单函数，参数中的恶意模板字符串不被二次执行。测试：Task 2 `TestBuildStepsRendersOnce`。

---

## 本计划在 M2 中的位置

| 计划 | 内容 | 依赖 |
|---|---|---|
| M2-P1 任务引擎 | 已完成 | M1 |
| M2-P2 制品库与包导入 | 已完成 | P1 |
| M2-P3 最小服务器基线 | 已完成 | P1、P2 |
| **M2-P4（本计划）** | systemd 安装机制、docker-engine 包、批量分发、TailLogs、任务/日志 UI、CLI 补齐 | P1-P3 |

本计划**不做**：compose 运行时与镜像加载（M3）、current 切换/升级/回滚（M3）、配置漂移检测（M3）、Loki 集中日志（可选，推迟）、告警（M3）。

## 文件结构

```text
proto/opsx/agent/v1/agent.proto          # （修改）LogRequest/LogLine
internal/agent/task/systemd_install.go   # systemd.install 模块
internal/deploy/builder.go               # systemd 步骤构造 + 实例目录布局
internal/deploy/builder_test.go
internal/server/builtin/docker.yaml      # docker-engine 包定义（embed）
internal/server/builtin/templates/       # daemon.json.tmpl 等
internal/server/builtin/builtin.go       # （修改）注册 docker-engine
internal/api/deploy.go                   # 批量部署 + 预览 API
internal/agent/logs.go                   # TailLogs 实现（journald/container）
internal/api/logs.go                     # SSE 日志端点
internal/cli/auth.go                     # opsx login
internal/cli/task.go                     # （修改）task run/cancel
internal/cli/pkg.go                      # （修改）pkg deploy
web/src/pages/Tasks.tsx                  # 任务列表/详情
web/src/pages/Logs.tsx                   # 日志查看
web/src/pages/Packages.tsx               # 包列表 + 部署对话框
test/e2e/deploy_test.go                  # 端到端
```

---

### Task 1: TailLogs 协议消息

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`、重新生成 `gen/`

**Interfaces:**
- Produces:

```protobuf
message LogRequest {
  string source = 1;      // journald|container
  string unit = 2;        // journald: unit 名（opsx- 前缀）
  string container = 3;   // container: 名称或 ID
  int64 tail_lines = 4;   // 初始历史行数，默认 100
  bool follow = 5;
}
message LogLine {
  int64 timestamp = 1;    // Unix 毫秒
  string stream = 2;      // stdout|stderr
  string message = 3;
}
```

- [ ] **Step 1: 补全 proto**（替换空占位；RPC 列表不变）
- [ ] **Step 2:** `go tool buf lint && go tool buf generate && go build ./...`
- [ ] **Step 3: 提交** `feat: 补全 TailLogs 日志协议消息`

---

### Task 2: systemd 步骤构造器

**Files:**
- Create: `internal/deploy/builder.go`、`builder_test.go`

**Interfaces:**
- Consumes：pkgformat.Package（Runtimes map[string]yaml.Node）、render.Render/NewValidateContext、pkgformat.Lock
- Produces:

```go
const AppsRoot = "/opt/opsx/apps"
type Layout struct {
    Instance string  // scope:node → 包名；scope:instance → 调用方传入
    Base     string  // AppsRoot/<instance>
    Release  string  // Base/releases/<version>-<revision>
    Shared   string  // Base/shared
}
func NewLayout(pkg *pkgformat.Package, instance string) Layout
type BuildOptions struct {
    Arch   string         // linux/amd64 → amd64
    Params map[string]any // 合并默认值后的参数
}
func BuildSystemdSteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, opts BuildOptions) ([]*agentv1.Step, []RenderedFile, error)
// templates key=包内相对路径（如 templates/daemon.json.tmpl），调用方从包归档或 builtin embed 提供
// pkgformat.Package 最小扩展：加 Resources yaml.Node 字段（yaml:"resources"）
// 解析 runtimes.systemd（yaml.Node → 结构：artifacts[]{src,dest,extract}、files[]{template,dest}、
//   unit{name,exec,user,env_file,restart}、resources{memory.limit,cpu.limit}）
// 渲染上下文：NewValidateContext + Params 覆盖 + Instance{Release,Shared,Name} + Version/Arch
// 步骤序列（幂等键 = sha256(模块+args)[:16]）：
// 1. 每个 artifact：artifact.fetch {sha256(锁中按 src 渲染后匹配), size, dest: Release/<dest>}
//    extract:true → 追加 file.extract {src: Release/<src>, dest: Release/<dest 目录>}
// 2. 每个 file：渲染模板 → file.write {path: Release 或 Shared/<dest>, content, mode}
//    （dest 以 shared/ 开头 → Shared 目录；env_file 权限 0600）
// 3. unit 文件：生成 systemd unit 内容（[Unit] Description/After=network-online.target + unit.after 列表，
//    [Service] ExecStart/User/EnvironmentFile/Restart=on-failure，resources → MemoryMax/CPUQuota，
//    [Install] WantedBy=multi-user.target）→ file.write {path: Release/units/<name>.service}
//    unit.name 必须 opsx- 前缀（无前缀报错，包定义责任）
//    extra_units：files 中 dest 以 units/ 开头的 .service 文件视为附加 unit（如 containerd），
//    按文件名排序在主 unit 之前依次 install+start
// 4. systemd.install {src: unit 路径, name}（附加 unit 先于主 unit）
// 5. systemd.start {unit: name}（附加 unit 先于主 unit）
// 6. health.wait（pkg.Health["readiness"] → 对应 args；缺省跳过）
// RenderedFile{Path, Content, Mode}：预览用（步骤 2/3 的渲染结果）
// 模板只渲染一次（渲染结果作为 file.write 的 content，不再含模板语法）
```

- [ ] **Step 1: 写失败测试**：`TestBuildSystemdStepsDockerExample`（规格 17.4 包 + 假 lock → 步骤序列正确：fetch→extract→files→unit→install→start→health）、`TestBuildStepsRendersOnce`（content 无 {{ }}、参数注入不二次执行）、`TestBuildStepsRejectsBadUnitName`、`TestLayoutPaths`、`TestEnvFileMode0600`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 systemd 运行时任务步骤构造器`

---

### Task 3: systemd.install 模块

**Files:**
- Create: `internal/agent/task/systemd_install.go`、`systemd_install_test.go`
- Modify: `internal/agent/run.go`（注册模块）

**Interfaces:**
- Consumes：M2-P1 Module 接口、systemd 模块的 systemctlFn 注入模式
- Produces:

```go
func NewSystemdInstall() Module // "systemd.install"，DefaultTimeout 2m
// args {"src":"/opt/opsx/apps/.../units/opsx-docker.service","name":"opsx-docker.service"}
// 校验：name 必须 opsx- 前缀且为合法 unit 文件名（无路径分隔符）；src 必须在可写路径内（CheckPolicy 扩展）
// 读 src → 写 /etc/systemd/system/<name>（0644，内容不变则跳过）→ systemctl daemon-reload → systemctl enable <name>
// result {"name","installed":bool}
// 非 Linux → ErrUnsupportedPlatform（变更类模块）
```

module.go CheckPolicy：systemd.install 的 src 走可写路径检查（同 file.*）。

- [ ] **Step 1: 写失败测试**：`TestSystemdInstallPrefixEnforced`（nginx.service 拒绝）、`TestSystemdInstallPathTraversal`（name 含 ../ 拒绝）、`TestSystemdInstallIdempotent`（内容不变不重写、daemon-reload 仍执行）、`TestSystemdInstallSequence`（mock 命令顺序：写文件→daemon-reload→enable）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 systemd.install 模块`

---

### Task 4: docker-engine 内置包

**Files:**
- Create: `internal/server/builtin/docker.yaml`、`internal/server/builtin/templates/daemon.json.tmpl`、`containerd.service.tmpl`
- Modify: `internal/server/builtin/builtin.go`（注册第二个内置包）、`builtin_test.go`

**Interfaces:**
- Consumes：Task 2 的构造器约定（unit 字段格式）
- Produces:
  - docker.yaml：规格 17.4 原文适配（apiVersion/metadata docker-engine 29.9.3-1/platforms 三架构/scope:node/provides:[docker,container-runtime]/params data_root、registry_mirrors、log_max_size、log_max_file/runtimes.systemd{artifacts:[docker-{{.Version}}-{{.Arch}}.tgz extract], files:[daemon.json.tmpl→shared/daemon.json, containerd.service.tmpl→units/opsx-containerd.service], unit{name:opsx-docker, exec: dockerd --config-file ...}}/preflight:[kernel >=4.18, cgroup v2_or_v1, conflicts docker-ce podman-docker, disk_free data_root 30Gi]/health.readiness exec docker info/upgrade.rollback:switch）
  - daemon.json.tmpl：{"data-root": "{{ .Params.data_root }}", "registry-mirrors": {{ toJson .Params.registry_mirrors }}, "log-driver": "json-file", "log-opts": {"max-size": "{{ .Params.log_max_size }}", "max-file": "{{ .Params.log_max_file }}"}}
  - containerd.service.tmpl：containerd unit（ExecStart={{ .Instance.Release }}/bin/containerd，Restart=on-failure）
  - 注意：dockerd 依赖 containerd 先启动——docker.yaml 的 unit 声明 after: [opsx-containerd.service]；
    containerd unit 经 files 的 units/opsx-containerd.service 走构造器的 extra_units 机制（Task 2 已实现），
    自动在主 unit 之前 install+start
  - Register 注册 docker-engine（trust=builtin）；**制品不在库中时注册仍成功**（包定义与制品解耦，部署时才校验 lock 制品存在）
  - DockerPackageID 常量

- [ ] **Step 1: 写失败测试**：`TestDockerPackageValid`（Validate + ParsePreflight 通过）、`TestDockerTemplatesRender`（默认参数渲染 daemon.json 合法 JSON）、`TestDockerRegisterIdempotent`、`TestDockerBuildSteps`（经 Task 2 构造器：containerd 先于 dockerd install+start、After 含 opsx-containerd.service）
- [ ] **Step 2-4: TDD 循环**（只改 builtin 目录文件，不改 internal/deploy——构造器能力由 Task 2 提供）
- [ ] **Step 5: 提交** `feat: 新增 docker-engine 内置包定义`

---

### Task 5: 批量部署与预览 API

**Files:**
- Create: `internal/api/deploy.go`、`deploy_test.go`
- Modify: `internal/api/router.go`、`openapi.go`、`middleware.go`（auditActions package.deploy）

**Interfaces:**
- Consumes：Task 2 BuildSystemdSteps、Task 4 内置包、M2-P3 CreateWithPreflight/ParsePreflight、store.ListNodes
- Produces:
  - `POST /api/v1/packages/deploy`：{"package_id","node_ids":[...] 或 "group":"prod","params":{...},"instance"(scope:instance 时)}
    - 读包 + lock → 目标节点展开（group → ListNodes 过滤；node_ids 校验存在）
    - 每节点：BuildSystemdSteps（Arch 取节点平台）→ CreateWithPreflight（包 preflight，instance=包名或指定）
    - 单节点失败（离线/预检/锁）记录错误继续其他节点
    - 返回 {"tasks":[{"node_id","task_id","status","error"}]}
  - `POST /api/v1/packages/deploy/preview`：{"package_id","node_id","params"}
    - 返回 {"steps":[...],"files":[{path,content,mode}],"preflight":[...]}，**不创建任务**
  - scope:instance 包本计划只支持指定 instance 名（完整实例管理 M3）

- [ ] **Step 1: 写失败测试**：`TestBatchDeployCreatesPerNodeTasks`、`TestBatchDeployIsolatesFailures`（一节点离线其余正常）、`TestDeployByGroup`、`TestDeployPreviewNoSideEffects`（任务数不变）、`TestDeployPreviewRendersFiles`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增包批量部署与预览 API`

---

### Task 6: agent TailLogs 实现

**Files:**
- Create: `internal/agent/logs.go`、`logs_test.go`

**Interfaces:**
- Consumes：Task 1 proto
- Produces:

```go
func TailLogs(req *agentv1.LogRequest, stream agentv1.AgentService_TailLogsServer) error
// journald：unit 必须 opsx- 前缀；journalctl -u <unit> -n <tail> -f -o json
//   （注入变量 journalctlFn；解析 JSON 行：__REALTIME_TIMESTAMP usec→ms、MESSAGE、PRIORITY≤3→stderr）
// container：docker logs --tail <tail> -f <container>（注入变量 dockerLogsFn；行→LogLine，stream=stdout）
// follow=false：输出历史后返回；follow=true：持续到 stream.Context() 取消
// 命令经 exec.CommandContext(stream.Context(), ...)，ctx 取消 → 子进程退出
// 单行超过 64KiB 截断；非法 source/unit 前缀 → codes.InvalidArgument
```

- [ ] **Step 1: 写失败测试**：`TestTailLogsJournald`（mock journalctlFn 输出 JSON 行 → LogLine 时间戳/内容正确）、`TestTailLogsContainer`、`TestTailLogsRejectsNonOpsxUnit`、`TestTailLogsNoFollow`（历史输出后结束）、`TestTailLogsCancelKillsProcess`（helper process 模式）
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 agent TailLogs 日志流实现`

---

### Task 7: TailLogs RPC 接入与 SSE 端点

**Files:**
- Modify: `internal/agent/run.go`（agentService 加 TailLogs）
- Create: `internal/api/logs.go`、`logs_test.go`
- Modify: `internal/api/router.go`、`openapi.go`、`internal/server/server.go`（如需接线）

**Interfaces:**
- Consumes：Task 6 TailLogs、P1 Session.Agent
- Produces:
  - agentService.TailLogs → agent.TailLogs(req, stream)
  - `GET /api/v1/nodes/{id}/logs?source=journald&unit=opsx-docker&tail=100&follow=true`
    - 会话认证（GET 豁免 CSRF）；节点离线 → 503
    - session.Agent.TailLogs(ctx, req) → SSE 转发：`Content-Type: text/event-stream`，每行 `data: <LogLine JSON>\n\n`
    - r.Context().Done() → cancel stream ctx（agent 子进程退出）
    - 流错误 → SSE event: error + 结束

- [ ] **Step 1: 写失败测试**：`TestSSELogsStreams`（fake agent TailLogs 发 3 行 → SSE 收到 3 个 data 事件）、`TestSSEDisconnectCancelsStream`（客户端断开 → fake stream ctx 被取消）、`TestSSELogsOfflineNode503`、`TestSSELogsRequiresSession`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 TailLogs RPC 接入与 SSE 日志端点`

---

### Task 8: CLI 补齐（login / task run/cancel / pkg deploy）

**Files:**
- Create: `internal/cli/auth.go`、`auth_test.go`
- Modify: `internal/cli/task.go`（run/cancel）、`internal/cli/pkg.go`（deploy）、`internal/cli/server.go`（注册）

**Interfaces:**
- Consumes：Task 5/7 的 API、P3 登录 API
- Produces:
  - `opsx login --server URL --username admin`：密码交互输入（term.ReadPassword，非 TTY 从 OPSX_PASSWORD 环境变量）→ POST /api/v1/auth/login → 会话 Cookie + CSRF 存 `~/.opsx/session.json`（0600，{server, cookie, csrf}）
  - `opsx task run --node <id> --spec <file.json> [--instance NAME]`：读会话 → POST /api/v1/tasks → 输出 task_id
  - `opsx task cancel <id>`：POST cancel
  - `opsx pkg deploy --package <id> (--nodes id1,id2 | --group G) [--params <file.json>] [--instance NAME]`：POST deploy → 输出每节点任务表
  - 会话过期/缺失 → 提示先 login（错误信息明确）
  - TLS：login 支持 --ca-file（CA PEM 路径）构造 RootCAs（自签 CA 场景）；缺省时用系统信任库（正式证书场景）

- [ ] **Step 1: 写失败测试**：`TestLoginSavesSession`（httptest TLS 服务器 + 真登录流程，OPSX_PASSWORD 环境变量）、`TestTaskRunViaAPI`、`TestTaskCancelViaAPI`、`TestPkgDeployViaAPI`、`TestMissingSessionHint`
- [ ] **Step 2-4: TDD 循环**
- [ ] **Step 5: 提交** `feat: 新增 CLI 登录与任务/部署命令`

---

### Task 9: 前端任务页、日志页、部署对话框

**Files:**
- Create: `web/src/pages/Tasks.tsx`、`Logs.tsx`、`Packages.tsx`
- Modify: `web/src/App.tsx`（路由 + 侧边栏）、`web/src/api/client.ts`（新 API）、`internal/ui/dist/`（重新构建嵌入）

**Interfaces:**
- Consumes：Task 5/7 API、M1-P3 前端框架（AppLayout/深色主题）
- Produces:
  - Tasks.tsx：任务列表（节点/状态过滤，自动刷新 5s）→ 详情抽屉（事件时间线：step_started/log/succeeded/failed，seq 排序）→ 取消按钮（running 时）
  - Logs.tsx：节点选择 + 来源（journald unit 输入 / container 输入）+ tail 行数 → EventSource 连接 SSE → 滚动日志视图（自动滚动开关、暂停/继续、清空）；深色等宽字体
  - Packages.tsx：包列表（trust 标签）→ 部署对话框（选节点/分组、params JSON 编辑、预览按钮展示渲染文件、部署按钮）→ 部署结果每节点任务链接
  - 侧边栏加：任务、日志、安装包
  - `npm run build` → 复制到 internal/ui/dist → go build 验证嵌入

- [ ] **Step 1: 实现三个页面 + 路由**
- [ ] **Step 2: 构建验证**：`cd web && npm run build`（tsc 无错误）
- [ ] **Step 3: 同步嵌入资源 + go build ./...**
- [ ] **Step 4: 提交** `feat: 新增任务、日志、安装包管理页面`

---

### Task 10: 端到端测试与交叉编译

**Files:**
- Create: `test/e2e/deploy_test.go`

**Interfaces:**
- Consumes：全部前置 Task
- Produces: 完整闭环 e2e

- [ ] **Step 1: 写端到端测试**

`TestDeployPreviewEndToEnd`（全平台）：起控制面 + agent → 导入测试 systemd 包（假制品：tar.gz 含 stub 脚本；参考 package_test.go 构造辅助）→ POST deploy/preview → 步骤序列与渲染文件内容正确、无任务创建。

`TestDeployEndToEnd`（Linux only，非 Linux t.Skip）：真实部署测试包（stub 制品 + health.wait exec true）。
按 os.Geteuid() 分支：root → 任务 succeeded、unit 存在于 /etc/systemd/system；
非 root（WSL 常态）→ fetch/extract/write 步骤成功、systemd.install 因权限失败、任务 failed 且事件链完整。
两种分支都验证了部署链路，成功路径的完整断言在 root 环境生效。

`TestSSELogsEndToEnd`（全平台）：验证 SSE 端点错误路径（离线节点 503、无会话 401）；
Linux 分支额外验证 journald 流建立（opsx- 前缀测试 unit 不存在时 journalctl 输出空但流正常）。
日志成功转发路径已由 Task 7 单元测试覆盖。

`TestCLITaskRunEndToEnd`（全平台）：opsx login（真实控制面，--ca-file）→ task run（file.write 步骤）→ succeeded → task cancel 一个 health.wait 长任务 → cancelled。

- [ ] **Step 2: 运行**：`go test ./test/e2e/... -run "Deploy|SSELogs|CLITask" -v -count=3`
- [ ] **Step 3: 全量 + 三架构交叉编译**
- [ ] **Step 4: 提交** `feat: 新增分发与日志端到端测试`
