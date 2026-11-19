# M3-P4 配置漂移与变更管理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 平台管理的配置文件被手工修改时定期检测、告警、展示差异，由人选择覆盖回去或接受为补丁（D-29）；变更窗口与手动冻结守住变更纪律（07 §12）；下次部署预览明确列出将被覆盖的手工改动与保留的补丁。

**Architecture:** 零 proto 改动，复用任务引擎：① 部署/升级时控制面把渲染后的文件哈希记入 expected_files（路径用 current 软链稳定路径，跨升级不变）；② 新 agent 只读模块 drift.check 比对哈希并回传差异内容（限大小），控制面调度器定期对在线且空闲节点发 drift.check 任务，结果从 task_events 的 step result 摄入为 drift_records；③ 接受→file_patches 存整文件补丁，后续渲染在模板渲染后应用补丁（部署保留手工改动）；覆盖→配置-only 重部署；④ 变更窗口/冻结存 settings，deployment/product 服务层统一 enforcement，窗口外须显式 override 并记审计（两人审批留 M4 RBAC）；⑤ 漂移页（浅色重写原型）+ 实例 Drawer 漂移面板 + 预览覆盖/补丁清单 + 设置页窗口/冻结。

**Tech Stack:** Go 1.26、既有依赖（store/task/agent/deployment/product/render/chi），**零新增依赖**。前端 React 18 + antd 5 浅色 + lucide；diff 展示用等宽双栏（不引 diff 库，行级 LCS 可选简单逐行对比）。

**Spec:** `docs/specs/`，主要依据 [07-operations.md](../../specs/07-operations.md) 第 7、12 节，[03-package-format.md](../../specs/03-package-format.md) 第 16 节（渲染记录哈希），决策 D-29。

## Global Constraints

- Go module `github.com/suaniao-tech/opsx`；`go 1.26.7`；`CGO_ENABLED=0` 三架构；许可证白名单不变，零新增依赖。
- D-29：漂移默认只告警不自动覆盖；接受=转换为参数或补丁记录（P4 用整文件补丁），之后部署保留；未处理漂移一直显示在实例页；下次部署预览明确列出将被覆盖的手工改动。
- 漂移检测只读：drift.check 模块不写任何文件；路径受 agent 本地策略 writable 前缀约束（CheckPolicy 扩展）；回传内容上限 256KB/文件，超出截断标记。
- 密钥安全：漂移差异与补丁内容经 API 输出时，已知密钥值掩码 ******（复用 deployment.MaskSecrets 思路）；补丁存储密封？补丁是配置内容非密钥参数——明文存 DB 但 API 输出掩码已知密钥值（与任务日志同策略）。
- 变更窗口/冻结（07 §12）：冻结期间禁止所有变更（deploy/upgrade/rollback/install/resume/config apply）；窗口外变更默认拒绝，显式 override=true 放行并记审计 change.override（两人审批接线留 M4 RBAC）；实例锁沿用 M2 既有。
- 环境标签（多环境）留 M4；P4 窗口/冻结为站点级（settings 键 change_window/change_freeze）。
- 调度器跳过有进行中部署任务的节点（避免把部署中间态报成漂移）；周期默认 5m，settings drift_interval 可调（最小 30s）。
- 前端浅色主题，新/重写页面先出原型；滚动限定区域。
- 提交 Conventional Commits 英文前缀中文 body；并行 subagent 只 stage 自己文件；不并发 go mod tidy（无依赖变更）。

## Review Focus

1. **接受后下次部署仍冲掉手工改动**（补丁未应用=接受语义失效）：渲染后应用补丁且预览保留——TestPatchAppliedOnRedeploy（Task 3）。
2. **部署中间态被报成漂移**（调度器撞正在写的节点）：跳过 busy 节点——TestDriftSkipsBusyNodes（Task 4）。
3. **冻结期间变更仍执行**：deploy/upgrade/install/apply 全拒——TestFreezeBlocksChanges（Task 5）。
4. **窗口外无 override 放行**：默认拒绝，override 记审计——TestWindowOutsideBlocked/TestWindowOverrideAudited（Task 5/6）。
5. **漂移差异泄漏密钥明文**：API diff/补丁输出掩码——TestDriftDiffMasksSecrets（Task 6）。
6. **升级后期望哈希路径失效**（release 目录随版本变）：expected_files 用 current 稳定路径——TestExpectedFilesUseCurrentPath（Task 3）。

---

## 文件结构

```text
internal/store/migrations/0016_drift.sql   # expected_files/drift_records/file_patches
internal/store/drift.go                    # 三表 CRUD
internal/agent/task/drift.go               # drift.check 只读模块
internal/agent/run.go / task/module.go     # （修改）注册 + CheckPolicy
internal/deployment/expected.go            # 部署时记录期望哈希（current 路径）
internal/deployment/service.go             # （修改）buildNode 应用补丁 + 预览覆盖/补丁清单
internal/drift/service.go                  # 调度器 + 摄入 + Resolve（accept/overwrite）
internal/change/window.go                  # 窗口/冻结判定（settings 读取）
internal/deployment/service.go / internal/product/service.go  # （修改）enforcement
internal/api/drift.go                      # 漂移 API + settings 窗口/冻结
docs/superpowers/design/pages/drift.html   # （重写）浅色文件漂移原型
web/src/pages/Drift.tsx                    # 漂移页
web/src/pages/Instances.tsx / Products.tsx / Settings.tsx  # （修改）
test/e2e/drift_test.go
```

## 并行批次

A: Task 1+2（store / agent 模块）→ B: Task 3（deployment 期望+补丁）→ C: Task 4+5（drift 服务 / 窗口冻结）→ D: Task 6（API）；Task 7 原型重写随时并行 → E: Task 8（UI）→ F: Task 9（e2e）。

---

### Task 1: 漂移存储

**Files:**
- Create: `internal/store/migrations/0016_drift.sql`、`internal/store/drift.go`、`drift_test.go`

**Interfaces:**
```sql
expected_files(deployment_id TEXT, node_id TEXT, path TEXT, sha256 TEXT, updated_at INTEGER, PK(deployment_id,node_id,path))
drift_records(id TEXT PK, deployment_id TEXT, node_id TEXT, path TEXT, expected_sha TEXT, actual_sha TEXT,
  actual_content TEXT, truncated INTEGER, status TEXT, detected_at INTEGER, resolved_at INTEGER, resolved_by TEXT)
  -- status: open|accepted|overwritten
file_patches(deployment_id TEXT, path TEXT, content TEXT, accepted_by TEXT, created_at INTEGER, PK(deployment_id,path))
```
```go
type ExpectedFile struct{ DeploymentID, NodeID, Path, SHA256 string; UpdatedAt time.Time }
type DriftRecord struct{ ID, DeploymentID, NodeID, Path, ExpectedSHA, ActualSHA, ActualContent string; Truncated bool; Status string; DetectedAt time.Time; ResolvedAt time.Time; ResolvedBy string }
type FilePatch struct{ DeploymentID, Path, Content, AcceptedBy string; CreatedAt time.Time }
var ErrDriftNotFound
// UpsertExpectedFile / ListExpectedFiles(ctx, depID, nodeID) / DeleteExpectedFiles(ctx, depID)（部署删除级联）
// CreateDriftRecord / GetDriftRecord / ListDriftRecords(ctx, filter{DeploymentID,NodeID,Status}) / UpdateDriftStatus(ctx, id, status, by)
// UpsertFilePatch / GetFilePatch / ListFilePatches(ctx, depID) / DeleteFilePatch
// 同 (dep,node,path) 已有 open 记录→更新 actual/detected 不新建（UpsertDrift 语义）
```

- [ ] **Step 1: 写失败测试**：TestExpectedFileUpsert、TestDriftUpsertKeepsSingleOpen、TestDriftStatusTransitions、TestFilePatchCRUD、TestDriftListFilters
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增配置漂移与补丁存储`

---

### Task 2: drift.check agent 模块

**Files:**
- Create: `internal/agent/task/drift.go`、`drift_test.go`
- Modify: `internal/agent/run.go`（注册）、`internal/agent/task/module.go`（CheckPolicy：drift.check 的 files[].path 须 writable 前缀）

**Interfaces:**
```go
func NewDriftCheck() Module  // "drift.check"，DefaultTimeout 2m，全平台（只读，无 Linux 门控）
// args {"files":[{"path":"/opt/opsx/apps/x/current/shared/env","sha256":"..."}],"max_bytes":262144}
// 逐文件：读→sha256 比对；不匹配/缺失→mismatch{path,expected,actual(缺失=""),content(截断标记)}
// result {"mismatches":[...],"checked":N}；路径策略主会话 CheckPolicy 扩展（本 Task 直接做，无并行冲突）
```

- [ ] **Step 1: 写失败测试**：TestDriftCheckMatch（临时文件哈希一致→无 mismatch）、TestDriftCheckMismatch（改内容→回传 actual+content）、TestDriftCheckMissing、TestDriftCheckTruncates（超 max_bytes 截断标记）、TestDriftCheckPolicyDenied（writable 外路径）、TestDriftCheckReadOnly（执行前后文件 mtime/内容不变）
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增 drift.check 只读漂移检测模块`

---

### Task 3: 期望哈希记录与补丁应用

**Files:**
- Create: `internal/deployment/expected.go`、`expected_test.go`
- Modify: `internal/deployment/service.go`（buildNode 记录期望+应用补丁；Preview 覆盖/补丁清单）、`service_test.go`

**Interfaces:**
```go
// expected.go：
func recordExpectedFiles(ctx, st *store.Store, depID, nodeID string, steps []*agentv1.Step, layout deploy.Layout) error
// 提取 file.write 步骤：dest 在 Release 下→path=layout.Current+"/"+rel(dest,Release)；Shared 下→原路径；sha256(content)
func applyPatches(ctx, st, depID string, steps []*agentv1.Step, layout deploy.Layout) ([]string, error)
// file.write 步骤 path 匹配 file_patches（current 稳定路径↔release 路径换算）→content 替换为补丁；返回应用的补丁 path 列表
// Preview 增字段：OverwrittenDrift []string（open 漂移 path，本次将被覆盖）、AppliedPatches []string
```
buildNode：BuildSteps 后 applyPatches→recordExpectedFiles（用补丁后内容）；Deploy/Upgrade 同。Preview：渲染后同样应用补丁+列 open 漂移。

- [ ] **Step 1: 写失败测试**：TestExpectedFilesUseCurrentPath（升级换 release 后期望 path 不变）、TestPatchAppliedOnRedeploy（accept 补丁后二次部署 file.write content=补丁）、TestPreviewListsOverwrittenDrift、TestPreviewListsAppliedPatches、TestSharedFilesExpected
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 部署记录期望哈希并应用接受补丁`

---

### Task 4: 漂移调度与处置服务

**Files:**
- Create: `internal/drift/service.go`、`service_test.go`

**Interfaces:**
```go
func NewService(st *store.Store, tasks *task.Service, deps *deployment.Service, logger *slog.Logger) *Service
func (s *Service) RunOnce(ctx) error  // 调度一轮：在线节点（sessions）且无进行中部署任务（store 查 running/pending task by node）→
// 收集该节点全部 expected_files（跨部署）→无文件跳过→tasks.CreateWithPreflight(nodeID, "drift-<node短id>", [drift.check step], nil, nil)→
// 轮询终态→读 step_succeeded 事件 result→mismatches→UpsertDrift(open)；匹配的回填？open 记录若本次匹配→status overwritten? 不——匹配说明已恢复→标 overwritten（自动resolve，resolved_by="system"）
func (s *Service) Start(ctx, interval time.Duration)  // ticker goroutine，ctx 取消退出；interval 最小 30s
func (s *Service) List(ctx, filter) ([]store.DriftRecord, error)
func (s *Service) Accept(ctx, driftID, operator string) error  // open→accepted；UpsertFilePatch(dep,path,actual_content,operator)
func (s *Service) Overwrite(ctx, driftID, operator string) error  // open→overwritten；deps.Deploy(ctx, depID)（配置-only 同版本）→清记录
func (s *Service) Patches(ctx, depID) ([]store.FilePatch, error)
func (s *Service) DeletePatch(ctx, depID, path string) error
```

- [ ] **Step 1: 写失败测试**：TestRunOnceDetectsDrift（fake agent drift.check 回 mismatch→open 记录）、TestDriftSkipsBusyNodes（节点有 running 任务→不发 drift.check）、TestRunOnceResolvesRecovered（匹配→open 自动 overwritten/system）、TestAcceptCreatesPatch、TestOverwriteRedeploys（任务数+1 且记录 overwritten）、TestStartIntervalFloor
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增漂移调度检测与接受/覆盖处置`

---

### Task 5: 变更窗口与冻结

**Files:**
- Create: `internal/change/window.go`、`window_test.go`
- Modify: `internal/deployment/service.go`（Deploy/Upgrade/Rollback 入口 enforcement）、`internal/product/service.go`（Install/Upgrade/Resume/ConfirmBackup 续跑入口）、测试联动

**Interfaces:**
```go
// settings 键：change_window = JSON {"enabled":bool,"days":[0-6],"start":"22:00","end":"06:00"}（跨午夜支持）；
// change_freeze = JSON {"frozen":bool,"reason":string}；drift_interval = 秒数字符串
type Decision struct{ Allowed bool; Reason string; NeedsOverride bool }
func Check(ctx context.Context, st *store.Store, now time.Time) Decision  // frozen→拒；window enabled 且 now 不在窗口→NeedsOverride；否则允许
func CheckOverride(ctx context.Context, st *store.Store, now time.Time) error  // gate 签名；frozen→硬拒；NeedsOverride 且 ctx 无 WithOverride→错误「变更窗口外，需 override」
// 注入不改签名（并行安全）：deployment.Service 与 product.Service 各加 SetChangeGate(func(ctx context.Context) error)；
// nil=不检查（旧行为/既有测试不变）；server 接线 gate=change.CheckOverride（Task 6）。
// gate 内部：change.Check(ctx,st,time.Now())→frozen 硬拒（override 无效）；NeedsOverride 时读 ctx override 标记。
func WithOverride(ctx context.Context) context.Context  // API 层 ?override=true 时包装；gate 据此放行窗口外
// enforcement 入口：deployment.Deploy/Upgrade/Rollback、product.Install/Upgrade/Resume（ConfirmBackup 续跑同 Upgrade 路径）
```

- [ ] **Step 1: 写失败测试**：TestFreezeBlocksChanges（deploy/upgrade/install 全拒，override 无效）、TestWindowOutsideBlocked、TestWindowOverrideAllowed（WithOverride ctx 放行）、TestWindowCrossMidnight（22:00-06:00 含 23:00/02:00，拒 12:00）、TestWindowDisabledAllows、TestGateNilNoop
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增变更窗口与手动冻结门控`

---

### Task 6: 漂移与变更管理 REST API

**Files:**
- Create: `internal/api/drift.go`、`drift_test.go`
- Modify: `internal/api/router.go`（RouterOptions.Drift *drift.Service）、`middleware.go`（auditActions）、`openapi.go`、`deployments.go`/`products.go`（override 查询参数→change.WithOverride+审计 change.override）、`internal/server/server.go`（drift.NewService+Start(settings drift_interval)+SetChangeGate 接线）

**Interfaces:**
- GET /api/v1/drift?deployment_id=&node_id=&status= → {"drift":[DriftRecord]}（actual_content 经密钥掩码）
- GET /api/v1/drift/{id} → 裸对象（含 diff 所需 expected 内容：控制面重渲染？expected 内容不存——API 返回 expected_sha+actual_content，UI 用预览渲染内容做期望侧？决定：GET /{id} 附 expected_content（按当前部署配置重渲染该文件，应用补丁前）供双栏 diff；重渲染失败→expected_content 空+提示）
- POST /api/v1/drift/{id}/accept → 204；POST /{id}/overwrite → 202（异步 Overwrite）
- GET /api/v1/deployments/{id}/patches → {"patches":[...]}（content 掩码）；DELETE /api/v1/deployments/{id}/patches/{path} → 204
- POST /api/v1/drift/check-now {node_id?} → 202（手动触发 RunOnce 单节点）
- settings PUT 支持 change_window/change_freeze/drift_interval（既有 settings API 键值透传？读 settings.go 确认白名单键机制，加三键）
- deploy/upgrade/install/resume/apply 接受 ?override=true → 窗口外放行+审计 change.override（freeze 仍拒）
- 审计：drift.accept/overwrite/check、change.override、settings 变更沿用既有
- nil→501

- [ ] **Step 1: 写失败测试**：TestDriftListAPI、TestDriftDiffMasksSecrets（actual_content 含已知密钥→******）、TestDriftAcceptAPI（补丁生成+审计）、TestDriftOverwriteAPI（202+重部署）、TestPatchesAPI（掩码+删除）、TestOverrideAPI（窗口外 403/override 202+审计、freeze 403）、TestCheckNowAPI、TestSettingsChangeKeys
- [ ] **Step 2-4: TDD** → **Step 5: 提交** `feat: 新增漂移处置与变更管理 API`

---

### Task 7: 漂移页原型重写（浅色）

**Files:**
- Modify: `docs/superpowers/design/pages/drift.html`（旧深色 opsx.css 版整体重写为浅色内联）

**Interfaces:** 浅色 token（web/src/index.css）；内容：统计卡（open 漂移数/涉及节点/补丁数）+ 漂移列表（节点/实例/文件路径/期望 vs 实际 sha 短码/检测时间/状态 Tag）+ 详情 Drawer **双栏 diff**（期望=重渲染内容 vs 实际，等宽 JetBrains Mono，差异行高亮，密钥 ******）+ 操作：接受为补丁（Popconfirm 说明后续部署保留）/覆盖回去（Popconfirm 说明将重部署）+ 补丁管理 tab（列表+删除）+ 页头「检测周期 5m · 只告警不自动覆盖（D-29）」+ 手动立即检测按钮；侧边栏浅色互通。

- [ ] **Step 1: 重写** → **Step 2: DOM 桩自查** → **Step 3: 提交** `docs: 重写配置漂移页原型为浅色文件漂移语义`

---

### Task 8: 漂移与变更管理 UI

**Files:**
- Create: `web/src/pages/Drift.tsx`
- Modify: `web/src/pages/Instances.tsx`（Drawer 漂移面板：open 漂移列表+diff+接受/覆盖；预览 Modal 增「将被覆盖的手工改动」与「保留的补丁」清单）、`Products.tsx`（冻结/窗口外提示+override 勾选）、`Settings.tsx`（变更窗口配置表单+冻结开关+reason+检测周期）、`api/client.ts`、`App.tsx`/`AppLayout.tsx`（/drift 菜单 GitCompare 类图标）

**Interfaces:** 按 Task 6 契约 + Task 7 原型；diff 双栏逐行对比（简单 LCS 或逐行标记，不引库）；202 轮询；TABLE_SCROLL_Y。

- [ ] **Step 1: 实现** → **Step 2: npm run build** → **Step 3: 同步 internal/ui/dist + go build ./internal/ui/...** → **Step 4: 提交** `feat: 新增配置漂移页与变更管理界面`

---

### Task 9: 端到端与交叉编译

**Files:**
- Create: `test/e2e/drift_test.go`

**Interfaces:**
- TestDriftDetectAcceptOverwrite（全平台进程内）：部署 stub 包→手工改节点文件（e2e 可直接写 agent 落盘路径，Windows 当前盘 \opt\opsx\apps 或 Linux /opt/opsx/apps）→RunOnce→open 漂移+diff→Accept→补丁→二次部署 content=补丁（保留）→再改→Overwrite→恢复期望+记录 overwritten
- TestDriftSkipsBusy（全平台）：节点有 running 任务→RunOnce 不发检测
- TestChangeWindowFreeze（全平台）：settings 冻结→deploy 403；窗口外→403，override→202+审计；跨午夜窗口判定
- TestDriftMasksSecrets（全平台）：漂移文件含密钥值→API ******
- 全量 go test ./... + 三架构六二进制 + go vet

- [ ] **Step 1: 写 e2e** → **Step 2: -count=3** → **Step 3: 全量+交叉编译** → **Step 4: 提交** `feat: 新增配置漂移与变更管理端到端测试`