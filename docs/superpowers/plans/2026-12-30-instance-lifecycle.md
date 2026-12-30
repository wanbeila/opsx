# OPSX 实例启停、重启与卸载结果一致性 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用户能区分待审批、已提交和执行完成。离线、失败或取消时保留实例，只有成功卸载的节点才能从台账移除。

**Architecture:** 复用现有任务锁、Agent 事件和重连补报。控制面记录任务对应的操作和节点当前任务，任务结果与节点变化在同一事务提交。SSH 继续同步执行。沿用现有审批和任务详情页。

**Tech Stack:** Go、SQLite / PostgreSQL、React、Playwright。无新增依赖。

**Spec:** [任务模型 §5](../../specs/02-agent-protocol.md#5-任务模型)、[安全与审计](../../specs/04-security-model.md)、[SSH 生命周期验收](../../acceptance/e2e-linux-checklist.md)。本次边界以以下复现与验收约定为准。

## Global Constraints

- 基线 `main@6bc44f7`。计划确认后建 `fix/instance-lifecycle`，核对迁移序号，逐项先测失败、实现、复测、提交和独立复审。合并、推送另定。
- 基线复现使用本地临时库和离线 Agent。停止任务仍为 pending 时节点已变 stopped。关闭测试库审批后，卸载任务仍为 pending 时部署已删除。默认审批开启时接口返回 202，实例页会走成功提示。
- 只修 `POST /api/v1/deployments/{id}/actions` 的 start、stop、restart、uninstall 及对应结果。保留权限、变更窗口、审批、节点锁、审计和 SSH 临时凭据处理。无新队列、轮询服务、Agent 协议或通用工作流。不扩展部署、升级、回滚、告警、备份。
- Compose 卸载默认保留卷。systemd 现有卸载仅调用 stop，本轮拒绝该卸载请求并提示可单独停止，禁止伪报成功。保留原有独立的「仅清除记录」操作，不自动调用。旧任务无法可靠区分停机和卸载，不推断、不补删历史记录。

## Review Focus

1. 离线任务排队、重启控制面后重连，结果仍能关联原部署和节点。
2. 任务失败、取消、结果未知、重复或迟到事件均不能误删实例或覆盖后续操作。
3. 两个节点并发完成、SSH 与 Agent 混合及部分失败时，剩余目标与节点记录一致。
4. 审批不得跨部署、节点集合、删卷选项或「仅清除记录」复用。
5. 202、空响应、部分失败和连接中断不能显示操作完成，也不能自动重放卸载。

---

### Task 1 · 按 SSH 和 Agent 的执行结果更新实例

**文件** 新建 `internal/store/migrations/0046_instance_lifecycle.sql`、`internal/sshdeploy/compose_test.go`。修改 `internal/store/{tasks.go,deployments.go,tasks_test.go,postgres_test.go}`、`internal/task/{service.go,service_test.go,reconcile.go}`、`internal/sshdeploy/compose.go` 和 `internal/api/{deployments.go,deploy_test.go,router.go,rbac_scope_test.go}`。

**接口** 新增 `(*task.Service).CreateLifecycle(ctx context.Context, node store.DeploymentNode, instance, action string, steps []*agentv1.Step) (store.Task, error)`。沿用 tasks.deployment_id，新增 tasks.lifecycle_action 和 deployment_nodes.lifecycle_task_id，均为 TEXT NOT NULL DEFAULT ''。普通任务不写关联。复用现有节点结果中的 task_id，Agent 提交返回 status=pending。SSH 同步返回执行结果。

- [x] 写 `TestAgentLifecycleResult`、`TestLifecycleEventReplay`、`TestMixedLifecycleUninstall`。覆盖四种动作、离线重连、重启后补报、失败、离线取消、unknown 后迟到成功、旧任务晚于新任务、同名实例重建、两节点并发卸载和部分成功。验证普通任务、备份、SSH 路径不误触发清理。扩展 `TestPostgresRoundTrip` 验证迁移和并发收尾。
- [x] 写 `TestSSHComposeLifecycleFailure`，用临时目录和本地替身 docker 运行实际生成的 shell，覆盖目录不存在、切目录失败、down 失败、清理失败和成功。保留卷和删卷两条路径都测。运行 `go test ./internal/store ./internal/task ./internal/api ./internal/sshdeploy -run Lifecycle`，确认失败。
- [x] 在现有 CreateTask 持锁事务中插入任务并按部署 ID、节点 ID、原更新时间及原任务关联绑定当前任务，提交后才派发。沿用最后一次已确认的实例状态，接口在节点上附加只读 lifecycle_task_id、lifecycle_action、lifecycle_status，供页面显示任务进度。列表和详情仅返回用户有权查看的任务信息。重部署覆盖节点时清除过时关联。禁止通过解析步骤名称猜动作。
- [x] 首次派发与重连共用检查。发送 RunTask 前复核任务仍为 pending、原部署的该节点仍绑定该任务。已取消或失效时不下发，确认失效的 pending 任务结束并释放锁。临时读库失败不派发也不判定已失效。用假 Agent 断言离线卸载后清除记录并同名重建，重连时旧任务发送次数为 0。
- [x] 在现有任务状态更新路径统一处理生命周期结果，包含直接失败、取消和重连。只允许当前绑定任务的首次有效终态改变节点。成功启动或重启记 running，成功停止记 stopped。失败和取消保留记录并显示任务结果。unknown 保留待核对，未被新操作取代时允许补报。生命周期任务跳过现有按实例名回写 running 的分支。事务失败不得确认完成，允许事件重放。
- [x] SSH 的 composeMetaCommand 进入目录失败立即退出。ComposeAction 卸载去掉吞掉 down 错误的分支，成功后才执行原清理步骤，任何一步失败均保留台账。保持现有路径限制和删卷确认。
- [x] SSH 同步成功与 Agent 成功卸载复用同一节点移除逻辑。按部署串行更新最新 targets，保留组和其他节点。仅最后一个节点成功移除后复用现有部署清理逻辑，检查写库错误。找不到节点时报告结果未知，保留台账。不得从旧 targets 快照覆盖已完成的移除。审计区分已提交和同步完成，任务 ID 可追溯。
- [x] 复跑定向测试和 `go test -race ./internal/store ./internal/task ./internal/api ./internal/sshdeploy`，在一次性 PostgreSQL 16 上设置 OPSX_TEST_POSTGRES 实跑 `TestPostgresRoundTrip`。提交 `fix(lifecycle): 按执行结果更新实例台账`。

### Task 2 · 让审批与页面准确反映操作结果

**文件** 修改 `internal/api/{deployments.go,approval.go,openapi.go,deploy_test.go,rbac_scope_test.go}`、`web/src/api/client.ts`、`web/src/pages/{Instances.tsx,NodeDetail.tsx}` 和 `docs/acceptance/e2e-linux-checklist.md`。新增 `web/e2e/instance-lifecycle.spec.ts`。

**接口** 保留 deployment.delete、X-Approval-Id 和现有 202 响应。卸载审批载荷用固定字段 JSON `{action:"uninstall",deployment_id,node_ids,remove_volumes}`，node_ids 是实际目标的排序去重集合。旧的 /actions 路径审批须重新申请。单独删除记录的原路径载荷保持兼容。`runDeploymentAction(id, req, approvalId?: string)` 复用 approvalConfig。

- [x] 写 `TestLifecycleApproval` 与浏览器用例。验证待批、第二账号批准、原申请人再次确认、拒绝、自批、过期、重放、切换目标或删卷、跨范围、单独清除记录。验证 SSH 成功、Agent 待执行、混合结果、断连和异常空结果。
- [x] 运行 `go test ./internal/api -run 'Lifecycle|Approval'` 和下方定向浏览器命令，确认基线不能区分待批和成功。
- [x] 卸载发起人在现有 deployment.apply 基础上须有 deployment.delete，关闭审批也要检查。测仅有 apply 的 ops 账号在两种策略下均不能卸载，启停权限保持原样。校验申请人及审批人的实际部署、环境和目标节点组范围，再消费批准。缺失目标、目标集合不符或无效卸载在派发前拒绝。保留 SSH 密码、私钥不进入审批、日志和错误提示的约束。更新 OpenAPI。
- [x] 实例列表与详情复用同一操作路径。节点详情的「已安装应用」也调用相同接口，沿用相同审批与结果判断。用 retryWhenApproved 和 approvalPending 处理审批。待批提示等待第二人，不自动轮询执行。原申请人再次确认时才使用匹配的批准。带 task_id 的提交显示「已提交」和对应节点的任务链接，复用 `/tasks?task_id=…` 与现有刷新。未知或失败提示核查任务，混合结果逐节点展示。只有明确同步成功才显示执行成功。
- [x] 服务端返回 deployment_deleted 时关闭对应详情。异步卸载后立即刷新或后续轮询返回 404 时，关闭对应的过时详情、刷新列表，提示实例不存在或不可见。不可推断卸载成功或误报提交失败。断网或 5xx 保留详情。卸载后任务可能不再可见，保持现有访问边界。浏览器覆盖立即完成、延迟完成、切换详情后旧响应迟到三种情况。
- [x] 复跑接口和浏览器用例。把审批、离线、重连、卸载后保留卷写进现有清单。提交 `fix(web): 区分实例操作待审批、已提交和执行结果`。

## 验收

只使用合成实例、独立临时控制面和专用 Agent。不得停用或卸载测试机原 Agent。各跑一条 SSH 和 Agent Compose 流程，核对实际容器、卷、台账、任务、审批和审计。断开专用 Agent，验证排队时不删记录、重连成功后才移除，另验取消保留记录。按归属清理。将结果写入 `docs/acceptance/YYYY-MM-DD-instance-lifecycle.md`，标明模拟与真机覆盖范围。

```bash
set -eo pipefail
make test
make ui
diff -qr web/dist internal/ui/dist
make build
(cd web && OPSX_BIN="$PWD/../bin/opsx" npx --no-install playwright test e2e/instance-lifecycle.spec.ts)
(cd web && OPSX_BIN="$PWD/../bin/opsx" npx --no-install playwright test)
git diff --check
git diff --check main..HEAD
```

单独提交验收记录与内嵌页面产物。整分支复审通过后再决定合并。
