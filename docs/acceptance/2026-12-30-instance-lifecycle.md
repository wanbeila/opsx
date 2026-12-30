# 实例启停、重启与卸载验收

2026-12-30 在 Ubuntu 24.04.4 LTS 测试机上使用 Docker 29.10.1 和 Compose v5.8.1。临时控制面使用独立 SQLite、密钥和账号。SSH 测试入口、Agent 回连以及 Nginx 端口均只监听回环地址。专用 Agent 的配置、证书、执行套接字和任务目录与原服务隔离。

## 真机验证

先用升级前的控制面通过内置 Nginx 包部署两个单节点 Compose 实例，分别走 SSH 和 Agent。每个实例都用独立命名卷，写入不同的标记。更新临时控制面并执行迁移 0046 后，对照操作接口、任务、台账、审计和 Docker 状态。

| 操作 | 实际结果 |
|---|---|
| SSH 停止、启动、重启 | 接口依次返回 stopped、running、running，容器依次为 exited、running、running。台账与实际一致，审计记为 success。 |
| Agent 停止、启动、重启 | 每次提交均返回 pending 和任务 ID，审计记为 submitted 并能关联任务。任务成功后台账依次为 stopped、running、running。停止沿用 Compose down，容器移除后再启动，卷标记仍在。 |
| SSH 缺少工作目录 | 临时移走目录，停止操作报错，审计记为 failure。容器继续运行，台账未变。测试后还原目录。 |
| Agent 缺少 Compose 文件 | 暂时移走文件，停机任务从 pending 变为 failed。节点保留 running，原容器和卷标记未变。测试后还原文件。 |
| Agent 离线取消停机 | 排队时台账仍为 running。取消后任务为 cancelled，重连后同一容器继续运行。 |
| 离线停机期间重启控制面 | 重启前后仍关联同一 pending 任务。专用 Agent 重连后任务成功，台账才变为 stopped。再启动成功，卷标记仍在。 |

## 双人审批与默认卸载

- 升级前准备一条使用旧路径的已批准申请。升级后携带旧批准执行返回 409，容器继续运行。原申请未消费，需重新申请。
- SSH 卸载一次，Agent 离线卸载两次。三次申请都返回 202，自批均返回 403。另一账号批准后，不带批准 ID 重新提交仍返回 202 和 approved，容器未变。核对审批载荷只有动作、部署 ID、实际节点集合和删卷选项。沿用批准改为删卷均返回 409。
- 原申请人以原参数和批准 ID 确认，三份批准均变为 consumed。SSH 同步返回 uninstalled 和 deployment_deleted=true。Agent 两次都返回 pending 和 deployment_deleted=false，重放批准均返回 409。
- 第一次离线卸载在排队时取消，任务变为 cancelled，容器和节点记录都保留。第二次重新申请并确认后，重启临时控制面，任务仍为 pending，节点仍为 running。专用 Agent 重连后原任务变为 succeeded。
- 对两条路径分别核对，成功卸载后容器消失，部署和节点记录清空，详情返回 404。两份命名卷都能读回原标记。检查审批载荷和审计参数，未发现测试密码或私钥内容。
- 确认卷归属、标记和无引用后单独清理测试卷与实例文件，停止专用 Agent 和临时 SSH 服务并移除测试目录、隧道和控制面。测试机容器和卷数量均恢复为 0，测试端口关闭。原 Agent 持续 active，进程号未变，重启计数为 0。

## 数据库与模拟覆盖

一次性 PostgreSQL 16 上设置 `OPSX_TEST_POSTGRES`，实跑 `TestPostgresRoundTrip`，最终用时 10.81 秒。子测试 `LifecycleConcurrentUninstall` 用时 2.18 秒，验证两个节点并发卸载收尾。五类备份记录的原有回归也通过。

Go 测试使用模拟 Agent 和 SSH 客户端覆盖混合节点、部分失败、重部署后旧结果、同名重建、unknown 补报、同序号冲突事件和写入失败重放。SSH 命令测试在临时目录执行真实 shell，使用替身 docker 覆盖 down 和清理失败、保留卷与删卷。真机只验证默认保留卷。

审批接口测试还覆盖拒绝、过期、跨部署、节点集合、仅清除记录、申请人和审批人范围变化、临时 SSH 凭据和关闭审批时的权限。显式 `node_ids: null` 在审批开启、关闭时均返回 400，没有创建或消费审批，两个节点都没有收到任务。省略字段仍选中全部部署节点。systemd 卸载拒绝执行，停机可单独提交。

浏览器测试使用模拟接口，覆盖实例页和节点详情的二次确认、任务链接、混合结果、空响应、断连不重放，以及异步卸载后立即、延迟或切换详情才返回 404。真机操作通过平台 API 执行。

## 分支回归

在 `9ecf6dc` 运行以下检查。

- `make test` 通过，包括 go vet、58 个有测试的 Go 包和 TypeScript 检查。store、task、api、sshdeploy 四包的 `go test -race` 通过。
- `make ui`、`diff -qr web/dist internal/ui/dist` 和 `make build` 通过。Vite 仍提示 Drift.tsx 同时被静态和动态导入，部分分包超过 500 kB。
- Playwright 定向 15 项、全量 49 项均通过，全量包含定向用例。
- 部署脚本语法、5 项脚本单测、`go mod verify`、工作区和分支差异检查均通过。
