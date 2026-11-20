# M3-P6 中继与应用目录 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 隔离网段里的 agent 经一级中继连控制面，中继只做 TCP 转发并另开制品缓存；已导入的包在目录里按架构给出 PostgreSQL、Redis、Nginx 的原生或容器建议。

**Architecture:** 加入、yamux、制品缓存、包导入和部署已经存在，本计划不重做。新增四段：① 中继组与加入令牌上的角色、中继组；② agent 按中继地址顺序拨号，中继进程对控制面做双向字节拷贝；③ 中继用现有缓存提供 HTTP 制品，agent 下载后仍校验 sha256；④ 目录只根据已导入包的 `metadata.name` 和运行方式给出建议，安装仍走现有部署。

**Tech Stack:** Go 1.26、现有 `internal/wire`、`internal/agent/artifact`、`internal/crypto/pki`。零新增 Go module。前端 React 18 + antd 5 浅色。

**Spec:** `docs/specs/`，主要依据 [02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 6、9 节，[01-architecture.md](../../specs/01-architecture.md) 的中继与应用目录行，[06-vendor-pipeline.md](../../specs/06-vendor-pipeline.md) 第 7 节，决策 D-37、D-38。

## Global Constraints

- 留在 `main`。Windows 上的 git 提交，PowerShell here-string 传提交说明。不改 git config，不 push，不用 `git -i`。勾选框保持 `[ ]`，完成以 `git log` 为准。
- `CGO_ENABLED=0`。Go module `github.com/suaniao-tech/opsx`。许可证白名单不变。零新增 Go module。
- 不重做加入、证书、yamux、制品 sha256 缓存、包导入、部署、外部服务。中继进程仍是同一个 agent 二进制，用自己的客户端证书直连控制面。
- 只支持一级中继。证书 OU 为 `relay` 的进程如果配置了 `relays`，启动失败。不做自动发现，不做多级转发。
- 控制通道只做 TCP 字节拷贝，不读、不终止 TLS。`wire.Dial` 的签名不改；新增 `DialVia`。
- 制品缓存是中继上的另一个 HTTP 监听，因为节点证书只有 `ClientAuth`，不能当服务器证书。agent 拿到字节后仍按 sha256 校验，不匹配就不写入目标文件。
- 中继监听默认 `:7443`。制品端口是该端口加 1，默认 `:7444`。中继组里只存控制端口的 `host:port`，不存 URL。
- 中继的在线状态用现有心跳。不另建状态。转发流量只增加一个样本 `relay_forward_bytes`，走现有主机批次，target 仍是 `agent`。
- 配置了 `relays` 的 agent 只按中继拨号，中继全失败时不回退直连。`relays` 为空时行为与现在相同。首选中继每 30 秒再试一次。
- 加入令牌的 `group` 仍是节点分组。中继组用新列 `relay_group`。角色在加入时由令牌决定，缺省 `agent`。本计划不提供事后改角色。
- 目录建议只认 `metadata.name` 恰好为 `postgres`、`redis`、`nginx`。两者运行方式都有时，`loong64` 建议 `systemd`，其它架构建议 `compose`。只声明一种时用那一种。其它包有 `compose` 用 `compose`，否则用 `systemd`。
- 前端浅色。新页面先出原型。
- 提交 Conventional Commits，英文前缀，中文说明。
- 迁移只新增 `0021_relay_catalog.sql`。不改已有迁移。手写的 agent 假客户端遇到 `SetRelays` 时返回 `&agentv1.Ack{}, nil`。

本计划明确不做：

- 纳管已有部署。D-44 与开放问题表把它放在 M4：先登记为外部服务，再迁移，不做原地接管。外部服务登记在 M3-P2 已经有了。
- 厂商侧 OCI 仓库、源码构建、SBOM。D-38 的原生二进制由流水线产出，客户站点只导入离线包。
- HTTP 代理、`NO_PROXY`、多控制面主备。那是协议第 10 节和 M5。
- 把已加入的 agent 改成中继。需要新令牌重新加入。
- 中继制品口的客户端证书。信任边界是任务里已有的 sha256。

## Review Focus

1. **中继终止或窥视控制通道**（隔离网段上的中继能看到管理流量）：TCP 拷贝把 TLS ClientHello 原样送到上游——`TestSpliceForwardsClientHello`（Task 3）。
2. **中继再套中继**：角色是 relay 且配置了 `relays` 时启动失败——`TestRelayRefusesNested`（Task 2）。
3. **中继返回的制品被装上**：sha256 不符则不写目标文件——`TestRelayArtifactRejectsBadHash`（Task 4）。
4. **龙芯目录仍建议容器**：`postgres`/`redis`/`nginx` 在 `loong64` 上两种方式都有时建议 `systemd`——`TestRecommendLoong64Native`（Task 7）。
5. **中继组不存在仍把令牌用掉**：加入前发现组已删，返回错误且令牌未消费——`TestJoinKeepsTokenWhenRelayGroupMissing`（Task 6）。
6. **已加入的 agent 收不到新地址**：Hello 后经现有连接下发——`TestHelloPushesRelayAddresses`（Task 5）。
7. **没配中继的 agent 被带去连中继**：`relays` 为空时仍直连 `servers`——`TestEmptyRelaysDialsServers`（Task 2）。

---

## 文件结构

```text
internal/store/migrations/0021_relay_catalog.sql
internal/store/relays.go                         # 中继组；令牌与节点的 relay_group、role
internal/relay/splice.go                         # TCP 双向拷贝
internal/relay/cachehttp.go                      # 制品 HTTP
internal/relay/order.go                          # 拨号顺序与制品地址
proto/opsx/agent/v1/agent.proto                  # （修改）SetRelays
internal/wire/conn.go                            # （修改）DialVia
internal/agent/config.go                         # （修改）relays、relay_listen
internal/agent/run.go                            # （修改）按顺序拨号；relay 角色才监听
internal/agent/fetch.go                          # （修改）经中继下载并校验
internal/enroll/service.go                       # （修改）角色、中继地址、不提前消耗令牌
internal/api/relays.go
internal/api/catalog.go
internal/catalog/recommend.go
docs/superpowers/design/pages/catalog.html
web/src/pages/Catalog.tsx
test/e2e/relay_catalog_test.go
```

执行开始时先单独提交本文件：`docs: 新增 M3-P6 中继与应用目录实施计划`。之后每个 Task 的提交不再带上它。

## 并行批次

A: Task 1、Task 2、Task 7 并行。B: Task 3（依赖 Task 2 的地址函数）与 Task 8 的原型（依赖 Task 7 的建议规则）并行。C: Task 4（依赖 Task 3）与 Task 5（依赖 Task 2）并行。D: Task 6（依赖 Task 1）。E: Task 8 的页面。F: Task 9。

---

### Task 1: 中继组与令牌字段

**Files:**
- Create: `internal/store/migrations/0021_relay_catalog.sql`、`internal/store/relays.go`、`relays_test.go`
- Modify: `internal/api/tokens.go`、`internal/api/router.go`、`internal/store/tokens.go`、`internal/store/nodes.go`

**Interfaces:**
```sql
relay_groups(name TEXT PRIMARY KEY, addresses TEXT NOT NULL);
-- ALTER join_tokens ADD COLUMN relay_group TEXT NOT NULL DEFAULT '';
-- ALTER join_tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'agent';
-- ALTER nodes ADD COLUMN relay_group TEXT NOT NULL DEFAULT '';
```
```go
type RelayGroup struct { Name string; Addresses []string }
func (s *Store) UpsertRelayGroup(ctx context.Context, g RelayGroup) error
func (s *Store) ListRelayGroups(ctx context.Context) ([]RelayGroup, error)
func (s *Store) GetRelayGroup(ctx context.Context, name string) (RelayGroup, error)
func (s *Store) DeleteRelayGroup(ctx context.Context, name string) error
```
`JoinToken` 增加 `RelayGroup string`、`Role string`。`Node` 增加 `RelayGroup string`。`CreateNode` 写入该列。

- [ ] **Step 1: 写失败测试**
  - `TestRelayGroupRoundTrip`：写入两个 `host:port`，再写入只留一个，列表里没有旧地址。
  - `TestRelayGroupRejectsBadAddress`：`https://10.0.0.8:7443`、`:7443`、`10.0.0.8` 返回错误，库中无行。
  - `TestCreateTokenStoresRelayRole`：`POST /api/v1/tokens` 的 body 含 `relay_group` 与 `role=agent` 时两列被写入；缺省 role 为 `agent`、relay_group 为空。`role=relay` 且带 `relay_group` 返回 400，不入库。`role=gateway` 返回 400。未知 `relay_group` 返回 400。
- [ ] **Step 2: 运行确认失败** `go test ./internal/store/ ./internal/api/ -count=1 -run "TestRelayGroupRoundTrip|TestRelayGroupRejectsBadAddress|TestCreateTokenStoresRelayRole"`
- [ ] **Step 3: 实现** 迁移、四个 Store 方法、令牌与节点的新列。地址必须是 `host:port`，端口 1 到 65535，拒绝带 scheme。组 API：`POST/GET /api/v1/relay-groups`、`DELETE /api/v1/relay-groups/{name}`，会话加 CSRF。删除不存在返回 404。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 保存中继组并让加入令牌绑定角色`

---

### Task 2: 配置里的中继与拨号顺序

**Files:**
- Create: `internal/relay/order.go`、`order_test.go`
- Modify: `internal/agent/config.go`、`config_test.go`、`internal/agent/run.go`

**Interfaces:**
```go
func DialOrder(relays []string, active int, now, lastPreferred time.Time) (order []int, nextLast time.Time)
func ArtifactAddr(listen string) (string, error)
func ValidateRole(role pki.Role, relays []string) error
```
`Config` 增加 `Relays []string \`yaml:"relays,omitempty"\``、`RelayListen string \`yaml:"relay_listen,omitempty"\``。空 `relays` 合法。`KnownFields` 保持打开。

- [ ] **Step 1: 写失败测试**
  - `TestEmptyRelaysDialsServers`：`DialOrder(nil, -1, now, time.Time{})` 返回空 order。agent 配置只有 `servers` 时 `Relays` 为空且能加载。
  - `TestDialOrderPrefersFirstEvery30s`：`active` 为 1 且距 `lastPreferred` 已满 30 秒时，order 以 0 开头，`nextLast` 等于 `now`。未满 30 秒时 order 从 1 开始，然后是其余下标。
  - `TestArtifactAddr`：`:7443` 得到 `:7444`；`10.0.0.5:7443` 得到 `10.0.0.5:7444`；端口 65535 返回错误。
  - `TestRelayRefusesNested`：`ValidateRole(pki.RoleRelay, []string{"10.0.0.5:7443"})` 返回错误。`RoleAgent` 或空 `relays` 返回 nil。运行入口先调用它，返回错误时不监听。
- [ ] **Step 2: 运行确认失败** `go test ./internal/relay/ ./internal/agent/ -count=1 -run "TestEmptyRelaysDialsServers|TestDialOrderPrefersFirstEvery30s|TestArtifactAddr|TestRelayRefusesNested"`
- [ ] **Step 3: 实现** 三个函数。`dialAny` 在 `Relays` 为空时保持现有循环。非空时按 `DialOrder` 的下标拨中继，不回退 `Servers`。30 秒用常量 `PreferredRelayInterval`。运行入口先 `ValidateRole`，角色来自本机证书 `pki.NodeFromCert`。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: agent 按中继顺序拨号并拒绝套中继`

---

### Task 3: TCP 转发

**Files:**
- Create: `internal/relay/splice.go`、`splice_test.go`
- Modify: `internal/wire/conn.go`、`internal/wire/conn_test.go`、`internal/agent/run.go`、`internal/agent/metrics/pusher.go`

**Interfaces:**
```go
func Serve(ctx context.Context, listen, upstream string) error
func DialVia(ctx context.Context, serverURL string, tlsCfg *tls.Config, agentVersion string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*yamux.Session, error)
```
`Serve` 接受 TCP 后拨 `upstream`，双向 `io.Copy`，任一侧结束就关闭两侧。`DialVia` 与 `Dial` 同一条 WebSocket 路径，只把传输的拨号函数换成参数。`Dial` 改为调用 `DialVia` 且拨号函数为 nil。

- [ ] **Step 1: 写失败测试**
  - `TestSpliceForwardsClientHello`：上游是 TCP 回显。客户端写入一条 TLS ClientHello 记录（以 `0x16 0x03 0x01` 开头的固定字节）。上游读到的字节与写入相同。`Serve` 不调用 `tls.Server`。
  - `TestDialViaUsesCustomDial`：`httptest` TLS 服务器。`dial` 连到本机 splice，splice 的上游是该服务器。`DialVia` 的 `serverURL` 主机名与证书一致，拨号函数却连到 splice。握手成功。
  - `TestRelaySampleIncludesForwardBytes`：拷贝 5 字节后 `ForwardBytes()` 为 10（去程加回程）。主机批次在角色为 relay 时含样本 `relay_forward_bytes`，值为该计数，target 仍是 `agent`。其它角色不加这个样本。
- [ ] **Step 2: 运行确认失败** `go test ./internal/relay/ ./internal/wire/ ./internal/agent/metrics/ -count=1 -run "TestSpliceForwardsClientHello|TestDialViaUsesCustomDial|TestRelaySampleIncludesForwardBytes"`
- [ ] **Step 3: 实现** `Serve` 与 `DialVia`。角色为 `relay` 时在 `RelayListen`（空则 `:7443`）上跑 `Serve`，上游是 `Servers[0]` 的主机与端口。复制字节数累加到 `ForwardBytes() int64`，两方向都计入。非 relay 角色不监听。主机批次只在 relay 角色追加 `relay_forward_bytes`。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 中继按 TCP 转发控制通道`

---

### Task 4: 中继制品缓存

**Files:**
- Create: `internal/relay/cachehttp.go`、`cachehttp_test.go`
- Modify: `internal/agent/fetch.go`、`fetch_test.go`、`internal/agent/run.go`

**Interfaces:**
```go
func ServeArtifacts(ctx context.Context, listen string, cache *artifact.Cache, fetch func(ctx context.Context, sha string) error) error
```
`GET /api/v1/artifacts/{sha256}`。命中缓存直接发文件，支持 `Range`。未命中先 `fetch`，再发。sha 不是 64 位小写十六进制返回 400。

- [ ] **Step 1: 写失败测试**
  - `TestRelayCacheHitDoesNotRefetch`：缓存里已有内容时 `fetch` 不被调用，响应体等于缓存。
  - `TestRelayArtifactRejectsBadHash`：中继返回的正文与请求的 sha256 不符。`Fetcher.Fetch` 返回错误，`dest` 不存在。
  - `TestFetcherUsesRelayWhenSet`：设置了当前中继 `10.0.0.5:7443` 时，请求打到 `http://10.0.0.5:7444/api/v1/artifacts/{sha}`，不再走控制面 mTLS。
- [ ] **Step 2: 运行确认失败** `go test ./internal/relay/ ./internal/agent/ -count=1 -run "TestRelayCacheHitDoesNotRefetch|TestRelayArtifactRejectsBadHash|TestFetcherUsesRelayWhenSet"`
- [ ] **Step 3: 实现** HTTP 服务只用现有 `artifact.Cache`。relay 角色在 `ArtifactAddr(listen)` 上启动它，未命中时用现有 `Fetcher` 从控制面拉。agent 在 `Relays` 非空时从当前中继的制品地址下载，校验逻辑仍是现有 sha256。校验失败删除半成品。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 中继缓存制品并由 agent 校验摘要`

---

### Task 5: 下发中继地址

**Files:**
- Modify: `proto/opsx/agent/v1/agent.proto`、`internal/agent/run.go`、`internal/server/control.go`、手写假客户端（`ReloadScrapeTargets` 已改过的那几处）
- Test: `internal/server/relay_test.go`、`internal/agent/relay_test.go`

**Interfaces:**
```protobuf
rpc SetRelays(RelayList) returns (Ack);
message RelayList { repeated string addresses = 1; }
```
agent 收到后写入 `agent.yaml` 的 `relays`，不在这个 RPC 里断开当前会话。下一轮 `dialAny` 用新列表。

- [ ] **Step 1: 写失败测试**
  - `TestSetRelaysPersistsConfig`：RPC 传入两个地址后，磁盘上的配置 `relays` 与之相同，空列表会清空。
  - `TestHelloPushesRelayAddresses`：节点 `relay_group` 有两个地址。Hello 之后假 agent 收到的 `SetRelays` 与库中地址一致。组地址改完后，下一次 Hello 收到新地址。
- [ ] **Step 2: 运行确认失败** `go test ./internal/agent/ ./internal/server/ -count=1 -run "TestSetRelaysPersistsConfig|TestHelloPushesRelayAddresses"`
- [ ] **Step 3: 实现** `buf generate`。控制面在 Hello 的 goroutine 里用 `context.WithoutCancel` 加 10 秒超时调用 `SetRelays`。调用失败只记日志。假客户端的 `SetRelays` 返回 `&agentv1.Ack{}, nil`。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 经现有连接下发中继地址`

---

### Task 6: 加入时写入中继与角色

**Files:**
- Modify: `internal/enroll/service.go`、`enroll_test.go`、`internal/agent/join.go`、`join_test.go`、`internal/store/nodes.go`

**Interfaces:**
```go
type JoinResponse struct {
    NodeID   string   `json:"node_id"`
    Cert     []byte   `json:"cert"`
    Warnings []string `json:"warnings"`
    Relays   []string `json:"relays"`
}
```
`Join` 在消费令牌之前读出令牌。`relay_group` 非空时组必须仍存在，否则返回错误且不消费。证书 OU 使用令牌的 `role`（空则 `agent`）。节点行写入 `relay_group`。agent 的 `Join` 把响应里的 `relays` 写入配置。

- [ ] **Step 1: 写失败测试**
  - `TestJoinReturnsRelayAddresses`：令牌绑定含 `10.0.0.5:7443` 的组。响应 `relays` 等于该列表，节点角色为 `agent`，节点行的 `relay_group` 等于组名。
  - `TestJoinRelayRole`：令牌 `role=relay` 且没有中继组。证书 OU 为 `relay`，响应 `relays` 为空。
  - `TestJoinKeepsTokenWhenRelayGroupMissing`：令牌指向已删除的组。`Join` 返回错误，`used_at` 仍为空。
  - `TestJoinWritesRelays`：agent 侧加入收到 `relays` 后，写出的 `agent.yaml` 含同样的列表。响应没有该字段时列表为空。
- [ ] **Step 2: 运行确认失败** `go test ./internal/enroll/ ./internal/agent/ -count=1 -run "TestJoinReturnsRelayAddresses|TestJoinRelayRole|TestJoinKeepsTokenWhenRelayGroupMissing|TestJoinWritesRelays"`
- [ ] **Step 3: 实现** 上面的顺序与字段。角色不是 `agent` 或 `relay` 的令牌在创建时已经由 Task 1 拒绝；`Join` 再遇到其它值就返回错误且不消费。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 加入时签发中继角色并写入中继地址`

---

### Task 7: 目录建议

**Files:**
- Create: `internal/catalog/recommend.go`、`recommend_test.go`、`internal/api/catalog.go`、`catalog_test.go`
- Modify: `internal/api/router.go`

**Interfaces:**
```go
func Recommend(name, arch string, runtimes []string) (string, bool)
```
`GET /api/v1/catalog` 返回 `{catalog:[{package_id,name,version,runtimes,recommended}]}`。数据来自已导入的包，不新增表。`recommended` 为空且 `ok` 为 false 时，该项不出现。

- [ ] **Step 1: 写失败测试**
  - `TestRecommendLoong64Native`：`postgres`、`redis`、`nginx` 在运行方式 `compose` 与 `systemd` 都有、架构 `loong64` 时得到 `systemd`。架构 `amd64` 得到 `compose`。
  - `TestRecommendSingleRuntime`：只有 `systemd` 时得到 `systemd`。`name` 为 `postgresql` 且两种都有、架构 `loong64` 时得到 `compose`。
  - `TestCatalogListsImportedPackage`：库里有一个两种运行方式都声明的 `postgres` 包。请求带 `arch=loong64` 时 `recommended` 为 `systemd`；不带 `arch` 时为 `compose`。没有任何包时响应是 `{"catalog":[]}`，不是 `null`。
- [ ] **Step 2: 运行确认失败** `go test ./internal/catalog/ ./internal/api/ -count=1 -run "TestRecommendLoong64Native|TestRecommendSingleRuntime|TestCatalogListsImportedPackage"`
- [ ] **Step 3: 实现** `Recommend` 与 GET。会话认证，不需要 CSRF。没有运行方式的包跳过。
- [ ] **Step 4: 运行确认通过** 同 Step 2。
- [ ] **Step 5: 提交** `feat: 按架构建议中间件运行方式`

---

### Task 8: 目录页

**Files:**
- Create: `docs/superpowers/design/pages/catalog.html`、`web/src/pages/Catalog.tsx`
- Modify: `web/src/api/client.ts`、`web/src/App.tsx`、`web/src/components/AppLayout.tsx`

- [ ] **Step 1: 写原型** 自包含浅色页，风格与 `docs/superpowers/design/pages/alerts.html` 一致。一列已导入的包，PostgreSQL 一行显示建议「原生」，按钮写「安装」。侧栏有「目录」。
- [ ] **Step 2: 实现页面** `GET /api/v1/catalog`。表格列：名称、版本、运行方式、建议、安装。把安装包页的部署弹窗抽成可传入初始 runtime 的组件，目录页把建议值传进去。导航放在「安装包」后面，标题「目录」。
- [ ] **Step 3: 构建** `npm run build`（工作目录 `web/`）。预期退出码 0。
- [ ] **Step 4: 提交** `feat: 新增应用目录页`

本任务没有先失败的 Go 测试。页面只读 Task 7 的接口。

---

### Task 9: 端到端

**Files:**
- Create: `test/e2e/relay_catalog_test.go`
- Modify: 若全量测试里的假 agent 仍会在 `SetRelays` 上 panic，与 Task 5 一样返回 Ack

- [ ] **Step 1: 写失败测试**
  - `TestRelayGroupAndCatalog`：管理员创建中继组 `edge`，地址 `10.0.0.5:7443`。用该组创建 `role=agent` 的加入令牌。再创建 `role=relay` 且带 `edge` 的令牌，期望 400。`GET /api/v1/catalog?arch=loong64` 返回 200，且 body 含 `catalog`。
- [ ] **Step 2: 运行确认失败** `go test ./test/e2e/ -count=1 -timeout 180s -run TestRelayGroupAndCatalog`
- [ ] **Step 3: 补上仍缺的路由或字段** 不改 Task 1 到 Task 8 已经定下的形状。
- [ ] **Step 4: 全量验证** `go test ./... -count=1 -timeout 20m`，然后 `go vet ./...`。再 `CGO_ENABLED=0` 交叉编译 `linux/amd64`、`linux/arm64`、`linux/loong64` 的 `./cmd/...`。
- [ ] **Step 5: 提交** `feat: 覆盖中继组与目录的端到端测试`

---

## 执行说明

计划确认后按 executing-plans 在本会话里逐项做：每项先失败测试，再实现，再提交。留在 `main`。不做子代理分项。全部提交之后做一次全分支审查，只修 Critical 与 Important，Minor 记入台账。
