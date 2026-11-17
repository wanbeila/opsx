# 02 agent 通信协议

> 状态：草案 v0.1 · 更新：2026-11-17 · 相关：D-04、D-05、[04-security-model.md](04-security-model.md)

## 1. 分层

```text
gRPC 服务（protobuf 定义，两个方向都能发起调用）
yamux 多路复用（一条连接里多条独立的流）
WebSocket（wss://<控制面>/api/v1/agent/connect，二进制消息）
TLS 1.3 + 双向证书认证（agent 用自己的证书，只信任加入时固定的控制面 CA）
TCP，agent 主动发起，目标端口 443
```

| 层 | 选型 | 说明 |
|---|---|---|
| 传输 | `coder/websocket` 或 `gorilla/websocket` | 只需出站 443；能穿过只支持 HTTP/1.1 的代理和网关 |
| 多路复用 | `hashicorp/yamux` | 任务、日志、指标、终端互不阻塞 |
| 接口 | gRPC-Go（D-15） | 有接口定义和代码生成，自带超时、取消、流式、错误码 |

参考实现：Coder 的 `codersdk/agentsdk/agentsdk.go`（agent 侧）和 `coderd/workspaceagentsrpc.go`（服务端）。Coder 是 AGPL-3.0，只参考设计。

## 2. 连接建立

1. agent 读取 `/etc/opsx/agent.yaml` 中的控制面地址，以及 `/etc/opsx/pki/` 中的证书和私钥。
2. 发起 TLS 1.3 连接，出示 agent 证书；只用加入时固定下来的控制面 CA 校验服务端证书，不使用系统信任库。
3. 发送 WebSocket 升级请求，请求参数带上：
   - `proto`：协议版本，例如 `1.0`；
   - `agent`：agent 版本，例如 `0.3.2`。
4. 控制面在握手阶段完成全部身份校验：
   - 证书由内置 CA 签发且在有效期内；
   - 证书中的机器 ID 不在拒绝名单里；
   - 该机器当前没有其他会话。如果旧会话来自同一地址（正常重连），新会话踢掉旧会话；如果旧会话来自另一个地址且仍在响应心跳，拒绝新会话，把该机器标记为「疑似证书被复制」并告警（D-23）；
   - 协议版本在兼容范围内。
5. 校验通过后升级为 WebSocket，双方各自在其上创建 yamux 会话：控制面一侧是 yamux Server，agent 一侧是 yamux Client。双方都可以主动打开新的流。
6. agent 打开第一条流，调用 `Hello`，完成能力协商。之后进入正常工作状态。

yamux 的流不携带身份信息，同一条连接上的所有流都属于握手时认证过的那台机器。因此**所有身份校验必须在第 4 步完成**，后续调用不再重复认证。

## 3. 版本协商与兼容

- **协议版本**用「主版本.次版本」表示。主版本不同直接拒绝连接；次版本不同时，以双方都支持的能力集为准。
- **兼容窗口**：控制面兼容落后两个次版本以内的 agent（D-16）。超出窗口的 agent 只允许执行「升级 agent 自身」这一个操作。
- **`Hello` 交换能力列表**，例如 `compose.v2`、`terminal`、`metrics.remote_write`。控制面据此决定对这台 agent 开放哪些功能。
- **agent 升级**（D-55）：由人发起，控制面分批下发新版本的下载地址和签名。agent 用内置的发布公钥验签，替换二进制并重启；新版本 5 分钟内连不上控制面，就自动退回旧版本，恢复连接后上报失败原因。
- **proto 文件用 `buf` 管理**，CI 中执行兼容性检查：禁止删除或复用字段编号，禁止修改字段类型。

## 4. 服务定义（草图）

两个方向各一个服务。

```protobuf
syntax = "proto3";
package opsx.agent.v1;

// agent 调用控制面
service ControlService {
  rpc Hello(HelloRequest) returns (HelloResponse);
  rpc Heartbeat(HeartbeatRequest) returns (HeartbeatResponse);
  rpc ReportFacts(Facts) returns (Ack);                          // 主机信息
  rpc PushMetrics(stream MetricsBatch) returns (Ack);            // remote_write 格式
  rpc ReportTaskEvents(stream TaskEvent) returns (Ack);          // 任务进度与日志
  rpc ReportAudit(stream LocalAuditRecord) returns (Ack);        // 本地审计补报
  rpc ReportPolicyDenial(PolicyDenial) returns (Ack);            // 超出本地策略的请求
  rpc RenewCertificate(RenewRequest) returns (RenewResponse);
}

// 控制面调用 agent
service AgentService {
  rpc RunTask(TaskSpec) returns (stream TaskEvent);              // 执行任务并流式返回
  rpc CancelTask(CancelRequest) returns (Ack);
  rpc GetFacts(FactsRequest) returns (Facts);
  rpc TailLogs(LogRequest) returns (stream LogLine);             // journald 或容器日志
  rpc OpenTerminal(stream TerminalInput) returns (stream TerminalOutput);
  rpc Probe(ProbeRequest) returns (ProbeResult);                 // 端口、HTTP、时钟偏差等预检
  rpc ReloadScrapeTargets(ScrapeTargets) returns (Ack);
}
```

具体消息字段在实现阶段补全，这里只固定服务边界。

## 5. 任务模型

- **结构**：一个任务（Task）由若干步骤（Step）组成，每个步骤调用一个模块，例如 `artifact.fetch`、`file.write`、`systemd.restart`、`compose.up`、`health.wait`。
- **幂等**：每个步骤带幂等键。agent 重复收到同一个步骤时，直接返回上一次的结果，不重复执行。
- **状态**：`pending`、`running`、`succeeded`、`failed`、`cancelled`、`unknown`。
- **超时与取消**：每个步骤都有超时；`CancelTask` 尽力终止正在运行的步骤，并记录终止结果。
- **断线**：任务执行期间断线，agent 继续执行当前步骤，结果写入本地缓存；重连后通过 `ReportTaskEvents` 补报。控制面重连后核对状态，确认不了的标记为 `unknown`，由人工判断。
- **本地策略检查**：每个步骤执行前都检查本地策略；被拒绝时任务失败，同时调用 `ReportPolicyDenial`。
- **并发**：同一实例同一时刻只允许一个任务（控制面加锁）；agent 侧受本地策略的 `max_concurrent_tasks` 限制。

## 6. 大文件传输

jar、镜像 tar 等大文件不经过 RPC：

1. 控制面在任务步骤中只下发制品的 sha256、大小和下载路径。
2. agent 通过 `GET https://<控制面>/api/v1/artifacts/<sha256>` 下载，使用同一张客户端证书认证，支持 `Range` 断点续传。
3. 下载完成后校验 sha256，通过后放入 `/opt/opsx/cache/artifacts/`，再执行后续步骤。
4. 本地缓存命中时直接复用；缓存按最近使用时间清理，有容量上限。

中继节点同样按 sha256 缓存制品，隔离网段内的 agent 从中继下载（见第 9 节）。

## 7. 指标上报

- **格式**：直接使用 Prometheus remote_write 的 protobuf 格式（snappy 压缩），经 `PushMetrics` 流上报。不自定义格式，以后转发给外部时序库也直接兼容。
- **采集**：agent 按控制面下发的抓取目标，在本机抓取后批量上报，自动附加站点、服务器、实例、版本等标签。
- **缓存**：断线期间写入 `/var/lib/opsx/wal/`，上限为 24 小时或 512 MB，哪个先到就丢弃最旧的数据，并在恢复连接后报告丢弃量（D-17）。
- **背压**：控制面处理不过来时降低接收速度，agent 扩大批次并在本地排队。

### 7.1 恢复后的补传

大量 agent 同时恢复时，积压数据可能压垮控制面。补传按以下规则进行（D-17）：

1. **实时优先**：重连后先恢复实时上报，监控立即可用；积压数据走单独的低优先级流。
2. **配额放行**：控制面向 agent 发放补传配额，配额用完就等待下一次发放；同一时间只放行有限数量的 agent 补传；全局按每秒样本数限速，默认值按控制面资源自动设定。控制面繁忙时，数据继续留在 agent 本机，不会因此丢失。
3. **旧数据降精度**：2 小时以前的积压数据，agent 先降为每分钟一个点再补传，数据量约减少 75%。
4. **乱序写入**：内嵌时序库开启 24 小时的乱序写入窗口，与缓存时长一致，否则 2 小时以前的样本会被拒收。

粗算：100 台 agent、每台约 3000 条序列，断线 24 小时，降精度后约 5.4 亿个样本；按每秒 5 万个样本限速，约 3 小时补完。

补传需要在 `ControlService` 中增加配额相关的消息，实现阶段补全。
- **控制面直接接收**：没装 agent 的场景，控制面另外提供 remote_write 和 OTLP/HTTP 接收端点，使用 API Token 认证。

## 8. 心跳、在线判定与重连

- 控制面每 15 秒对 yamux 会话发送一次 ping；连续 3 次无响应判定为离线。两个数值都可以配置。
- agent 断线后指数退避重连：从 100 毫秒开始，上限 10 秒，加随机抖动。
- agent 配置中可以列出多个控制面地址，用于 M5 的控制面主备（D-54），切换规则与中继相同（第 9 节）。
- 需要区分「网络断开」和「正常关闭」。正常关闭不触发离线告警，参考 Coder agent 的 `runLoop`。
- **两端的 yamux 保活和超时参数必须完全一致**，否则不会报错而是悄悄卡死。这些参数放在一个共享 Go 包里，控制面和 agent 都引用同一份。

## 9. 中继（设计草案，M3）

适用场景：政企网络分区，部分网段的服务器无法直连控制面。

- 中继是一个启用了中继角色的 agent，部署在隔离网段内，并且能够访问控制面。
- **只做 TCP 层转发，不终止 TLS**。agent 与控制面之间的 mTLS 保持端到端，中继看不到通信内容，也无法冒充任何一方。
- 中继另外提供制品缓存。它按 sha256 缓存和校验制品，但它本身不被信任：agent 下载后仍然自行校验 sha256。
- 中继自身也有证书和角色，它的在线状态和转发流量计入监控。

范围与发现方式（D-37）：

- **只支持一级中继**：agent → 中继 → 控制面，中继不能再经过另一个中继。
- **高可用靠客户端切换**：agent 配置中可以列出多个中继地址，按顺序尝试，当前中继不可用时切换到下一个，周期性尝试回到首选中继。
- **地址在加入时写入**：加入令牌可以绑定一个中继组，加入命令据此把中继地址写入 `/etc/opsx/agent.yaml`。之后中继组的地址变更，由控制面经现有连接下发给相关 agent。
- 不做自动发现。

## 10. HTTP 代理

agent 支持 `HTTPS_PROXY` 环境变量或配置项，通过 HTTP CONNECT 隧道连接控制面。代理只看到加密流量，不影响 mTLS。

支持范围（D-24）：

- HTTP CONNECT；
- 用户名口令认证（Basic），口令保存在 `/etc/opsx/agent.yaml` 中，文件权限 0600；
- `NO_PROXY` 例外，例如同网段的中继不走代理。

NTLM、Kerberos、SOCKS5 暂不支持。

## 11. 限制与约束

| 项 | 默认值 | 说明 |
|---|---|---|
| 单条 RPC 消息上限 | 4 MiB | 参考 Coder；大文件走第 6 节 |
| WebSocket 读取上限 | 与上一项一致 | |
| 心跳间隔 | 15 秒 | 可配置 |
| 离线判定 | 连续 3 次 | 可配置 |
| 重连退避 | 100 毫秒到 10 秒，带抖动 | |
| 每台机器的会话数 | 1 | 同一地址重连时踢掉旧会话；不同地址同时在线时拒绝新会话 |
| 断线指标缓存 | 24 小时或 512 MB | 哪个先到算哪个 |
| 乱序写入窗口 | 24 小时 | 与断线缓存时长一致 |

## 12. 待定项

本文的待定项均已确定。全部待定项见 [09-open-issues.md](09-open-issues.md)。
