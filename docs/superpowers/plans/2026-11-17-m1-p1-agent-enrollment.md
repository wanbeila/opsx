# M1-P1 agent 加入与在线连接 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 做出控制面和 agent 两个二进制的最小闭环：控制面生成加入令牌，agent 凭令牌和 CA 指纹加入，之后经 mTLS WebSocket 长连、上报主机信息、自动续期证书，管理员可以吊销。

**Architecture:** 控制面 `opsx` 用 SQLite 保存元数据，内置 CA 签发证书，私钥类数据用主密钥分层加密后入库；对外只有一个 HTTPS 端口，同时承载加入接口和 agent 连接。agent `opsx-agent` 主动外连，WebSocket 之上用 yamux 拆流，每个方向各跑一个 gRPC 服务。管理操作在本计划里只有控制面本机命令行（直接读写数据目录），Web 界面和登录在 M1-P3。

**Tech Stack:** Go 1.26、`modernc.org/sqlite`、`github.com/coder/websocket`、`github.com/hashicorp/yamux`、`google.golang.org/grpc`、`google.golang.org/protobuf`、`buf`（经 `go tool`）、`github.com/shirou/gopsutil/v4`、`github.com/spf13/cobra`、`go.yaml.in/yaml/v3`、`github.com/google/uuid`、`github.com/stretchr/testify`

**Spec:** `docs/specs/`，主要依据 [01-architecture.md](../../specs/01-architecture.md) 第 3、4、8 节，[02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 1～4、8、11 节，[04-security-model.md](../../specs/04-security-model.md) 第 3～6、8 节，决策 D-04、D-05、D-11、D-15、D-16、D-23、D-51。

## Global Constraints

- Go module：`github.com/suaniao-tech/opsx`；`go 1.26`；所有构建 `CGO_ENABLED=0`，必须能交叉编译 `linux/amd64`、`linux/arm64`、`linux/loong64`。
- 许可证 Apache-2.0。依赖只用 Apache、MIT、BSD、ISC、zlib 许可证；yamux（MPL-2.0）只能原样依赖，不改源文件。Coder、Teleport、Komodo、1Panel 只参考设计，不复制代码。
- 只允许 TLS 1.3（`tls.VersionTLS13`）。agent 只用加入时固定下来的控制面 CA 校验服务端，**任何地方都不使用系统信任库**。
- agent 私钥：ECDSA P-256，在本机生成，永不离开本机；续期复用同一把私钥。
- agent 证书有效期 30 天，剩余有效期不足一半时自动续期（D-11）。
- 加入令牌：一次性使用，默认 1 小时过期，可以限定分组；控制面只保存令牌密文部分的 SHA-256。
- 连接地址 `wss://<控制面>/api/v1/agent/connect`，查询参数 `proto`（当前 `1.0`）和 `agent`（agent 版本）。主版本不同拒绝连接。
- 心跳：控制面和 agent 都每 15 秒 ping 一次 yamux 会话，连续 3 次无响应判定断开；参数放在 `internal/wire`，两端引用同一份。
- 重连退避：100 毫秒起步，上限 10 秒，带随机抖动。
- 单条 RPC 消息和 WebSocket 读取上限均为 4 MiB。
- 每台机器同时只允许一个会话：同一来源 IP 重连时替换旧会话；不同 IP 且旧会话仍响应 ping 时拒绝新会话，并把机器标记为「疑似证书被复制」（D-23）。
- 兼容窗口：agent 次版本落后控制面超过 2 个时标记为 `outdated`（D-16）；本计划只记录标记，不限制功能。
- 所有加解密、签名、摘要操作集中在 `internal/crypto/...` 下（D-51，日后替换国密）。
- 目录约定：agent 配置 `/etc/opsx/agent.yaml`，证书目录 `/etc/opsx/pki/`，本地策略 `/etc/opsx/policy.yaml`（属主 root、权限 0600，控制面没有任何接口能改它），控制面主密钥 `/etc/opsx/master.key`（0600），控制面数据目录 `/var/lib/opsx/server/`。
- 提交信息：Conventional Commits 英文前缀，subject 和 body 用中文。
- 仓库里不出现任何真实密钥或口令；测试密钥都在测试运行时生成。

**整机复制判定规则（已确认并写回 04 第 4.2 节、D-23）：** agent 启动时比对本机身份特征，只在以下任一情况判定为「整机被复制」并拒绝连接：machine-id 变化；加入时记录的物理网卡 MAC 集合与当前集合**完全没有交集**（两边都非空时）。主机名和磁盘序列号不参与判定，原因是 M2 的基础环境包会改主机名，虚拟机的磁盘序列号经常为空。

## Review Focus

1. **主密钥文件丢了但数据库还在**：控制面必须拒绝启动并提示从托管材料恢复，绝不能悄悄生成新主密钥（否则库里的 CA 私钥永久解不开）。测试：Task 9 `TestServerRefusesWhenMasterKeyMissing`。
2. **同一个令牌被两台机器同时使用**：只能有一台加入成功。测试：Task 5 `TestConsumeJoinTokenConcurrent`。
3. **agent 与控制面时钟有偏差**：新签的证书在时钟稍慢的 agent 上不能「尚未生效」。所有签发的证书 `NotBefore` 回拨 1 小时。测试：Task 3 `TestSignNodeBackdatesNotBefore`。
4. **控制面重启后所有 agent 同时重连**：退避必须带抖动，不能整齐地同时打过来。测试：Task 1 `TestBackoffJitterSpread`。
5. **续期写证书时进程被杀或磁盘写失败**：旧证书必须原样保留，不能留下半个文件。测试：Task 2 `TestWriteFileAtomicKeepsOriginalOnFailure`。

---

## 本计划在 M1 中的位置

M1 按依赖顺序拆成 4 份计划，每份做完都能独立运行和测试：

| 计划 | 内容 | 依赖 |
|---|---|---|
| **M1-P1（本计划）** | 仓库骨架、主密钥与分层加密、内置 CA、加入令牌、agent 加入、mTLS 长连、单会话规则、吊销、克隆检测、主机信息上报、证书续期、本地策略加载、控制面本机命令行 | 无 |
| M1-P2 主机监控 | agent 主机指标采集、`PushMetrics`、内嵌 TSDB（24 小时乱序窗口、保留 15 天）、PromQL 查询接口、序列数上限（D-20）、断线缓存与限速补传（D-17） | P1 |
| M1-P3 管理界面 | 初始化令牌、管理员登录（Argon2id、会话 Cookie、CSRF、失败锁定）、REST API 与 OpenAPI、只追加审计、React + antd 界面（服务器列表、加入令牌、主机看板），`go:embed` | P1；看板依赖 P2 |
| M1-P4 安装与灾备 | 控制面和 agent 的安装命令与 systemd 单元、同机模式检查与资源限制（D-22）、主密钥托管导出（D-19）、每日备份与恢复、`uninstall` | P1、P3 |

本计划**不做**：Web 界面、指标、任务执行、HTTP 代理（M2）、中继（M3）、agent 自升级（M5）。

## 文件结构

```text
go.mod / go.sum / LICENSE / .gitignore / buf.yaml / buf.gen.yaml
proto/opsx/agent/v1/agent.proto          # 两个方向的服务定义
gen/opsx/agent/v1/                        # 生成代码，提交入库
internal/version/version.go               # 版本号，ldflags 注入
internal/wire/                            # 两端共享：常量、心跳、退避、WebSocket+yamux 建连、gRPC 适配
internal/fsutil/atomic.go                 # 原子写文件
internal/crypto/seal/                     # 主密钥、分层加密
internal/crypto/pki/                      # CA、证书签发、指纹、续期判定
internal/identity/                        # 身份特征采集与克隆判定
internal/store/                           # SQLite、迁移、各表读写
internal/enroll/                          # 加入令牌、加入接口
internal/server/                          # 控制面组装、会话登记、网关、ControlService
internal/agent/                           # agent 配置、本地策略、加入、运行
internal/agent/facts/                     # 主机信息采集
internal/cli/                             # cobra 命令（控制面与 agent 各一组）
cmd/opsx/main.go / cmd/opsx-agent/main.go
test/e2e/e2e_test.go                      # 命令行级端到端测试
```

---

### Task 1: 仓库骨架与 `internal/wire` 共享包

**Files:**
- Create: `go.mod`、`LICENSE`（Apache-2.0 全文）、`.gitignore`（`/bin/`、`*.test`、`/dist/`）
- Create: `internal/version/version.go`
- Create: `internal/wire/wire.go`、`internal/wire/conn.go`
- Test: `internal/wire/wire_test.go`、`internal/wire/conn_test.go`

**Interfaces:**
- Produces:
  - `version.Version string`（默认 `"0.1.0-dev"`，ldflags `-X github.com/suaniao-tech/opsx/internal/version.Version=...` 覆盖）
  - `wire.WSPath = "/api/v1/agent/connect"`、`wire.ProtoVersion = "1.0"`、`wire.MaxMessageBytes = 4 << 20`
  - `type wire.Timing struct { Interval time.Duration; Misses int }`；`wire.DefaultTiming() Timing` 返回 `{15 * time.Second, 3}`
  - `wire.YamuxConfig() *yamux.Config`：`EnableKeepAlive=false`（心跳由 `Monitor` 负责）、`ConnectionWriteTimeout=10s`、`LogOutput=io.Discard`
  - `type wire.Pinger interface { Ping() (time.Duration, error) }`（`*yamux.Session` 满足）
  - `wire.Monitor(ctx context.Context, p Pinger, t Timing) error`：每 `t.Interval` ping 一次，成功清零计数，连续失败 `t.Misses` 次返回 `wire.ErrPeerUnresponsive`；ctx 结束返回 `ctx.Err()`
  - `wire.CheckProto(v string) error`：解析 `主.次`，主版本不等于 1 或格式错误返回错误
  - `wire.AgentOutdated(serverVersion, agentVersion string) bool`：取语义化版本的主、次版本；主版本不同，或同主版本下 `server.minor - agent.minor > 2` 时为 true；agent 比控制面新时为 false；无法解析时为 true
  - `wire.Backoff(attempt int, rnd *rand.Rand) time.Duration`：`d = min(100ms * 2^attempt, 10s)`，返回 `d/2 + rnd.Int63n(d/2+1)`
  - `wire.Accept(w http.ResponseWriter, r *http.Request) (*yamux.Session, error)`：`websocket.Accept` → `SetReadLimit(MaxMessageBytes)` → `websocket.NetConn(..., websocket.MessageBinary)` → `yamux.Server`
  - `wire.Dial(ctx context.Context, serverURL string, tlsCfg *tls.Config, agentVersion string) (*yamux.Session, error)`：拼 `serverURL + WSPath + "?proto=1.0&agent=<v>"`，用带 `tlsCfg` 的 `http.Client` 调 `websocket.Dial`，成功后 `yamux.Client`；握手被拒时返回 `*wire.HandshakeError{StatusCode int; Message string}`（`Message` 取响应体前 1 KiB）
  - `wire.ClientConn(sess *yamux.Session) (*grpc.ClientConn, error)`：`grpc.NewClient("passthrough:///opsx", WithContextDialer(func(ctx, string) (net.Conn, error) { return sess.Open() }), WithTransportCredentials(insecure.NewCredentials()))`，外层已经是 mTLS

- [ ] **Step 1: 初始化模块**

Run: `go mod init github.com/suaniao-tech/opsx`，然后 `go get github.com/hashicorp/yamux github.com/coder/websocket google.golang.org/grpc github.com/stretchr/testify`
Expected: `go.mod` 中 `go 1.26`，依赖已列出

- [ ] **Step 2: 写失败测试 `internal/wire/wire_test.go`**

```go
func TestMonitorResetsMissesOnSuccess(t *testing.T) {
	errX := errors.New("timeout")
	p := &fakePinger{results: []error{nil, errX, errX, nil, errX, errX, errX}}
	err := Monitor(context.Background(), p, Timing{Interval: time.Millisecond, Misses: 3})
	require.ErrorIs(t, err, ErrPeerUnresponsive)
	require.Equal(t, 7, p.calls)
}

func TestMonitorStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Monitor(ctx, &fakePinger{}, Timing{Interval: time.Millisecond, Misses: 3})
	require.ErrorIs(t, err, context.Canceled)
}

func TestCheckProto(t *testing.T) {
	require.NoError(t, CheckProto("1.0"))
	require.NoError(t, CheckProto("1.7"))
	require.Error(t, CheckProto("2.0"))
	require.Error(t, CheckProto("x"))
}

func TestAgentOutdated(t *testing.T) {
	require.False(t, AgentOutdated("0.5.0", "0.3.9"))
	require.True(t, AgentOutdated("0.5.0", "0.2.0"))
	require.True(t, AgentOutdated("1.0.0", "0.9.0"))
	require.False(t, AgentOutdated("0.5.0", "0.6.0"))
	require.True(t, AgentOutdated("0.5.0", "garbage"))
}

func TestBackoffBounds(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ {
		d0 := Backoff(0, rnd)
		require.GreaterOrEqual(t, d0, 50*time.Millisecond)
		require.LessOrEqual(t, d0, 100*time.Millisecond)
		dMax := Backoff(30, rnd)
		require.GreaterOrEqual(t, dMax, 5*time.Second)
		require.LessOrEqual(t, dMax, 10*time.Second)
	}
}

func TestBackoffJitterSpread(t *testing.T) {
	seen := map[time.Duration]bool{}
	for seed := int64(0); seed < 100; seed++ {
		seen[Backoff(5, rand.New(rand.NewSource(seed)))] = true
	}
	require.GreaterOrEqual(t, len(seen), 50)
}

func TestYamuxConfigUsesExplicitHeartbeat(t *testing.T) {
	cfg := YamuxConfig()
	require.False(t, cfg.EnableKeepAlive)
	require.Equal(t, 10*time.Second, cfg.ConnectionWriteTimeout)
}
```

`fakePinger` 按顺序返回 `results`，用完后一直返回 `nil`，并统计 `calls`。

- [ ] **Step 3: 写失败测试 `internal/wire/conn_test.go`**

```go
func TestDialAcceptEchoOverYamux(t *testing.T) {
	// httptest.NewTLSServer；handler 内 wire.Accept，接受一条流并原样回写
	// wire.Dial 使用 srv.Client().Transport 里的 TLS 配置
	// 打开一条流写 "ping"，读回 "ping"
}

func TestDialReturnsHandshakeError(t *testing.T) {
	// handler 直接 http.Error(w, "node denied", 403)
	var he *HandshakeError
	_, err := Dial(ctx, srv.URL, tlsCfg, "0.1.0")
	require.ErrorAs(t, err, &he)
	require.Equal(t, 403, he.StatusCode)
	require.Contains(t, he.Message, "node denied")
}

func TestDialSendsProtoAndAgentVersion(t *testing.T) {
	// handler 记录 r.URL.Query()；断言 proto == "1.0"，agent == "0.3.2"
}
```

- [ ] **Step 4: 运行测试确认失败**

Run: `go test ./internal/wire/...`
Expected: 编译失败，提示 `Monitor`、`Dial` 等未定义

- [ ] **Step 5: 实现 `internal/version`、`internal/wire/wire.go`、`internal/wire/conn.go`**

签名和取值见本 Task 的 Interfaces。

- [ ] **Step 6: 运行测试确认通过**

Run: `go test ./internal/wire/... -race`
Expected: PASS

- [ ] **Step 7: 提交**

```bash
git add go.mod go.sum LICENSE .gitignore internal/version internal/wire
git commit -m "feat: 新增仓库骨架与 agent 连接共享参数包" -m "心跳、退避、协议版本和 WebSocket+yamux 建连放在一个包里，保证控制面和 agent 两端参数一致。"
```

---

### Task 2: 原子写文件与主密钥、分层加密

**Files:**
- Create: `internal/fsutil/atomic.go`、`internal/crypto/seal/seal.go`、`internal/crypto/seal/key.go`
- Test: `internal/fsutil/atomic_test.go`、`internal/crypto/seal/seal_test.go`、`internal/crypto/seal/key_test.go`

**Interfaces:**
- Produces:
  - `fsutil.WriteFileAtomic(path string, data []byte, perm os.FileMode) error`：同目录写临时文件 → `Sync` → `Chmod(perm)` → `rename`；任何一步失败都删除临时文件，原文件不动。内部通过包级变量 `renameFn = os.Rename` 调用，供测试替换。
  - `type seal.Key [32]byte`
  - `seal.ErrNoMasterKey`、`seal.ErrDecrypt`
  - `seal.LoadOrCreateKey(path string, allowCreate bool) (Key, error)`：环境变量 `OPSX_MASTER_KEY`（标准 base64，解码后必须 32 字节）优先；否则读文件（内容为一行标准 base64）；文件不存在时，`allowCreate` 为 true 才用 `crypto/rand` 生成并以 0600 原子写入，否则返回 `ErrNoMasterKey`
  - `seal.Seal(k Key, plaintext, aad []byte) ([]byte, error)`：每次生成 32 字节数据密钥，AES-256-GCM 加密明文；数据密钥再用主密钥 AES-256-GCM 加密。格式 `0x01 | nonceK(12) | wrappedDEK(48) | nonceD(12) | ciphertext+tag`；两层 GCM 都使用 `aad`
  - `seal.Open(k Key, blob, aad []byte) ([]byte, error)`：版本字节不对、长度不对、任一层认证失败都返回 `ErrDecrypt`

- [ ] **Step 1: 写失败测试**

```go
// internal/fsutil/atomic_test.go
func TestWriteFileAtomicReplaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "node.crt")
	require.NoError(t, WriteFileAtomic(p, []byte("old"), 0o600))
	require.NoError(t, WriteFileAtomic(p, []byte("new"), 0o600))
	b, _ := os.ReadFile(p)
	require.Equal(t, "new", string(b))
}

func TestWriteFileAtomicKeepsOriginalOnFailure(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "node.crt")
	require.NoError(t, WriteFileAtomic(p, []byte("old"), 0o600))
	renameFn = func(string, string) error { return errors.New("disk full") }
	t.Cleanup(func() { renameFn = os.Rename })
	require.Error(t, WriteFileAtomic(p, []byte("new"), 0o600))
	b, _ := os.ReadFile(p)
	require.Equal(t, "old", string(b))
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1)
}

// internal/crypto/seal/seal_test.go
func TestSealOpenRoundTrip(t *testing.T)          // Open(Seal(x)) == x
func TestOpenRejectsTamperedBlob(t *testing.T)    // 翻转最后一个字节 → ErrorIs ErrDecrypt
func TestOpenRejectsWrongAAD(t *testing.T)        // aad "ca.key" 加密，"server.key" 解密 → ErrDecrypt
func TestOpenRejectsWrongKey(t *testing.T)        // 另一把 Key → ErrDecrypt
func TestSealIsRandomized(t *testing.T)           // 同一明文两次 Seal 结果不同

// internal/crypto/seal/key_test.go
func TestLoadOrCreateKeyCreatesWhenAllowed(t *testing.T)    // 文件被创建，第二次加载得到同一把 Key
func TestLoadOrCreateKeyRefusesWhenNotAllowed(t *testing.T) // ErrorIs ErrNoMasterKey，文件不存在
func TestLoadKeyFromEnv(t *testing.T)                       // t.Setenv("OPSX_MASTER_KEY", base64(32 字节))；path 指向不存在文件也成功
func TestLoadKeyRejectsShortKey(t *testing.T)               // env 解码后 16 字节 → 错误
func TestCreatedKeyFileIs0600(t *testing.T)                 // runtime.GOOS != "linux" 时 t.Skip；Mode().Perm() == 0o600
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/fsutil/... ./internal/crypto/seal/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `fsutil.WriteFileAtomic`、`seal.LoadOrCreateKey`、`seal.Seal`、`seal.Open`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/fsutil/... ./internal/crypto/seal/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/fsutil internal/crypto/seal
git commit -m "feat: 新增主密钥加载与分层加密" -m "每条密钥用独立数据密钥加密，数据密钥再由主密钥加密；主密钥缺失且不允许创建时直接报错，避免覆盖原有密钥。"
```

---

### Task 3: 内置 CA 与证书签发

**Files:**
- Create: `internal/crypto/pki/ca.go`、`internal/crypto/pki/node.go`、`internal/crypto/pki/server.go`
- Test: `internal/crypto/pki/pki_test.go`

**Interfaces:**
- Produces:
  - `type pki.Role string`；`pki.RoleAgent = "agent"`、`pki.RoleRelay = "relay"`
  - `pki.NodeCertTTL = 30 * 24 * time.Hour`、`pki.ClockSkewAllowance = time.Hour`
  - `pki.ErrUnsupportedKey`、`pki.ErrNotNodeCert`
  - `type pki.CA struct { Cert *x509.Certificate; Key *ecdsa.PrivateKey }`
  - `pki.NewCA(now time.Time) (*CA, error)`：ECDSA P-256 自签，`CN="opsx site CA"`，`IsCA`，`KeyUsageCertSign|KeyUsageCRLSign`，`NotBefore=now-1h`，`NotAfter=now+10 年`
  - `(*CA).CertPEM() []byte`、`(*CA).KeyPEM() ([]byte, error)`、`pki.ParseCA(certPEM, keyPEM []byte) (*CA, error)`、`pki.ParseCertPEM(b []byte) (*x509.Certificate, error)`
  - `pki.Fingerprint(cert *x509.Certificate) string`：`"sha256:" + hex(sha256(cert.Raw))`，小写
  - `(*CA).SignNode(csrDER []byte, nodeID string, role Role, ttl time.Duration, now time.Time) (*x509.Certificate, error)`：校验 CSR 签名；公钥必须是 ECDSA P-256，否则 `ErrUnsupportedKey`；忽略 CSR 里的 Subject，写入 `CN=nodeID`、`OU=[role]`；`ExtKeyUsage` 只有 `ClientAuth`；`NotBefore=now-ClockSkewAllowance`，`NotAfter=now+ttl`；序列号 128 位随机
  - `pki.NodeFromCert(cert *x509.Certificate) (nodeID string, role Role, err error)`：CN 为空或 OU 不是已知角色时返回 `ErrNotNodeCert`
  - `(*CA).IssueServer(hosts []string, now time.Time) (certPEM, keyPEM []byte, err error)`：新生成 P-256 私钥；每个 host 能解析为 IP 的进 `IPAddresses`，否则进 `DNSNames`；`ExtKeyUsage=ServerAuth`；有效期 1 年
  - `pki.ServerCertNeedsReissue(cert *x509.Certificate, hosts []string, now time.Time) bool`：SAN 集合与 hosts 不完全相同，或剩余有效期不足 30 天时为 true
  - `pki.NewNodeKey() (*ecdsa.PrivateKey, error)`、`pki.NewCSR(key *ecdsa.PrivateKey) ([]byte, error)`（DER）、`pki.MarshalKeyPEM(key) ([]byte, error)`、`pki.ParseKeyPEM(b []byte) (*ecdsa.PrivateKey, error)`
  - `pki.RenewDue(cert *x509.Certificate, now time.Time) bool`：`issued := cert.NotBefore.Add(ClockSkewAllowance)`；`now` 超过 `issued + (cert.NotAfter - issued)/2` 时为 true

- [ ] **Step 1: 写失败测试**

```go
func TestNewCAIsSelfSignedP256(t *testing.T)       // IsCA；KeyUsage 含 CertSign；P256；NotAfter == now+10 年（年份差 10）
func TestFingerprintFormat(t *testing.T)           // 匹配 ^sha256:[0-9a-f]{64}$，且等于 sha256(cert.Raw)
func TestCAPEMRoundTrip(t *testing.T)              // ParseCA(CertPEM, KeyPEM) 后指纹不变，Key 能签名
func TestSignNodeSetsIdentityAndTTL(t *testing.T) {
	// SignNode(csr, "n1", RoleAgent, NodeCertTTL, now)
	// NodeFromCert == ("n1", RoleAgent)；NotAfter == now+30 天
	// ExtKeyUsage == [ClientAuth]；用 CA 池以 ClientAuth 用途 Verify 成功
}
func TestSignNodeIgnoresCSRSubject(t *testing.T)    // CSR 的 CN 为 "evil"，证书 CN 仍为 "n1"
func TestSignNodeBackdatesNotBefore(t *testing.T)   // NotBefore == now-1h
func TestSignNodeRejectsNonP256CSR(t *testing.T)    // RSA 2048 的 CSR → ErrorIs ErrUnsupportedKey
func TestNodeFromCertRejectsServerCert(t *testing.T) // IssueServer 出的证书 → ErrNotNodeCert
func TestIssueServerSANs(t *testing.T)              // hosts ["cp.local","10.0.0.5","::1"]：DNSNames [cp.local]，IPAddresses 含 10.0.0.5 和 ::1；ExtKeyUsage [ServerAuth]
func TestServerCertNeedsReissue(t *testing.T)       // 同 hosts 新证书 false；多一个 host true；now+340 天 true
func TestRenewDue(t *testing.T)                      // 在 t0 签发、ttl 30 天：t0+14 天 false，t0+15 天+1 秒 true
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/crypto/pki/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/crypto/pki`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/crypto/pki/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/crypto/pki
git commit -m "feat: 新增内置 CA 与节点、控制面证书签发" -m "节点证书只认 CSR 的公钥，身份由控制面写入；生效时间回拨 1 小时，避免时钟偏慢的服务器拿到尚未生效的证书。"
```

---

### Task 4: 身份特征与克隆判定

**Files:**
- Create: `internal/identity/identity.go`、`internal/identity/collect_linux.go`、`internal/identity/collect_other.go`
- Test: `internal/identity/identity_test.go`

**Interfaces:**
- Produces:
  - `type identity.Features struct { MachineID string \`json:"machine_id"\`; MACs []string \`json:"macs"\`; Hostname string \`json:"hostname"\`; DiskSerials []string \`json:"disk_serials"\` }`
  - `identity.Collect() (Features, error)`：Linux 读 `/etc/machine-id`；MAC 只取 `/sys/class/net/<name>/device` 存在的网卡（排除 docker0、veth 等虚拟网卡），小写排序；磁盘序列号读 `/sys/block/*/device/serial`，跳过 `loop*`、`ram*`、`dm-*`，去空白后排序；主机名 `os.Hostname()`。非 Linux 构建只填 `Hostname`，供开发机调试
  - `identity.Changed(recorded, current Features) (bool, string)`：按 Global Constraints 中的规则；返回的说明写明是哪项变化，例如 `"machine-id 已变化"`、`"物理网卡 MAC 全部变化"`
  - `identity.Duplicates(a, b Features) []string`：返回重复的项，取值 `"machine-id"`、`"mac"`、`"disk-serial"`；空值不算重复
  - `identity.Load(path string) (Features, error)`、`identity.Save(path string, f Features) error`（JSON，经 `fsutil.WriteFileAtomic`，0600）

- [ ] **Step 1: 写失败测试**

```go
func TestChangedMachineID(t *testing.T) {
	changed, why := Changed(Features{MachineID: "m1", MACs: []string{"aa"}}, Features{MachineID: "m2", MACs: []string{"aa"}})
	require.True(t, changed)
	require.Contains(t, why, "machine-id")
}
func TestChangedAllMACsReplaced(t *testing.T)       // {m1,[aa,bb]} vs {m1,[cc]} → true
func TestNotChangedOnHostnameChange(t *testing.T)   // 只有 Hostname 不同 → false
func TestNotChangedWhenNICAdded(t *testing.T)       // [aa] vs [aa,bb] → false
func TestNotChangedWhenRecordedMACsEmpty(t *testing.T) // [] vs [cc] → false
func TestNotChangedOnDiskSerialChange(t *testing.T)
func TestDuplicates(t *testing.T) {
	a := Features{MachineID: "m1", MACs: []string{"aa"}, DiskSerials: []string{""}}
	b := Features{MachineID: "m1", MACs: []string{"aa", "bb"}, DiskSerials: []string{""}}
	require.ElementsMatch(t, []string{"machine-id", "mac"}, Duplicates(a, b))
}
func TestSaveLoadRoundTrip(t *testing.T)
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/identity/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/identity`**

- [ ] **Step 4: 运行测试，并确认 Linux 构建可以编译**

Run: `go test ./internal/identity/... -race`，然后 `$env:GOOS='linux'; go vet ./internal/identity/...; Remove-Item Env:GOOS`
Expected: PASS；vet 无输出

- [ ] **Step 5: 提交**

```bash
git add internal/identity
git commit -m "feat: 新增身份特征采集与整机复制判定" -m "只用 machine-id 和物理网卡 MAC 判定整机复制，主机名变化不触发，避免基础环境包改主机名后 agent 拒绝连接。"
```

---

### Task 5: SQLite 存储与迁移

**Files:**
- Create: `internal/store/store.go`、`internal/store/migrations/0001_init.sql`、`internal/store/secrets.go`、`internal/store/tokens.go`、`internal/store/nodes.go`、`internal/store/facts.go`
- Test: `internal/store/store_test.go`

**Interfaces:**
- Produces:
  - `store.ErrNotFound`、`store.ErrTokenInvalid`
  - `store.Open(path string) (*Store, error)`：DSN 带 `_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(off)`；`SetMaxOpenConns(1)`；用 `embed` 加载 `migrations/*.sql`，按编号顺序在事务里执行，版本记在 `schema_version` 表
  - `(*Store).Close() error`
  - `(*Store).HasSealedData(ctx) (bool, error)`：`secrets` 表非空
  - `(*Store).PutSecret(ctx, name string, blob []byte) error`、`GetSecret(ctx, name string) ([]byte, error)`
  - `(*Store).PutSetting(ctx, name, value string) error`、`GetSetting(ctx, name string) (string, error)`
  - `type store.JoinToken struct { ID string; SecretHash []byte; Group string; ExpiresAt time.Time; UsedAt *time.Time; UsedBy string; CreatedAt time.Time }`
  - `(*Store).CreateJoinToken(ctx, t JoinToken) error`
  - `(*Store).ConsumeJoinToken(ctx, id string, secretHash []byte, now time.Time, nodeID string) (JoinToken, error)`：单条 `UPDATE ... WHERE id=? AND secret_hash=? AND used_at IS NULL AND expires_at>?`，影响行数不为 1 时返回 `ErrTokenInvalid`（不区分原因）
  - `type store.Node struct { ID, Hostname string; Role pki.Role; Group string; Identity identity.Features; CertSerial string; CertNotAfter time.Time; Status string; LastAddr string; LastSeen *time.Time; ClockSkew time.Duration; SuspectedCopy bool; AgentVersion string; Outdated bool; CreatedAt time.Time }`
  - 状态常量：`store.StatusPending = "pending"`、`StatusOnline = "online"`、`StatusOffline = "offline"`、`StatusStopped = "stopped"`
  - `(*Store).CreateNode(ctx, n Node) error`、`GetNode(ctx, id string) (Node, error)`、`ListNodes(ctx) ([]Node, error)`
  - `type store.SessionUpdate struct { Status string; Addr string; Seen time.Time; AgentVersion string; Outdated bool }`；`(*Store).UpdateNodeSession(ctx, id string, u SessionUpdate) error`（`Addr`、`AgentVersion` 为空时不覆盖）
  - `(*Store).UpdateNodeCert(ctx, id, serial string, notAfter time.Time) error`
  - `(*Store).SetClockSkew(ctx, id string, skew time.Duration) error`
  - `(*Store).MarkSuspectedCopy(ctx, id string) error`
  - `(*Store).DeleteNode(ctx, id, reason string) error`：同一事务里删 `nodes`、`node_facts` 并写 `node_denylist`
  - `(*Store).IsDenied(ctx, id string) (bool, error)`、`DeniedIDs(ctx) (map[string]struct{}, error)`
  - `(*Store).SaveFacts(ctx, id string, facts []byte, now time.Time) (changed bool, err error)`：按 SHA-256 比较，变化时更新 `node_facts` 并追加 `node_facts_history`
  - `(*Store).GetFacts(ctx, id string) ([]byte, error)`、`FactsHistory(ctx, id string) ([]FactsRecord, error)`；`type FactsRecord struct { Facts []byte; ChangedAt time.Time }`

`0001_init.sql` 建表 `schema_version`、`secrets(name PK, blob, created_at)`、`settings(name PK, value)`、`join_tokens`、`nodes`、`node_denylist(node_id PK, reason, created_at)`、`node_facts(node_id PK, facts, hash, updated_at)`、`node_facts_history(node_id, facts, changed_at)`，字段与上面的结构体一一对应。时间存 Unix 毫秒整数；`nodes.identity` 存 JSON 文本；不建外键。

- [ ] **Step 1: 写失败测试**

```go
func TestOpenAppliesMigrationsIdempotently(t *testing.T) // 同一路径 Open 两次，schema_version 最大值为 1
func TestSecretsRoundTripAndNotFound(t *testing.T)
func TestHasSealedData(t *testing.T)                     // 初始 false，PutSecret 后 true
func TestConsumeJoinTokenOnce(t *testing.T)              // 第一次成功且 UsedBy == "n1"；第二次 ErrTokenInvalid
func TestConsumeJoinTokenExpired(t *testing.T)
func TestConsumeJoinTokenWrongSecret(t *testing.T)
func TestConsumeJoinTokenConcurrent(t *testing.T) {
	// 20 个 goroutine 用同一令牌、不同 nodeID 并发 Consume
	// 恰好 1 个返回 nil，其余 19 个 ErrorIs ErrTokenInvalid
}
func TestDeleteNodeAddsDenylist(t *testing.T)            // DeleteNode 后 GetNode ErrNotFound、IsDenied true、GetFacts ErrNotFound
func TestUpdateNodeSessionKeepsAddrWhenEmpty(t *testing.T)
func TestSaveFactsHistoryOnlyOnChange(t *testing.T)      // 依次保存 x、x、y：changed 为 true、false、true；历史 2 条
func TestNodeIdentityRoundTrip(t *testing.T)             // CreateNode 后 GetNode().Identity 与写入时相等
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go get modernc.org/sqlite github.com/google/uuid`，然后 `go test ./internal/store/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/store`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/store/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add go.mod go.sum internal/store
git commit -m "feat: 新增控制面 SQLite 存储与初始表结构" -m "加入令牌用单条条件更新消费，保证并发下只有一台机器能用同一个令牌加入；删除机器与加入拒绝名单在同一事务内完成。"
```

---

### Task 6: 协议定义与代码生成

**Files:**
- Create: `buf.yaml`、`buf.gen.yaml`、`proto/opsx/agent/v1/agent.proto`
- Create（生成）：`gen/opsx/agent/v1/agent.pb.go`、`gen/opsx/agent/v1/agent_grpc.pb.go`
- Modify: `go.mod`（`tool` 段）

**Interfaces:**
- Produces（Go 包 `agentv1`，导入路径 `github.com/suaniao-tech/opsx/gen/opsx/agent/v1`）：
  - 服务 `ControlService`、`AgentService`，RPC 名称和流式方向与 [02-agent-protocol.md](../../specs/02-agent-protocol.md) 第 4 节**完全一致**
  - 本计划用到的消息（字段编号按书写顺序从 1 开始）：
    - `HelloRequest { string agent_version; string proto_version; repeated string capabilities; PolicySummary policy; }`
    - `PolicySummary { string mode; bool terminal; bool scripts; }`
    - `HelloResponse { string node_id; string server_version; bool outdated; }`
    - `HeartbeatRequest { google.protobuf.Timestamp agent_time; bool shutting_down; }`
    - `HeartbeatResponse { google.protobuf.Timestamp server_time; }`
    - `Facts { string hostname; string os; string os_version; string kernel; string arch; int32 cpu_cores; uint64 memory_bytes; repeated Disk disks; repeated Nic nics; string timezone; string docker_version; string containerd_version; string selinux; string firewall; }`
    - `Disk { string mountpoint; string device; string fstype; uint64 total_bytes; }`
    - `Nic { string name; string mac; repeated string addrs; }`
    - `RenewRequest { bytes csr_der; }`、`RenewResponse { bytes cert_der; }`
    - `Ack {}`、`FactsRequest {}`
  - 其余消息（`MetricsBatch`、`TaskEvent`、`LocalAuditRecord`、`PolicyDenial`、`TaskSpec`、`CancelRequest`、`LogRequest`、`LogLine`、`TerminalInput`、`TerminalOutput`、`ProbeRequest`、`ProbeResult`、`ScrapeTargets`）本计划定义为空消息，后续计划补字段

- [ ] **Step 1: 登记生成工具**

Run: `go get -tool github.com/bufbuild/buf/cmd/buf google.golang.org/protobuf/cmd/protoc-gen-go google.golang.org/grpc/cmd/protoc-gen-go-grpc`
Expected: `go.mod` 出现 `tool` 段，三项都在

- [ ] **Step 2: 写 `buf.yaml`、`buf.gen.yaml`**

```yaml
# buf.yaml
version: v2
modules:
  - path: proto
lint:
  use: [STANDARD]
  except:
    - RPC_REQUEST_STANDARD_NAME
    - RPC_RESPONSE_STANDARD_NAME
    - RPC_REQUEST_RESPONSE_UNIQUE
breaking:
  use: [FILE]
```

```yaml
# buf.gen.yaml
version: v2
plugins:
  - local: ["go", "tool", "protoc-gen-go"]
    out: gen
    opt: paths=source_relative
  - local: ["go", "tool", "protoc-gen-go-grpc"]
    out: gen
    opt: paths=source_relative
```

`lint.except` 的三项是因为规格沿用了 `Facts`、`Ack` 这类跨 RPC 复用的消息名。

- [ ] **Step 3: 写 `agent.proto`**

`option go_package = "github.com/suaniao-tech/opsx/gen/opsx/agent/v1;agentv1";`，内容按 Interfaces。

- [ ] **Step 4: lint 并生成**

Run: `go tool buf lint`，然后 `go tool buf generate`
Expected: lint 无输出；`gen/opsx/agent/v1/` 下出现两个 `.go` 文件

- [ ] **Step 5: 确认生成代码可编译**

Run: `go build ./... ; go vet ./gen/...`
Expected: 无输出

- [ ] **Step 6: 提交**

```bash
git add go.mod go.sum buf.yaml buf.gen.yaml proto gen
git commit -m "feat: 新增 agent 协议定义与生成代码" -m "服务边界与规格 02 第 4 节一致；本期用到的握手、心跳、主机信息、续期消息补全字段，其余消息先留空。"
```

---

### Task 7: 加入令牌与加入接口（控制面侧）

**Files:**
- Create: `internal/enroll/token.go`、`internal/enroll/service.go`、`internal/enroll/http.go`
- Test: `internal/enroll/enroll_test.go`

**Interfaces:**
- Consumes：`store.*`（Task 5）、`pki.*`（Task 3）、`identity.Duplicates`（Task 4）
- Produces:
  - `enroll.DefaultTokenTTL = time.Hour`
  - `enroll.ErrInvalidToken`、`enroll.ErrBadCSR`
  - 令牌格式 `<id>.<secret>`：`id` 为 8 字节随机数的十六进制，`secret` 为 32 字节随机数的 base64url（无填充）；入库的是 `sha256(secret)`
  - `type enroll.Service struct { Store *store.Store; CA *pki.CA; Now func() time.Time; CertTTL time.Duration }`（`CertTTL` 为 0 时用 `pki.NodeCertTTL`）
  - `(*Service).CreateToken(ctx, group string, ttl time.Duration) (string, error)`：ttl 为 0 时用 `DefaultTokenTTL`；`Service.CA` 可以为 nil（命令行只建令牌时）
  - `type enroll.JoinRequest struct { Token string \`json:"token"\`; CSR []byte \`json:"csr"\`; Identity identity.Features \`json:"identity"\`; AgentVersion string \`json:"agent_version"\` }`
  - `type enroll.JoinResponse struct { NodeID string \`json:"node_id"\`; Cert []byte \`json:"cert"\`; Warnings []string \`json:"warnings"\` }`
  - `(*Service).Join(ctx, req JoinRequest) (JoinResponse, error)`：顺序固定为「解析令牌格式 → 解析并校验 CSR（失败返回 `ErrBadCSR`，不消耗令牌）→ 生成 `uuid.NewV7()` 作为节点 ID → `ConsumeJoinToken` → `SignNode` → `CreateNode`（状态 `pending`，分组取自令牌）」；与已有节点身份特征重复时追加警告：`"身份特征与节点 <id>（<hostname>）重复：<项>；如为模板克隆，请在本机执行 systemd-machine-id-setup 后重新加入"`
  - `(*Service).Handler() http.Handler`：
    - `GET /api/v1/agent/ca` → `200`，`Content-Type: application/x-pem-file`，正文为 CA 证书 PEM
    - `POST /api/v1/agent/join` → 正文上限 64 KiB；成功 `200` + JSON；`ErrInvalidToken` → `401`，正文固定为 `invalid join token`；`ErrBadCSR` 或 JSON 错误 → `400`

- [ ] **Step 1: 写失败测试**

测试辅助：临时目录建 `store`，`pki.NewCA`，`httptest.NewServer(svc.Handler())`。

```go
func TestJoinIssuesCertAndCreatesNode(t *testing.T) {
	// CreateToken(ctx, "prod", 0) → POST join
	// 200；节点 Status == "pending"、Group == "prod"、Role == agent
	// 返回证书 NodeFromCert 的 ID == resp.NodeID，可用 CA 校验
}
func TestJoinTokenSingleUse(t *testing.T)                    // 第二次用同一令牌 → 401
func TestJoinRejectsBadCSRWithoutBurningToken(t *testing.T)  // CSR 为 []byte("junk") → 400；再用正确 CSR → 200
func TestJoinWarnsOnDuplicateIdentity(t *testing.T)          // 两个令牌、相同 machine-id 先后加入：第二次 200，Warnings 含 "systemd-machine-id-setup"
func TestJoinErrorsDoNotLeakReason(t *testing.T)             // 过期令牌与错误密文：都是 401，正文都等于 "invalid join token"
func TestJoinRejectsMalformedToken(t *testing.T)             // "no-dot" → 401
func TestCreateTokenDefaultTTL(t *testing.T)                 // 用固定 Now；库里 ExpiresAt == now+1h
func TestCAEndpointServesPEM(t *testing.T)                   // ParseCertPEM(正文) 的指纹 == pki.Fingerprint(ca.Cert)
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/enroll/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/enroll`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/enroll/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/enroll
git commit -m "feat: 新增加入令牌与 agent 加入接口" -m "先校验 CSR 再消耗令牌，避免请求格式错误浪费一次性令牌；令牌错误统一返回同一提示，不泄露是过期还是错误。"
```

---

### Task 8: agent 加入（客户端侧）

**Files:**
- Create: `internal/agent/config.go`、`internal/agent/join.go`
- Test: `internal/agent/join_test.go`

**Interfaces:**
- Consumes：`enroll.JoinRequest/JoinResponse`（Task 7）、`pki.*`、`identity.*`、`fsutil.WriteFileAtomic`
- Produces:
  - 证书目录文件名：`agent.CAFile = "ca.crt"`、`agent.CertFile = "node.crt"`、`agent.KeyFile = "node.key"`、`agent.IdentityFile = "identity.json"`
  - `type agent.Config struct { Servers []string \`yaml:"servers"\`; PKIDir string \`yaml:"pki_dir"\`; StateDir string \`yaml:"state_dir"\`; PolicyFile string \`yaml:"policy_file"\` }`
  - `agent.LoadConfig(path string) (Config, error)`：空字段补默认值 `/etc/opsx/pki`、`/var/lib/opsx`、`/etc/opsx/policy.yaml`；`Servers` 为空时报错；未知字段报错（`yaml.Decoder.KnownFields(true)`）
  - `agent.SaveConfig(path string, c Config) error`：0600 原子写入
  - `agent.ErrCAPinMismatch`
  - `type agent.JoinOptions struct { Server, Token, CAPin, ConfigPath, PKIDir string; Identity identity.Features; AgentVersion string }`
  - `type agent.JoinResult struct { NodeID string; Warnings []string }`
  - `agent.Join(ctx, o JoinOptions) (JoinResult, error)`：
    1. 用 `InsecureSkipVerify` 的一次性客户端取 `GET /api/v1/agent/ca`，这是唯一不校验服务端的请求；
    2. `pki.Fingerprint` 与 `o.CAPin` 比较，不一致返回 `ErrCAPinMismatch`；
    3. 之后的请求只用这个 CA 建 `RootCAs`，`MinVersion` 为 TLS 1.3；
    4. 生成私钥和 CSR，`POST /api/v1/agent/join`；
    5. 全部成功后才写文件：`node.key`（0600）、`node.crt`、`ca.crt`、`identity.json`，以及 `agent.yaml`（`servers: [o.Server]`，`pki_dir: o.PKIDir`）。

- [ ] **Step 1: 写失败测试**

测试辅助 `newEnrollServer(t)`：建 store、CA、`enroll.Service`；`httptest.NewUnstartedServer(svc.Handler())`，`TLS.Certificates` 用 `ca.IssueServer([]string{"127.0.0.1"}, now)`，`TLS.MinVersion = tls.VersionTLS13`，`StartTLS()`。

```go
func TestJoinWritesPKIAndConfig(t *testing.T) {
	// Join 成功；四个证书文件都在；LoadConfig 后 Servers == [srv.URL]
	// identity.Load == 传入的 Features；Linux 下 node.key 权限 0600
}
func TestJoinRejectsWrongPin(t *testing.T) {
	// CAPin 填另一个 CA 的指纹 → ErrorIs ErrCAPinMismatch
	// PKIDir 下没有任何文件；该令牌在 store 中 UsedAt 仍为 nil
}
func TestJoinRejectsServerCertFromOtherCA(t *testing.T) {
	// CA 接口返回真 CA，但 TLS 证书由另一个 CA 签发（模拟中间人）
	// Join 返回 x509 校验错误，PKIDir 下没有任何文件
}
func TestLoadConfigDefaultsAndUnknownKey(t *testing.T) {
	// 只写 servers → 三个目录取默认值；多一个 "sever:" 字段 → 报错
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go get go.yaml.in/yaml/v3`，然后 `go test ./internal/agent/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `agent.LoadConfig`、`agent.SaveConfig`、`agent.Join`**

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/agent/... -race`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add go.mod go.sum internal/agent
git commit -m "feat: 新增 agent 加入流程" -m "只在取 CA 证书这一步跳过校验，随后用 CA 指纹固定信任；全部成功后才落盘，失败不留半成品。"
```

---

### Task 9: 控制面组装、会话规则与网关

**Files:**
- Create: `internal/server/server.go`（组装与启动）、`internal/server/bootstrap.go`（主密钥、CA、控制面证书）、`internal/server/registry.go`（会话登记）、`internal/server/gateway.go`（握手与会话生命周期）、`internal/server/control.go`（`ControlService` 实现）
- Test: `internal/server/registry_test.go`、`internal/server/server_test.go`、`internal/server/gateway_test.go`

**Interfaces:**
- Consumes：Task 1～7 全部
- Produces:
  - `server.ErrMasterKeyMissing`（包装 `seal.ErrNoMasterKey`，错误信息含主密钥路径和「请用托管材料恢复主密钥」）
  - `type server.Options struct { DataDir, Listen string; Advertise []string; MasterKeyFile string; Timing wire.Timing; DenySweep time.Duration; CertTTL time.Duration; Version string; Logger *slog.Logger }`；零值字段的默认值：`Timing=wire.DefaultTiming()`、`DenySweep=10s`、`CertTTL=pki.NodeCertTTL`、`Version=version.Version`、`MasterKeyFile=/etc/opsx/master.key`
  - `server.New(ctx, o Options) (*Server, error)`：
    1. 打开 `<DataDir>/opsx.db`；
    2. `seal.LoadOrCreateKey(o.MasterKeyFile, allowCreate = !HasSealedData)`；
    3. 读 secrets `ca.key`（AAD 用名称本身）和 setting `ca_cert_pem`，都没有就 `pki.NewCA` 后写入；
    4. 读 `server.cert`/`server.key`，缺失或 `ServerCertNeedsReissue(cert, Advertise ∪ {"localhost","127.0.0.1"})` 时重签；
    5. setting `advertise` 写入逗号连接的 `Advertise`。
  - `(*Server).Start() error`（开始监听，非阻塞）、`Addr() string`、`Close() error`（关闭所有会话、HTTP 服务、存储）、`CAFingerprint() string`
  - `(*Server).Session(nodeID string) (*Session, bool)`；`type Session struct { NodeID string; RemoteIP string; Agent agentv1.AgentServiceClient; ... }`
  - TLS：`MinVersion=TLS13`，`ClientAuth=tls.VerifyClientCertIfGiven`，`ClientCAs` 只含站点 CA；路由：`enroll.Handler()` 的两个路径 + `wire.WSPath`
  - 会话判定：`type decision int`，`decideAccept`、`decideReplace`、`decideRejectCopy`；`decide(existing *Session, remoteIP string, existingAlive bool) decision`
  - 握手检查顺序及 HTTP 状态码：
    - 没有经过校验的客户端证书 → `401`
    - `NodeFromCert` 失败 → `401`
    - 在拒绝名单或节点不存在 → `403`，正文 `node revoked`
    - `wire.CheckProto(query proto)` 失败 → `400`
    - 已有会话时对旧会话 `Ping`（超时 3 秒）得到 `existingAlive`；`decideRejectCopy` → `MarkSuspectedCopy` + `slog` 告警 + `409`，正文 `certificate in use from another address`
  - 握手通过后：`wire.Accept` → 每个会话一个 `grpc.Server`（注册绑定了 nodeID 的 `ControlService`，`AgentService` 客户端经 `wire.ClientConn`）→ 状态写 `online` 和来源 IP → `wire.Monitor`。会话结束时，若仍是该节点当前会话：收到过 `shutting_down` 写 `stopped`，否则写 `offline`
  - 吊销扫描：每 `DenySweep` 读一次 `DeniedIDs`，关闭命中的会话
  - `ControlService`：
    - `Hello`：记录 agent 版本与 `wire.AgentOutdated(Version, agent_version)`，返回 `node_id`、`server_version`、`outdated`
    - `Heartbeat`：更新 `last_seen`；`ClockSkew = agent_time - 服务器收到时间`；`shutting_down` 为 true 时给会话打标
    - `ReportFacts`：`proto.MarshalOptions{Deterministic: true}` 序列化后 `SaveFacts`
    - `RenewCertificate`：CSR 公钥必须与本次会话的客户端证书公钥相同，否则 `codes.PermissionDenied`；用原节点 ID、角色和 `CertTTL` 签发，`UpdateNodeCert`
    - 其余 RPC 由 `Unimplemented...Server` 返回 `codes.Unimplemented`

- [ ] **Step 1: 写失败测试 `registry_test.go`**

```go
func TestDecideNoExisting(t *testing.T)            { require.Equal(t, decideAccept, decide(nil, "10.0.0.1", false)) }
func TestDecideSameIPReplaces(t *testing.T)        // existing.RemoteIP == "10.0.0.1"，alive true → decideReplace
func TestDecideOtherIPAliveRejects(t *testing.T)   // "10.0.0.2"，alive true → decideRejectCopy
func TestDecideOtherIPDeadReplaces(t *testing.T)   // "10.0.0.2"，alive false → decideReplace
```

- [ ] **Step 2: 写失败测试 `server_test.go`**

```go
func TestServerRefusesWhenMasterKeyMissing(t *testing.T) {
	// New 一次（生成主密钥和 CA）后 Close；删掉主密钥文件；再次 New
	// → ErrorIs ErrMasterKeyMissing；主密钥文件仍不存在
}
func TestServerReusesCAAcrossRestarts(t *testing.T)           // 两次 New 的 CAFingerprint 相同
func TestServerReissuesCertWhenAdvertiseChanges(t *testing.T) // 第二次 New 加一个 Advertise；连接后服务端证书 SAN 含新地址
func TestServerTLSRejectsTLS12(t *testing.T)                  // 客户端 MaxVersion TLS12 握手失败
```

- [ ] **Step 3: 写失败测试 `gateway_test.go`**

测试辅助 `testNode(t, srv)`：用 `enroll.Service` 直接建节点、拿到私钥和证书，构造客户端 `tls.Config`；用 `wire.Dial` 连接，`wire.ClientConn` 调 `ControlService`，并在客户端 yamux 会话上跑一个只实现 `GetFacts` 的 `AgentService`。所有测试用 `Timing{Interval: 50 * time.Millisecond, Misses: 3}`、`DenySweep: 100 * time.Millisecond`。

```go
func TestConnectRequiresClientCert(t *testing.T)       // 不带客户端证书 → HandshakeError 401
func TestConnectRejectsDeniedNode(t *testing.T)        // DeleteNode 后连接 → 403
func TestConnectRejectsMajorProtoMismatch(t *testing.T) // 手工拼 proto=2.0 → 400
func TestHelloMarksOnline(t *testing.T)                // Hello 后 2 秒内 GetNode.Status == "online"，AgentVersion 已记录
func TestAbruptDisconnectMarksOffline(t *testing.T)    // 直接关底层会话 → 2 秒内 "offline"
func TestShuttingDownMarksStopped(t *testing.T)        // Heartbeat{shutting_down:true} 后关闭 → "stopped"
func TestSameIPReconnectReplacesSession(t *testing.T)  // 同一证书第二次连接成功；第一条会话被关闭；Session(nodeID) 指向新会话
func TestRevocationClosesLiveSession(t *testing.T)     // 在线时 DeleteNode → 1 秒内客户端会话关闭
func TestReportFactsStoresAndHistory(t *testing.T)     // 同一 Facts 报两次、改后再报一次 → FactsHistory 2 条
func TestRenewCertificateRejectsDifferentKey(t *testing.T) // 用新私钥的 CSR → codes.PermissionDenied
func TestRenewCertificateUpdatesNode(t *testing.T)     // 同私钥 CSR → 新证书序列号 == GetNode.CertSerial
func TestServerCanCallAgent(t *testing.T)              // srv.Session(id).Agent.GetFacts 拿到测试 agent 返回的 hostname
```

不同来源 IP 的拒绝规则由 `registry_test.go` 覆盖，这里不在回环地址上模拟。

- [ ] **Step 4: 运行测试确认失败**

Run: `go test ./internal/server/...`
Expected: 编译失败

- [ ] **Step 5: 实现 `internal/server`**

- [ ] **Step 6: 运行测试确认通过**

Run: `go test ./internal/server/... -race -count=3`
Expected: PASS，三次都通过（检查时序相关的偶发失败）

- [ ] **Step 7: 提交**

```bash
git add internal/server
git commit -m "feat: 新增控制面网关与 agent 会话管理" -m "握手阶段一次完成证书、吊销、协议版本和单会话检查；同一证书从不同地址同时在线时拒绝新会话并标记疑似复制；主密钥缺失但已有加密数据时拒绝启动。"
```

---

### Task 10: agent 运行：本地策略、连接、上报与续期

**Files:**
- Create: `internal/agent/policy.go`、`internal/agent/policy_linux.go`、`internal/agent/policy_other.go`、`internal/agent/run.go`、`internal/agent/facts/facts.go`、`internal/agent/facts/host_linux.go`、`internal/agent/facts/host_other.go`
- Test: `internal/agent/policy_test.go`、`internal/agent/run_test.go`、`internal/agent/facts/host_linux_test.go`

**Interfaces:**
- Consumes：`wire.*`、`agentv1.*`、`identity.*`、`pki.*`、`Config`/证书文件名（Task 8）；测试里用 `server.New`（Task 9）
- Produces:
  - `type agent.Policy struct`，YAML 字段与 [04-security-model.md](../../specs/04-security-model.md) 第 6 节示例**逐项对应**：`Mode`、`Modules.Allow`、`Terminal`、`AdhocCommand{Enabled, ReadonlyAllowlist}`、`Scripts{Enabled, TrustedPublishers[{Name, Key}]}`、`Paths.Writable`、`Systemd.UnitPrefix`、`MaxConcurrentTasks`
  - `agent.LoadPolicy(path string) (Policy, error)`：
    - 文件不存在时返回默认策略 `mode: monitor`、`terminal: false`、`scripts.enabled: false`、`adhoc_command.enabled: false`、`max_concurrent_tasks: 2`，并记一条警告日志；
    - 未知字段报错；`mode` 只能是 `monitor` 或 `manage`；
    - Linux 下文件权限有任何 group/other 位（`perm & 0o077 != 0`）时报错。
  - `type facts.Collector interface { Collect(ctx context.Context) (*agentv1.Facts, error) }`；`facts.NewHost() Collector`：Linux 用 gopsutil 采 `Facts` 全部字段；`docker_version`/`containerd_version` 执行 `docker version --format {{.Server.Version}}`、`containerd --version`，命令不存在时留空；`selinux` 读 `/sys/fs/selinux/enforce`（`enforcing`/`permissive`/`disabled`）；`firewall` 依次检查 `systemctl is-active firewalld`、`ufw`，得到 `firewalld:active` 这样的值或 `none`。非 Linux 只填 hostname、os、arch
  - `agent.ErrIdentityChanged`
  - `type agent.Options struct { Config Config; Policy Policy; Facts facts.Collector; Identity func() (identity.Features, error); Version string; Timing wire.Timing; FactsInterval time.Duration; RenewCheck time.Duration; Logger *slog.Logger; Rand *rand.Rand }`；默认值 `Identity=identity.Collect`、`Version=version.Version`、`Timing=wire.DefaultTiming()`、`FactsInterval=5m`、`RenewCheck=1h`
  - `agent.Run(ctx, o Options) error`：
    1. `identity.Load(<PKIDir>/identity.json)` 与 `o.Identity()` 比较；`Changed` 为 true 时立即返回包装了 `ErrIdentityChanged` 的错误，信息含变化项和「请在本机重新执行 opsx-agent join」，不发起任何连接；
    2. 循环：按 `Servers` 顺序尝试，全部失败后 `wire.Backoff(attempt)` 等待；`HandshakeError` 403 记录「本机已被吊销，需重新加入」，409 记录「证书正在其他地址使用」，两者都继续按退避重试；
    3. 连上后：在 yamux 会话上 Serve `AgentService`（本计划只实现 `GetFacts`）；`Hello`（带 `PolicySummary`）；立刻 `ReportFacts`；之后每 `Timing.Interval` 调 `Heartbeat`；每 `FactsInterval` 采集一次，序列化结果变化才上报；每 `RenewCheck` 判断 `pki.RenewDue`，到期则续期，原子写 `node.crt` 后替换内存中的证书（`tls.Config.GetClientCertificate` 读当前证书）；`wire.Monitor` 判定断开后重连，成功一次后把 attempt 清零；
    4. ctx 结束：发送 `Heartbeat{shutting_down: true}`（超时 2 秒），关闭会话，返回 `nil`。

- [ ] **Step 1: 写失败测试 `policy_test.go`**

```go
func TestLoadPolicyDefaultsWhenMissing(t *testing.T)    // Mode "monitor"、Terminal false、Scripts.Enabled false、AdhocCommand.Enabled false、MaxConcurrentTasks 2
func TestLoadPolicyParsesSpecExample(t *testing.T)      // 04 第 6 节的 YAML 原文（key 换成测试值）全部字段解析正确
func TestLoadPolicyRejectsUnknownKey(t *testing.T)      // "termnal: true" → 报错
func TestLoadPolicyRejectsBadMode(t *testing.T)         // "mode: admin" → 报错
func TestLoadPolicyRejectsLoosePermissions(t *testing.T) // 非 Linux t.Skip；0644 → 报错，0600 → 成功
```

- [ ] **Step 2: 写失败测试 `run_test.go`**

测试辅助：`server.New` 起控制面（临时目录、`Listen: "127.0.0.1:0"`、短 Timing），`enroll.Service.CreateToken` 拿令牌，`agent.Join` 加入；`Facts` 用返回固定 hostname 的假采集器，`Identity` 用固定 Features。

```go
func TestRunRefusesWhenIdentityChanged(t *testing.T) {
	// 加入后 Identity 改为 machine-id 不同 → Run 返回 ErrorIs ErrIdentityChanged
	// 控制面上该节点始终是 "pending"
}
func TestRunConnectsAndReportsFacts(t *testing.T)   // 3 秒内 "online"；GetFacts 解出的 hostname == "test-host"
func TestRunFailsOverToNextServer(t *testing.T)     // Servers = ["https://127.0.0.1:1", 真实地址] → 能上线
func TestRunReconnectsAfterServerRestart(t *testing.T) // Close 控制面后用同一数据目录和端口重新 New+Start → 5 秒内重新 "online"
func TestRunRenewsCertificate(t *testing.T) {
	// 控制面 CertTTL 6 秒（加入时签的证书也是 6 秒）；RenewCheck 200 毫秒
	// 8 秒内 node.crt 的序列号变化，且等于 GetNode.CertSerial
}
func TestGracefulStopMarksStopped(t *testing.T)    // cancel ctx → Run 返回 nil；节点状态 "stopped"
```

- [ ] **Step 3: 写 Linux 采集测试 `host_linux_test.go`**

```go
//go:build linux

func TestHostCollectorFillsBasics(t *testing.T) {
	f, err := NewHost().Collect(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, f.Hostname)
	require.NotEmpty(t, f.Kernel)
	require.Equal(t, runtime.GOARCH, f.Arch)
	require.Positive(t, f.CpuCores)
	require.Positive(t, f.MemoryBytes)
}
```

- [ ] **Step 4: 运行测试确认失败**

Run: `go get github.com/shirou/gopsutil/v4`，然后 `go test ./internal/agent/...`
Expected: 编译失败

- [ ] **Step 5: 实现 `agent.LoadPolicy`、`facts.NewHost`、`agent.Run`**

- [ ] **Step 6: 运行测试确认通过**

Run: `go test ./internal/agent/... -race -count=3`
Expected: PASS

- [ ] **Step 7: 在 Linux 上跑一遍**

Run: `wsl -- bash -lc "cd /mnt/d/hbt/opsx && go test ./internal/agent/... ./internal/identity/..."`
Expected: PASS（包括只在 Linux 运行的权限和采集测试）。WSL 里没有 Go 1.26 时先安装，或在评审时注明未执行。

- [ ] **Step 8: 提交**

```bash
git add go.mod go.sum internal/agent
git commit -m "feat: 新增 agent 长连、主机信息上报与证书自动续期" -m "启动时先比对身份特征，疑似整机复制时拒绝连接；本地策略缺失时按只采集模式运行，权限过宽时拒绝启动。"
```

---

### Task 11: 命令行与端到端测试

**Files:**
- Create: `internal/cli/server.go`、`internal/cli/agent.go`、`cmd/opsx/main.go`、`cmd/opsx-agent/main.go`
- Test: `test/e2e/e2e_test.go`

**Interfaces:**
- Consumes：`server.New`、`enroll.Service.CreateToken`、`store.ListNodes/DeleteNode`、`agent.Join/Run/LoadConfig/LoadPolicy`
- Produces:
  - `cli.NewServerCommand() *cobra.Command`（`opsx`），子命令：
    - `server --data-dir /var/lib/opsx/server --listen :443 --advertise <host>[,<host>...] --master-key-file /etc/opsx/master.key`；隐藏参数 `--deny-sweep-interval`、`--heartbeat-interval`（测试用）。收到 SIGINT/SIGTERM 时 `Close` 后退出
    - `token create --data-dir ... [--group G] [--ttl 1h]`：输出三行：令牌、CA 指纹、加入命令 `opsx-agent join --server https://<advertise 第一个> --token <令牌> --ca-pin <指纹>`（地址和指纹分别读 setting `advertise`、`ca_cert_pem`，不需要主密钥）
    - `node list --data-dir ... [--json]`：表格列为 ID、主机名、分组、状态、最近在线、agent 版本、标记（`suspected-copy`、`outdated`）
    - `node delete <id> --data-dir ... [--reason TEXT]`
    - `version`
  - `cli.NewAgentCommand() *cobra.Command`（`opsx-agent`），子命令：
    - `join --server URL --token T --ca-pin P [--config /etc/opsx/agent.yaml] [--pki-dir /etc/opsx/pki]`：输出节点 ID 和全部警告
    - `run [--config /etc/opsx/agent.yaml]`：收到 SIGINT/SIGTERM 时取消 ctx，等待 `Run` 返回；`ErrIdentityChanged` 时退出码为 2；隐藏参数 `--heartbeat-interval`（测试用，必须与控制面传同一个值）
    - `version`
  - `cmd/*/main.go` 只调用对应的 `cli.New...Command().Execute()`

- [ ] **Step 1: 写失败测试 `test/e2e/e2e_test.go`**

用 cobra 的 `SetArgs`、`SetOut` 在进程内执行命令；端口用 `net.Listen("tcp","127.0.0.1:0")` 取空闲端口后释放；agent 的 `policy_file` 指向临时目录里不存在的文件（走默认策略）。

```go
func TestEndToEnd(t *testing.T) {
	// 1. goroutine 跑 opsx server --listen 127.0.0.1:<port> --advertise 127.0.0.1 --deny-sweep-interval 200ms --heartbeat-interval 100ms
	// 2. opsx token create → 输出含 "opsx-agent join --server https://127.0.0.1" 和 "--ca-pin sha256:"
	// 3. opsx-agent join（参数从第 2 步输出里解析）→ 输出含节点 ID
	// 4. goroutine 跑 opsx-agent run --heartbeat-interval 100ms
	// 5. 5 秒内 opsx node list --json 中该节点 status == "online"
	// 6. opsx node delete <id> → 2 秒内 node list 为空，agent 日志出现 "已被吊销"
	// 7. 取消 agent 和 server 的 ctx，两个 goroutine 都在 5 秒内返回
}

func TestTokenCreateWithoutRunningServer(t *testing.T) {
	// 先 New+Close 一次初始化数据目录，然后不启动服务直接 token create → 成功
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go get github.com/spf13/cobra`，然后 `go test ./test/e2e/...`
Expected: 编译失败

- [ ] **Step 3: 实现 `internal/cli`、`cmd/opsx`、`cmd/opsx-agent`**

- [ ] **Step 4: 运行全部测试**

Run: `go test ./... -race`
Expected: PASS

- [ ] **Step 5: 交叉编译三种架构**

Run（PowerShell）：

```powershell
$env:CGO_ENABLED='0'; $env:GOOS='linux'
foreach ($arch in 'amd64','arm64','loong64') { $env:GOARCH=$arch; go build -o "bin/linux-$arch/" ./cmd/... }
Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH
```

Expected: `bin/linux-amd64/`、`bin/linux-arm64/`、`bin/linux-loong64/` 下各有 `opsx` 和 `opsx-agent`

- [ ] **Step 6: 依赖许可证检查**

Run: `go list -deps -f '{{with .Module}}{{.Path}}{{end}}' ./cmd/... | Sort-Object -Unique`，逐项核对许可证（只看两个二进制实际链接的模块，`tool` 段的 buf 等生成工具不在其中）
Expected: 只有 Apache-2.0、MIT、BSD、ISC、MPL-2.0（仅 yamux）；发现 GPL、AGPL、LGPL 时停下来报告

- [ ] **Step 7: 提交**

```bash
git add internal/cli cmd test go.mod go.sum
git commit -m "feat: 新增控制面与 agent 命令行并补端到端测试" -m "控制面本机命令行直接读写数据目录，在管理界面上线前即可完成建令牌、看节点和吊销；端到端测试覆盖加入、上线、吊销和优雅退出。"
```
