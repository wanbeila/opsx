// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sshtunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// BootstrapOptions configures one-click remote opsx-agent installation and
// enrollment over SSH.
type BootstrapOptions struct {
	SSHHost            string
	SSHPort            int
	SSHUser            string
	AuthType           string // "password" or "key"
	Password           string
	PrivateKeyPEM      string
	Passphrase         string
	HostKeyFingerprint string
	Jump               *JumpOptions

	ServerURL         string
	Token             string
	CAPin             string
	EnablePortForward bool
	EnableTerminal    bool
	EnableManage      bool

	// BinaryProvider returns a stream for the opsx-agent Linux binary
	// matching arch ("amd64"|"arm64"|"loong64") plus a display label.
	BinaryProvider func(arch string) (io.ReadCloser, string, error)

	// OnEvent optionally receives live step progress events during execution.
	OnEvent func(BootstrapEvent)
}

// BootstrapStep records the outcome of one stage of remote installation.
type BootstrapStep struct {
	Name   string `json:"name"`
	Status string `json:"status,omitempty"` // "running" | "ok" | "error"
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}

// BootstrapEvent is emitted via BootstrapOptions.OnEvent for live UI streaming.
type BootstrapEvent struct {
	Type   string         `json:"type"` // "step"
	Step   *BootstrapStep `json:"step,omitempty"`
	Arch   string         `json:"arch,omitempty"`
	NodeID string         `json:"node_id,omitempty"`
}

// BootstrapResult is returned by BootstrapAgent.
type BootstrapResult struct {
	Arch               string          `json:"arch"`
	NodeID             string          `json:"node_id,omitempty"`
	HostKeyFingerprint string          `json:"host_key_fingerprint"`
	BinarySource       string          `json:"binary_source,omitempty"`
	Steps              []BootstrapStep `json:"steps"`
}

// BootstrapAgent connects to a Linux host over SSH, detects its CPU arch,
// uploads the matching opsx-agent binary with SHA-256 verification, runs
// "install" and "join", and starts the opsx-agent systemd service.
func BootstrapAgent(ctx context.Context, opts BootstrapOptions) (BootstrapResult, error) {
	var res BootstrapResult
	sshHost := strings.TrimSpace(opts.SSHHost)
	if sshHost == "" {
		return res, errors.New("SSH 主机地址不能为空")
	}
	sshPort := opts.SSHPort
	if sshPort == 0 {
		sshPort = defaultSSHPort
	}
	if sshPort < 1 || sshPort > 65535 {
		return res, errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	sshUser := strings.TrimSpace(opts.SSHUser)
	if sshUser == "" {
		return res, errors.New("SSH 用户名不能为空")
	}
	if strings.TrimSpace(opts.ServerURL) == "" {
		return res, errors.New("控制面接入地址（server_url）不能为空")
	}
	if strings.TrimSpace(opts.Token) == "" || strings.TrimSpace(opts.CAPin) == "" {
		return res, errors.New("缺少加入令牌或 CA 指纹")
	}
	if opts.BinaryProvider == nil {
		return res, errors.New("未配置 opsx-agent 二进制来源")
	}

	authMethod, err := buildSSHAuth(opts.AuthType, opts.Password, opts.PrivateKeyPEM, opts.Passphrase)
	if err != nil {
		return res, err
	}

	var observedFP string
	pinnedFP := strings.TrimSpace(opts.HostKeyFingerprint)
	hostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if pinnedFP != "" && !strings.EqualFold(pinnedFP, fp) {
			return fmt.Errorf("SSH 主机密钥指纹不匹配：期望 %s，实际 %s", pinnedFP, fp)
		}
		observedFP = fp
		return nil
	}

	emit := func(ev BootstrapEvent) {
		if opts.OnEvent != nil {
			opts.OnEvent(ev)
		}
	}
	stepStart := func(name, output string) {
		emit(BootstrapEvent{
			Type: "step",
			Step: &BootstrapStep{Name: name, Status: "running", OK: false, Output: output},
		})
	}
	stepDone := func(name string, ok bool, output string) {
		st := "error"
		if ok {
			st = "ok"
		}
		s := BootstrapStep{Name: name, Status: st, OK: ok, Output: output}
		res.Steps = append(res.Steps, s)
		emit(BootstrapEvent{
			Type:   "step",
			Step:   &s,
			Arch:   res.Arch,
			NodeID: res.NodeID,
		})
	}

	var (
		jHost     string
		jPort     int
		jUser     string
		jAuth     ssh.AuthMethod
		jPinnedFP string
	)
	if opts.Jump != nil && strings.TrimSpace(opts.Jump.Host) != "" {
		jHost = strings.TrimSpace(opts.Jump.Host)
		jPort = opts.Jump.Port
		if jPort == 0 {
			jPort = defaultSSHPort
		}
		if jPort < 1 || jPort > 65535 {
			return res, errors.New("跳板机 SSH 端口必须在 1 到 65535 之间")
		}
		jUser = strings.TrimSpace(opts.Jump.User)
		if jUser == "" {
			jUser = sshUser
		}
		jAuthType := strings.TrimSpace(opts.Jump.AuthType)
		if jAuthType == "" {
			jAuthType = opts.AuthType
		}
		jPass := opts.Jump.Password
		jKey := opts.Jump.PrivateKeyPEM
		jPhrase := opts.Jump.Passphrase
		if jPass == "" && strings.TrimSpace(jKey) == "" && jAuthType == opts.AuthType {
			jPass = opts.Password
			jKey = opts.PrivateKeyPEM
			jPhrase = opts.Passphrase
		}
		var jerr error
		jAuth, jerr = buildSSHAuth(jAuthType, jPass, jKey, jPhrase)
		if jerr != nil {
			return res, fmt.Errorf("跳板机认证配置无效: %w", jerr)
		}
		jPinnedFP = strings.TrimSpace(opts.Jump.HostKeyFingerprint)
	}

	addr := net.JoinHostPort(sshHost, strconv.Itoa(sshPort))
	connectMsg := fmt.Sprintf("正在连接 %s@%s…", sshUser, addr)
	if jHost != "" {
		connectMsg = fmt.Sprintf("正在经跳板机 %s@%s:%d 连接 %s@%s…", jUser, jHost, jPort, sshUser, addr)
	}
	stepStart("连接目标主机 SSH", connectMsg)
	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	rawConn, jumpClient, err := dialThroughJump(dialCtx, addr, jHost, jPort, jUser, jAuth, jPinnedFP)
	dialCancel()
	if err != nil {
		stepDone("连接目标主机 SSH", false, err.Error())
		return res, err
	}
	if jumpClient != nil {
		defer jumpClient.Close()
	}
	sshCfg := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: hostKeyCB,
		Timeout:         dialTimeout,
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		stepDone("连接目标主机 SSH", false, err.Error())
		return res, fmt.Errorf("SSH 握手/认证失败: %w", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	res.HostKeyFingerprint = observedFP
	stepDone("连接目标主机 SSH", true, fmt.Sprintf("%s@%s（已认证）", sshUser, addr))

	// Step 1: Detect Linux OS & CPU architecture.
	stepStart("探测系统与架构", "正在执行 uname 探测…")
	unameOut, err := sshExec(ctx, client, "uname -s && uname -m", nil)
	if err != nil {
		stepDone("探测系统与架构", false, unameOut)
		return res, fmt.Errorf("探测远端系统失败: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(unameOut), "\n")
	if len(lines) < 2 {
		stepDone("探测系统与架构", false, unameOut)
		return res, fmt.Errorf("无法解析远端 uname 输出: %q", unameOut)
	}
	osName := strings.TrimSpace(lines[0])
	if !strings.EqualFold(osName, "Linux") {
		stepDone("探测系统与架构", false, unameOut)
		return res, fmt.Errorf("仅支持 Linux 主机，检测到 %s", osName)
	}
	arch, err := mapLinuxArch(strings.TrimSpace(lines[1]))
	if err != nil {
		stepDone("探测系统与架构", false, unameOut)
		return res, err
	}
	res.Arch = arch
	stepDone("探测系统与架构", true, fmt.Sprintf("Linux / %s", arch))

	// Step 2: Open matching opsx-agent binary and stream it over SSH stdin.
	stepStart("上传 opsx-agent 二进制", fmt.Sprintf("正在匹配 linux/%s 二进制…", arch))
	binReader, binSource, err := opts.BinaryProvider(arch)
	if err != nil {
		stepDone("上传 opsx-agent 二进制", false, err.Error())
		return res, err
	}
	defer binReader.Close()
	res.BinarySource = binSource

	var totalSize int64
	if f, ok := binReader.(*os.File); ok {
		if fi, serr := f.Stat(); serr == nil {
			totalSize = fi.Size()
		}
	}

	isRoot := sshUser == "root"
	var tmpRand [6]byte
	_, _ = rand.Read(tmpRand[:])
	stageName := ".opsx-agent.stage-" + hex.EncodeToString(tmpRand[:])
	// Stage directly inside /opt/opsx/bin (for root) or $HOME (for non-root)
	// without executing from /tmp, which avoids false positives on HIDS/EDR
	// rules that flag ELF execution from temporary directories.
	stagePath := "/opt/opsx/bin/" + stageName
	uploadPrefix := "mkdir -p /opt/opsx/bin && "
	if !isRoot {
		stagePath = "./" + stageName
		uploadPrefix = ""
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = sshExec(cleanCtx, client, "rm -f "+shellQuote(stagePath), nil)
	}()

	hasher := sha256.New()
	var uploadBody io.Reader = io.TeeReader(binReader, hasher)
	if opts.OnEvent != nil {
		uploadBody = &progressReader{
			r:     uploadBody,
			total: totalSize,
			onUpdate: func(sent, total int64) {
				if total > 0 {
					pct := int(sent * 100 / total)
					stepStart("上传 opsx-agent 二进制", fmt.Sprintf("来源：%s · 已上传 %.1f / %.1f MB（%d%%）",
						binSource, float64(sent)/(1024*1024), float64(total)/(1024*1024), pct))
				} else {
					stepStart("上传 opsx-agent 二进制", fmt.Sprintf("来源：%s · 已上传 %.1f MB…",
						binSource, float64(sent)/(1024*1024)))
				}
			},
		}
	}
	uploadCmd := fmt.Sprintf("%scat > %s && chmod 600 %s && (sha256sum %s 2>/dev/null || shasum -a 256 %s)",
		uploadPrefix, shellQuote(stagePath), shellQuote(stagePath), shellQuote(stagePath), shellQuote(stagePath))
	uploadOut, err := sshExec(ctx, client, uploadCmd, uploadBody)
	if err != nil {
		stepDone("上传 opsx-agent 二进制", false, uploadOut)
		return res, fmt.Errorf("上传 opsx-agent 失败: %w", err)
	}
	wantSHA := hex.EncodeToString(hasher.Sum(nil))
	gotFields := strings.Fields(strings.TrimSpace(uploadOut))
	if len(gotFields) == 0 || !strings.EqualFold(gotFields[0], wantSHA) {
		stepDone("上传 opsx-agent 二进制", false, uploadOut)
		return res, fmt.Errorf("远端二进制 SHA-256 校验失败（期望 %s，实际 %q）", wantSHA, uploadOut)
	}
	stepDone("上传 opsx-agent 二进制", true, fmt.Sprintf("来源：%s（sha256: %s…）", binSource, wantSHA[:12]))

	runPriv := func(innerCmd string) (string, error) {
		if isRoot {
			return sshExec(ctx, client, innerCmd, nil)
		}
		// Prefer passwordless sudo first; fall back to stdin sudo -S when password is supplied.
		out, err := sshExec(ctx, client, "sudo -n sh -c "+shellQuote(innerCmd), nil)
		if err == nil || opts.Password == "" {
			return out, err
		}
		return sshExec(ctx, client, "sudo -S -p '' sh -c "+shellQuote(innerCmd), strings.NewReader(opts.Password+"\n"))
	}

	// Step 3: stop any running opsx-agent, move staged binary atomically into
	// /opt/opsx/bin/opsx-agent, and execute install from its canonical path.
	stepStart("安装 systemd 服务", "正在停止旧服务并写入 /opt/opsx/bin/opsx-agent 与 systemd 单元…")
	installCmd := fmt.Sprintf(
		"(systemctl stop opsx-agent 2>/dev/null || true) && mkdir -p /opt/opsx/bin && mv -f %s /opt/opsx/bin/opsx-agent && chmod 755 /opt/opsx/bin/opsx-agent && /opt/opsx/bin/opsx-agent install",
		shellQuote(stagePath),
	)
	installOut, err := runPriv(installCmd)
	if err != nil {
		stepDone("安装 systemd 服务", false, installOut)
		return res, fmt.Errorf("执行 opsx-agent install 失败: %w", err)
	}
	stepDone("安装 systemd 服务", true, strings.TrimSpace(installOut))

	// Step 4: opsx-agent join (redact token from any returned output).
	stepStart("加入控制面", fmt.Sprintf("正在向 %s 申请节点 mTLS 证书…", opts.ServerURL))
	joinParts := []string{
		"/opt/opsx/bin/opsx-agent", "join",
		"--server", shellQuote(opts.ServerURL),
		"--token", shellQuote(opts.Token),
		"--ca-pin", shellQuote(opts.CAPin),
	}
	if opts.EnablePortForward {
		joinParts = append(joinParts, "--enable-port-forward")
	}
	if opts.EnableTerminal {
		joinParts = append(joinParts, "--enable-terminal")
	}
	if opts.EnableManage {
		joinParts = append(joinParts, "--enable-manage")
	}
	joinOut, err := runPriv(strings.Join(joinParts, " "))
	safeJoinOut := strings.ReplaceAll(strings.TrimSpace(joinOut), opts.Token, "***")
	if err != nil {
		stepDone("加入控制面", false, safeJoinOut)
		return res, fmt.Errorf("执行 opsx-agent join 失败: %w", err)
	}
	res.NodeID = parseJoinedNodeID(safeJoinOut)
	stepDone("加入控制面", true, safeJoinOut)

	// Step 5: Start / restart opsx-agent service.
	stepStart("启动 opsx-agent 服务", "正在执行 systemctl daemon-reload / enable / restart…")
	startOut, err := runPriv("systemctl daemon-reload && systemctl enable opsx-agent && systemctl restart opsx-agent && systemctl is-active opsx-agent")
	if err != nil {
		stepDone("启动 opsx-agent 服务", false, strings.TrimSpace(startOut))
		return res, fmt.Errorf("启动 opsx-agent 服务失败: %w", err)
	}
	stepDone("启动 opsx-agent 服务", true, strings.TrimSpace(startOut))

	return res, nil
}

// ResolveAgentBinary searches standard locations for a pre-built Linux
// opsx-agent binary matching arch ("amd64", "arm64", "loong64").
func ResolveAgentBinary(dataDir, arch string) (string, error) {
	candidates := make([]string, 0, 8)
	addDir := func(dir string) {
		if strings.TrimSpace(dir) == "" {
			return
		}
		candidates = append(candidates,
			filepath.Join(dir, fmt.Sprintf("opsx-agent-linux-%s", arch)),
			filepath.Join(dir, fmt.Sprintf("linux-%s", arch), "opsx-agent"),
		)
	}
	if envDir := strings.TrimSpace(os.Getenv("OPSX_AGENT_BIN_DIR")); envDir != "" {
		addDir(envDir)
	}
	if strings.TrimSpace(dataDir) != "" {
		addDir(filepath.Join(dataDir, "agent-binaries"))
	}
	if exe, err := os.Executable(); err == nil {
		addDir(filepath.Dir(exe))
	}
	addDir("bin")

	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() && info.Size() > 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("未找到适用于 linux/%s 的 opsx-agent 二进制（请放到 %s/agent-binaries/opsx-agent-linux-%s 或 bin/ 目录，或在弹窗中选择已上传的制品）", arch, dataDir, arch)
}

func buildSSHAuth(authType, password, privateKeyPEM, passphrase string) (ssh.AuthMethod, error) {
	at := strings.ToLower(strings.TrimSpace(authType))
	if at == "" {
		if strings.TrimSpace(privateKeyPEM) != "" {
			at = "key"
		} else {
			at = "password"
		}
	}
	switch at {
	case "password":
		if password == "" {
			return nil, errors.New("请输入 SSH 密码")
		}
		return ssh.Password(password), nil
	case "key":
		keyPEM := strings.TrimSpace(privateKeyPEM)
		if keyPEM == "" {
			return nil, errors.New("请输入 SSH 私钥（PEM）")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(keyPEM), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(keyPEM))
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		return ssh.PublicKeys(signer), nil
	default:
		return nil, fmt.Errorf("不支持的认证方式 %q（仅支持 password 或 key）", at)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type progressReader struct {
	r        io.Reader
	total    int64
	sent     int64
	lastSent int64
	lastTime time.Time
	onUpdate func(sent, total int64)
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.sent += int64(n)
		now := time.Now()
		if p.lastTime.IsZero() || p.sent-p.lastSent >= 1<<20 || now.Sub(p.lastTime) >= 500*time.Millisecond || (p.total > 0 && p.sent >= p.total) {
			p.lastSent = p.sent
			p.lastTime = now
			if p.onUpdate != nil {
				p.onUpdate(p.sent, p.total)
			}
		}
	}
	return n, err
}

func sshExec(ctx context.Context, client *ssh.Client, command string, stdin io.Reader) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	var buf lockedBuffer
	sess.Stdout = &buf
	sess.Stderr = &buf
	if stdin != nil {
		sess.Stdin = stdin
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return buf.String(), ctx.Err()
	case err := <-done:
		return buf.String(), err
	}
}

func mapLinuxArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	case "loongarch64", "loong64":
		return "loong64", nil
	default:
		return "", fmt.Errorf("不支持的远端 CPU 架构: %s", raw)
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func parseJoinedNodeID(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "节点 ID:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "节点 ID:"))
		}
	}
	return ""
}
