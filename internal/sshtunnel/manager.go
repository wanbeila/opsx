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

// Package sshtunnel manages outbound SSH reverse TCP tunnels from a local
// control plane to remote cloud servers (such as Tencent Cloud hosts).
// Each tunnel binds 127.0.0.1:<remote_port> on the remote host and forwards
// connections back to the local control plane's HTTPS port, allowing
// opsx-agent on the remote host to connect to https://127.0.0.1:<remote_port>
// without any public IP on the local machine or third-party proxy.
package sshtunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrNotFound is returned when stopping a tunnel id that does not exist.
var ErrNotFound = errors.New("ssh tunnel not found")

const (
	defaultSSHPort        = 22
	defaultRemoteBindPort = 18443
	dialTimeout           = 12 * time.Second
	keepaliveInterval     = 20 * time.Second
	minReconnectDelay     = 2 * time.Second
	maxReconnectDelay     = 30 * time.Second
)

// StartOptions configures a new SSH reverse tunnel.
type StartOptions struct {
	Name               string
	SSHHost            string
	SSHPort            int
	SSHUser            string
	AuthType           string // "password" or "key"
	Password           string
	PrivateKeyPEM      string
	Passphrase         string
	HostKeyFingerprint string // optional SHA256:... pin; empty uses TOFU and locks for reconnects
	RemoteBindPort     int    // port bound on remote 127.0.0.1 (default 18443)
	LocalTargetAddr    string // optional override; defaults to manager's local target callback
	CreatedBy          string
}

// TunnelView is the safe JSON snapshot of one reverse tunnel. Credentials
// are never included.
type TunnelView struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	SSHHost            string `json:"ssh_host"`
	SSHPort            int    `json:"ssh_port"`
	SSHUser            string `json:"ssh_user"`
	AuthType           string `json:"auth_type"`
	RemoteBindAddr     string `json:"remote_bind_addr"`
	RemoteServerURL    string `json:"remote_server_url"`
	LocalTargetAddr    string `json:"local_target_addr"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
	Status             string `json:"status"` // connected|reconnecting|stopped
	Reconnects         int64  `json:"reconnects"`
	ActiveConns        int64  `json:"active_conns"`
	TotalConns         int64  `json:"total_conns"`
	BytesIn            int64  `json:"bytes_in"`
	BytesOut           int64  `json:"bytes_out"`
	LastError          string `json:"last_error,omitempty"`
	CreatedBy          string `json:"created_by"`
	CreatedAt          string `json:"created_at"`
}

type tunnel struct {
	id              string
	name            string
	sshHost         string
	sshPort         int
	sshUser         string
	authType        string
	remoteBindPort  int
	localTargetAddr string
	createdBy       string
	createdAt       time.Time
	authMethod      ssh.AuthMethod

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	activeConns atomic.Int64
	totalConns  atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
	reconnects  atomic.Int64

	mu                 sync.Mutex
	status             string
	remoteBindAddr     string
	hostKeyFingerprint string
	pinnedFingerprint  string
	lastError          string
	activeClient       *ssh.Client
	activeListener     net.Listener
}

func (t *tunnel) snapshot() TunnelView {
	t.mu.Lock()
	status := t.status
	remoteAddr := t.remoteBindAddr
	fp := t.hostKeyFingerprint
	lastErr := t.lastError
	t.mu.Unlock()

	if remoteAddr == "" {
		remoteAddr = fmt.Sprintf("127.0.0.1:%d", t.remoteBindPort)
	}
	return TunnelView{
		ID:                 t.id,
		Name:               t.name,
		SSHHost:            t.sshHost,
		SSHPort:            t.sshPort,
		SSHUser:            t.sshUser,
		AuthType:           t.authType,
		RemoteBindAddr:     remoteAddr,
		RemoteServerURL:    "https://" + remoteAddr,
		LocalTargetAddr:    t.localTargetAddr,
		HostKeyFingerprint: fp,
		Status:             status,
		Reconnects:         t.reconnects.Load(),
		ActiveConns:        t.activeConns.Load(),
		TotalConns:         t.totalConns.Load(),
		BytesIn:            t.bytesIn.Load(),
		BytesOut:           t.bytesOut.Load(),
		LastError:          lastErr,
		CreatedBy:          t.createdBy,
		CreatedAt:          t.createdAt.UTC().Format(time.RFC3339),
	}
}

func (t *tunnel) setStatus(status, errMsg string) {
	t.mu.Lock()
	t.status = status
	t.lastError = errMsg
	t.mu.Unlock()
}

func (t *tunnel) setActive(client *ssh.Client, ln net.Listener, remoteAddr string) {
	t.mu.Lock()
	t.activeClient = client
	t.activeListener = ln
	if remoteAddr != "" {
		t.remoteBindAddr = remoteAddr
	}
	t.status = "connected"
	t.lastError = ""
	t.mu.Unlock()
}

func (t *tunnel) closeActive() {
	t.mu.Lock()
	ln := t.activeListener
	client := t.activeClient
	t.activeListener = nil
	t.activeClient = nil
	t.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if client != nil {
		_ = client.Close()
	}
}

func (t *tunnel) hostKeyCallback() ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.pinnedFingerprint != "" {
			if !strings.EqualFold(t.pinnedFingerprint, fp) {
				return fmt.Errorf("SSH 主机密钥指纹不匹配：期望 %s，实际 %s", t.pinnedFingerprint, fp)
			}
		} else {
			// TOFU on initial connect, then lock to prevent MITM on reconnect.
			t.pinnedFingerprint = fp
		}
		t.hostKeyFingerprint = fp
		return nil
	}
}

// Manager owns active SSH reverse tunnels.
type Manager struct {
	localTarget func() string
	mu          sync.Mutex
	tunnels     map[string]*tunnel
}

// NewManager creates a tunnel manager. localTarget returns the local
// control-plane host:port (for example "127.0.0.1:8443") that remote
// agents should be forwarded to.
func NewManager(localTarget func() string) *Manager {
	return &Manager{
		localTarget: localTarget,
		tunnels:     make(map[string]*tunnel),
	}
}

// Start validates opts, establishes the initial SSH connection and remote
// reverse listener synchronously so errors surface immediately, and starts
// background forwarding with keepalive and automatic reconnection.
func (m *Manager) Start(ctx context.Context, opts StartOptions) (TunnelView, error) {
	sshHost := strings.TrimSpace(opts.SSHHost)
	if sshHost == "" {
		return TunnelView{}, errors.New("SSH 主机地址不能为空")
	}
	sshPort := opts.SSHPort
	if sshPort == 0 {
		sshPort = defaultSSHPort
	}
	if sshPort < 1 || sshPort > 65535 {
		return TunnelView{}, errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	sshUser := strings.TrimSpace(opts.SSHUser)
	if sshUser == "" {
		return TunnelView{}, errors.New("SSH 用户名不能为空")
	}
	remotePort := opts.RemoteBindPort
	if remotePort == 0 {
		remotePort = defaultRemoteBindPort
	}
	if remotePort < 1 || remotePort > 65535 {
		return TunnelView{}, errors.New("远端映射端口必须在 1 到 65535 之间")
	}

	localTarget := strings.TrimSpace(opts.LocalTargetAddr)
	if localTarget == "" && m.localTarget != nil {
		localTarget = strings.TrimSpace(m.localTarget())
	}
	if localTarget == "" {
		return TunnelView{}, errors.New("无法确定本机控制面监听地址")
	}

	authType := strings.ToLower(strings.TrimSpace(opts.AuthType))
	if authType == "" {
		if strings.TrimSpace(opts.PrivateKeyPEM) != "" {
			authType = "key"
		} else {
			authType = "password"
		}
	}
	var authMethod ssh.AuthMethod
	switch authType {
	case "password":
		if opts.Password == "" {
			return TunnelView{}, errors.New("请输入 SSH 密码")
		}
		authMethod = ssh.Password(opts.Password)
	case "key":
		keyPEM := strings.TrimSpace(opts.PrivateKeyPEM)
		if keyPEM == "" {
			return TunnelView{}, errors.New("请输入 SSH 私钥（PEM）")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if opts.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(keyPEM), []byte(opts.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(keyPEM))
		}
		if err != nil {
			return TunnelView{}, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		authMethod = ssh.PublicKeys(signer)
	default:
		return TunnelView{}, fmt.Errorf("不支持的认证方式 %q（仅支持 password 或 key）", authType)
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = fmt.Sprintf("%s@%s", sshUser, sshHost)
	}

	var idRaw [8]byte
	if _, err := rand.Read(idRaw[:]); err != nil {
		return TunnelView{}, err
	}
	id := "ssh-" + hex.EncodeToString(idRaw[:])

	tCtx, cancel := context.WithCancel(context.Background())
	t := &tunnel{
		id:                id,
		name:              name,
		sshHost:           sshHost,
		sshPort:           sshPort,
		sshUser:           sshUser,
		authType:          authType,
		remoteBindPort:    remotePort,
		localTargetAddr:   localTarget,
		createdBy:         opts.CreatedBy,
		createdAt:         time.Now(),
		authMethod:        authMethod,
		pinnedFingerprint: strings.TrimSpace(opts.HostKeyFingerprint),
		ctx:               tCtx,
		cancel:            cancel,
		done:              make(chan struct{}),
		status:            "connecting",
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	defer dialCancel()

	client, ln, err := t.connectAndListen(dialCtx)
	if err != nil {
		cancel()
		return TunnelView{}, err
	}
	t.setActive(client, ln, ln.Addr().String())

	m.mu.Lock()
	m.tunnels[id] = t
	m.mu.Unlock()

	go m.supervise(t, client, ln)
	return t.snapshot(), nil
}

// List returns snapshots of all active tunnels, newest first.
func (m *Manager) List() []TunnelView {
	m.mu.Lock()
	out := make([]TunnelView, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		out = append(out, t.snapshot())
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// Stop terminates a tunnel and waits briefly for cleanup.
func (m *Manager) Stop(id string) error {
	m.mu.Lock()
	t, ok := m.tunnels[id]
	if ok {
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	t.setStatus("stopped", "")
	t.cancel()
	t.closeActive()
	select {
	case <-t.done:
	case <-time.After(3 * time.Second):
	}
	return nil
}

// Close shuts down every active SSH reverse tunnel.
func (m *Manager) Close() {
	m.mu.Lock()
	all := make([]*tunnel, 0, len(m.tunnels))
	for id, t := range m.tunnels {
		all = append(all, t)
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	for _, t := range all {
		t.setStatus("stopped", "")
		t.cancel()
		t.closeActive()
	}
	for _, t := range all {
		select {
		case <-t.done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (t *tunnel) connectAndListen(ctx context.Context) (*ssh.Client, net.Listener, error) {
	addr := net.JoinHostPort(t.sshHost, strconv.Itoa(t.sshPort))
	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("连接 SSH %s 失败: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	sshCfg := &ssh.ClientConfig{
		User:            t.sshUser,
		Auth:            []ssh.AuthMethod{t.authMethod},
		HostKeyCallback: t.hostKeyCallback(),
		Timeout:         dialTimeout,
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("SSH 握手/认证失败: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	client := ssh.NewClient(cc, chans, reqs)
	remoteBind := fmt.Sprintf("127.0.0.1:%d", t.remoteBindPort)
	ln, err := client.Listen("tcp", remoteBind)
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("远端反向监听 %s 失败（可能端口已占用或 sshd 未开启 AllowTcpForwarding）: %w", remoteBind, err)
	}
	return client, ln, nil
}

func (m *Manager) supervise(t *tunnel, initialClient *ssh.Client, initialLn net.Listener) {
	defer close(t.done)

	client := initialClient
	ln := initialLn
	backoff := minReconnectDelay

	for {
		serveErr := m.serveSession(t, client, ln)
		t.closeActive()
		if t.ctx.Err() != nil {
			t.setStatus("stopped", "")
			return
		}
		errText := "SSH 连接已断开，正在重连"
		if serveErr != nil {
			errText = serveErr.Error()
		}
		t.setStatus("reconnecting", errText)

		for {
			select {
			case <-t.ctx.Done():
				t.setStatus("stopped", "")
				return
			case <-time.After(backoff):
			}
			dialCtx, dialCancel := context.WithTimeout(t.ctx, dialTimeout)
			nextClient, nextLn, err := t.connectAndListen(dialCtx)
			dialCancel()
			if err != nil {
				t.setStatus("reconnecting", err.Error())
				backoff *= 2
				if backoff > maxReconnectDelay {
					backoff = maxReconnectDelay
				}
				continue
			}
			t.reconnects.Add(1)
			t.setActive(nextClient, nextLn, nextLn.Addr().String())
			client = nextClient
			ln = nextLn
			backoff = minReconnectDelay
			break
		}
	}
}

func (m *Manager) serveSession(t *tunnel, client *ssh.Client, ln net.Listener) error {
	sessCtx, sessCancel := context.WithCancel(t.ctx)
	defer sessCancel()

	// Periodic keepalive detects dead NAT/firewall paths quickly.
	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				done := make(chan error, 1)
				go func() {
					_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
					done <- err
				}()
				select {
				case err := <-done:
					if err != nil {
						_ = client.Close()
						return
					}
				case <-time.After(10 * time.Second):
					_ = client.Close()
					return
				case <-sessCtx.Done():
					return
				}
			}
		}
	}()

	for {
		remoteConn, err := ln.Accept()
		if err != nil {
			return err
		}
		go m.proxyConn(sessCtx, t, remoteConn)
	}
}

func (m *Manager) proxyConn(ctx context.Context, t *tunnel, remoteConn net.Conn) {
	defer remoteConn.Close()
	t.activeConns.Add(1)
	t.totalConns.Add(1)
	defer t.activeConns.Add(-1)

	d := net.Dialer{Timeout: 5 * time.Second}
	localConn, err := d.DialContext(ctx, "tcp", t.localTargetAddr)
	if err != nil {
		t.mu.Lock()
		t.lastError = fmt.Sprintf("转发到本机控制面 %s 失败: %v", t.localTargetAddr, err)
		t.mu.Unlock()
		return
	}
	defer localConn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = remoteConn.Close()
			_ = localConn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(localConn, remoteConn)
		if n > 0 {
			t.bytesIn.Add(n)
		}
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	n, _ := io.Copy(remoteConn, localConn)
	if n > 0 {
		t.bytesOut.Add(n)
	}
	_ = remoteConn.Close()
	wg.Wait()
}
