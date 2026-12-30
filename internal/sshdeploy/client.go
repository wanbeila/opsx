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

// Package sshdeploy provides an agentless SSH client, remote preflight prober,
// hash-idempotent file uploader, and Docker Compose deployment executor using
// only golang.org/x/crypto/ssh.
package sshdeploy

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
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHPort     = 22
	defaultDialTimeout = 15 * time.Second
)

// JumpParams configures an optional SSH Bastion / Jump Host (ProxyJump).
type JumpParams struct {
	Host          string
	Port          int
	User          string
	AuthType      string // "password" or "key"
	Password      string
	PrivateKeyPEM string
	Passphrase    string
	HostKeyFP     string
}

// ConnParams configures an SSH connection to a remote Linux host.
type ConnParams struct {
	Host          string
	Port          int
	User          string
	AuthType      string // "password" or "key"
	Password      string
	PrivateKeyPEM string
	Passphrase    string
	HostKeyFP     string
	Jump          *JumpParams
}

// Client wraps an authenticated ssh.Client with privilege elevation and
// secret-safe execution helpers.
type Client struct {
	postgresDB, postgresDataDir string
	mysqlImage                  string
	ssh                         *ssh.Client
	jumpClient                  *ssh.Client
	jumpHostKeyFP               string
	user                        string
	password                    string // retained solely for sudo -S fallback; never logged or returned
}

// JumpHostKeyFP returns the SHA-256 fingerprint observed for the jump host
// during Dial (empty when no jump host was used).
func (c *Client) JumpHostKeyFP() string {
	if c == nil {
		return ""
	}
	return c.jumpHostKeyFP
}

// Dial connects and authenticates to the remote SSH host (optionally tunneling
// through a Bastion / Jump Host when p.Jump is configured), honoring ctx and a
// bounded handshake deadline. It returns the live client, the observed SHA-256
// host key fingerprint of the target host (for TOFU pinning), and any error.
func Dial(ctx context.Context, p ConnParams) (*Client, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host := strings.TrimSpace(p.Host)
	if host == "" {
		return nil, "", errors.New("sshdeploy: host is required")
	}
	port := p.Port
	if port == 0 {
		port = defaultSSHPort
	}
	if port < 1 || port > 65535 {
		return nil, "", fmt.Errorf("sshdeploy: invalid port %d", port)
	}
	user := strings.TrimSpace(p.User)
	if user == "" {
		return nil, "", errors.New("sshdeploy: user is required")
	}

	secrets := []string{p.Password, p.PrivateKeyPEM, p.Passphrase}
	if p.Jump != nil {
		secrets = append(secrets, p.Jump.Password, p.Jump.PrivateKeyPEM, p.Jump.Passphrase)
	}
	authMethod, err := buildSSHAuth(p.AuthType, p.Password, p.PrivateKeyPEM, p.Passphrase)
	if err != nil {
		return nil, "", redactError(err, secrets...)
	}

	deadline := time.Now().Add(defaultDialTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))

	var (
		rawConn        net.Conn
		jumpClient     *ssh.Client
		jumpObservedFP string
	)
	if p.Jump != nil && strings.TrimSpace(p.Jump.Host) != "" {
		jHost := strings.TrimSpace(p.Jump.Host)
		jPort := p.Jump.Port
		if jPort == 0 {
			jPort = defaultSSHPort
		}
		if jPort < 1 || jPort > 65535 {
			return nil, "", fmt.Errorf("sshdeploy: invalid jump port %d", jPort)
		}
		jUser := strings.TrimSpace(p.Jump.User)
		if jUser == "" {
			jUser = user
		}
		jAuthType := strings.TrimSpace(p.Jump.AuthType)
		if jAuthType == "" {
			jAuthType = p.AuthType
		}
		jPass := p.Jump.Password
		jKey := p.Jump.PrivateKeyPEM
		jPhrase := p.Jump.Passphrase
		if jPass == "" && strings.TrimSpace(jKey) == "" && jAuthType == p.AuthType {
			jPass = p.Password
			jKey = p.PrivateKeyPEM
			jPhrase = p.Passphrase
		}
		jAuth, jerr := buildSSHAuth(jAuthType, jPass, jKey, jPhrase)
		if jerr != nil {
			return nil, "", redactError(fmt.Errorf("sshdeploy: jump auth: %w", jerr), secrets...)
		}
		jPinned := strings.TrimSpace(p.Jump.HostKeyFP)
		jHostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if jPinned != "" && !strings.EqualFold(jPinned, fp) {
				return fmt.Errorf("sshdeploy: jump host key fingerprint mismatch: expected %s, got %s", jPinned, fp)
			}
			jumpObservedFP = fp
			return nil
		}
		jAddr := net.JoinHostPort(jHost, strconv.Itoa(jPort))
		jDialer := net.Dialer{Timeout: defaultDialTimeout}
		jRaw, derr := jDialer.DialContext(ctx, "tcp", jAddr)
		if derr != nil {
			return nil, "", redactError(fmt.Errorf("sshdeploy: dial jump host %s: %w", jAddr, derr), secrets...)
		}
		_ = jRaw.SetDeadline(deadline)
		jStop := context.AfterFunc(ctx, func() { _ = jRaw.SetDeadline(time.Now()) })
		jCC, jChans, jReqs, herr := ssh.NewClientConn(jRaw, jAddr, &ssh.ClientConfig{
			User:            jUser,
			Auth:            []ssh.AuthMethod{jAuth},
			HostKeyCallback: jHostKeyCB,
			Timeout:         defaultDialTimeout,
		})
		if !jStop() && herr == nil && ctx.Err() != nil {
			_ = jCC.Close()
			return nil, "", ctx.Err()
		}
		if herr != nil {
			_ = jRaw.Close()
			return nil, "", redactError(fmt.Errorf("sshdeploy: jump ssh handshake/auth %s: %w", jAddr, herr), secrets...)
		}
		_ = jRaw.SetDeadline(time.Time{})
		jumpClient = ssh.NewClient(jCC, jChans, jReqs)

		// Bound jumpClient.Dial with deadline/context because ssh.Client.Dial
		// has no DialContext and jRaw's deadline was just cleared.
		dialCtx, dialCancel := context.WithDeadline(ctx, deadline)
		type jumpDialRes struct {
			conn net.Conn
			err  error
		}
		dialCh := make(chan jumpDialRes, 1)
		go func() {
			c, err := jumpClient.Dial("tcp", addr)
			dialCh <- jumpDialRes{conn: c, err: err}
		}()
		var tunConn net.Conn
		select {
		case res := <-dialCh:
			dialCancel()
			if res.err != nil {
				_ = jumpClient.Close()
				return nil, "", redactError(fmt.Errorf("sshdeploy: jump dial target %s via %s: %w", addr, jAddr, res.err), secrets...)
			}
			tunConn = res.conn
		case <-dialCtx.Done():
			dialCancel()
			_ = jumpClient.Close()
			return nil, "", redactError(fmt.Errorf("sshdeploy: jump dial target %s via %s timed out: %w", addr, jAddr, dialCtx.Err()), secrets...)
		}
		rawConn = tunConn
	} else {
		dialer := net.Dialer{Timeout: defaultDialTimeout}
		var derr error
		rawConn, derr = dialer.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return nil, "", redactError(fmt.Errorf("sshdeploy: dial %s: %w", addr, derr), secrets...)
		}
	}

	var observedFP string
	pinnedFP := strings.TrimSpace(p.HostKeyFP)
	hostKeyCB := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if pinnedFP != "" && !strings.EqualFold(pinnedFP, fp) {
			return fmt.Errorf("sshdeploy: host key fingerprint mismatch: expected %s, got %s", pinnedFP, fp)
		}
		observedFP = fp
		return nil
	}

	// Bound the SSH handshake & auth so a stalling peer respects ctx/timeout
	// (including tunneled ssh.Channel connections where SetDeadline is a no-op).
	_ = rawConn.SetDeadline(deadline)
	hsCtx, hsCancel := context.WithDeadline(ctx, deadline)
	stopCancel := context.AfterFunc(hsCtx, func() {
		_ = rawConn.SetDeadline(time.Now())
		if jumpClient != nil {
			_ = rawConn.Close()
		}
	})

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: hostKeyCB,
		Timeout:         defaultDialTimeout,
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	stopped := stopCancel()
	hsCancel()
	if !stopped && err == nil && hsCtx.Err() != nil {
		_ = cc.Close()
		if jumpClient != nil {
			_ = jumpClient.Close()
		}
		return nil, "", hsCtx.Err()
	}
	if err != nil {
		_ = rawConn.Close()
		if jumpClient != nil {
			_ = jumpClient.Close()
		}
		return nil, "", redactError(fmt.Errorf("sshdeploy: ssh handshake/auth %s: %w", addr, err), secrets...)
	}
	// Clear the handshake deadline so subsequent sessions and uploads are not
	// prematurely closed by the initial connect timeout.
	_ = rawConn.SetDeadline(time.Time{})

	return &Client{
		ssh:           ssh.NewClient(cc, chans, reqs),
		jumpClient:    jumpClient,
		jumpHostKeyFP: jumpObservedFP,
		user:          user,
		password:      p.Password,
	}, observedFP, nil
}

// Close closes the underlying SSH connection (and jump host connection if present).
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	var firstErr error
	if c.ssh != nil {
		firstErr = c.ssh.Close()
	}
	if c.jumpClient != nil {
		if err := c.jumpClient.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Exec runs cmd in a fresh SSH session with optional stdin and returns combined
// stdout+stderr output.
func (c *Client) Exec(ctx context.Context, cmd string, stdin io.Reader) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	sess, err := c.ssh.NewSession()
	if err != nil {
		return "", redactError(err, c.password)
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
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return redactText(buf.String(), c.password), ctx.Err()
	case err := <-done:
		return redactText(buf.String(), c.password), redactError(err, c.password)
	}
}

// execSplit runs cmd in a fresh SSH session with optional stdin and returns
// stdout and stderr separately so structured JSON callers are unaffected by
// stderr warnings.
func (c *Client) execSplit(ctx context.Context, cmd string, stdin io.Reader) (stdout, stderr string, err error) {
	if c == nil || c.ssh == nil {
		return "", "", errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}

	sess, err := c.ssh.NewSession()
	if err != nil {
		return "", "", redactError(err, c.password)
	}
	defer sess.Close()

	var outBuf, errBuf lockedBuffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	if stdin != nil {
		sess.Stdin = stdin
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return redactText(outBuf.String(), c.password), redactText(errBuf.String(), c.password), ctx.Err()
	case err := <-done:
		return redactText(outBuf.String(), c.password), redactText(errBuf.String(), c.password), redactError(err, c.password)
	}
}

// RunPriv runs innerCmd directly when connected as root, or via `sudo -n` when
// passwordless sudo is available, falling back to `sudo -k -S` with password
// stdin only when password elevation is required. A failing innerCmd is never
// re-executed.
func (c *Client) RunPriv(ctx context.Context, innerCmd string) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	if c.user == "root" {
		return c.Exec(ctx, innerCmd, nil)
	}
	if _, err := c.Exec(ctx, "sudo -n true", nil); err == nil {
		return c.Exec(ctx, "sudo -n sh -c "+shellQuote(innerCmd), nil)
	} else if c.password == "" {
		return "", redactError(fmt.Errorf("sshdeploy: passwordless sudo failed and no password supplied: %w", err), c.password)
	}
	return c.Exec(ctx, "sudo -k -S -p '' sh -c "+shellQuote(innerCmd), strings.NewReader(c.password+"\n"))
}

// runPrivSplit is like RunPriv but keeps stdout and stderr separated.
func (c *Client) runPrivSplit(ctx context.Context, innerCmd string) (stdout, stderr string, err error) {
	if c == nil || c.ssh == nil {
		return "", "", errors.New("sshdeploy: client is not connected")
	}
	if c.user == "root" {
		return c.execSplit(ctx, innerCmd, nil)
	}
	if _, _, err := c.execSplit(ctx, "sudo -n true", nil); err == nil {
		return c.execSplit(ctx, "sudo -n sh -c "+shellQuote(innerCmd), nil)
	} else if c.password == "" {
		return "", "", redactError(fmt.Errorf("sshdeploy: passwordless sudo failed and no password supplied: %w", err), c.password)
	}
	return c.execSplit(ctx, "sudo -k -S -p '' sh -c "+shellQuote(innerCmd), strings.NewReader(c.password+"\n"))
}

// runPrivStream keeps archive bytes on stdout. Neither stderr nor remote
// exit messages are safe to log (they can include database secrets). Drain
// stderr without retaining it, even when the remote process is noisy.
func (c *Client) runPrivStream(ctx context.Context, cmd string, in io.Reader, out io.Writer) error {
	return c.runPrivStreamChecked(ctx, cmd, in, out, streamPostgres)
}

type streamEngine int

const (
	streamPostgres streamEngine = iota
	streamMySQL
	streamRedis
	streamApp
)

// MySQL, Redis and Nginx treat even a successful command with diagnostic output as an
// incomplete export. PostgreSQL tools may issue non-fatal warnings.
type streamDiagnostic bool

func (d *streamDiagnostic) Write(p []byte) (int, error) {
	if len(p) > 0 {
		*d = true
	}
	return len(p), nil
}

func (c *Client) runPrivStreamChecked(ctx context.Context, cmd string, in io.Reader, out io.Writer, engine streamEngine) error {
	setupError := func(err error) error {
		if engine != streamApp {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Nginx 传输准备失败，请检查 SSH 连接和 sudo 权限")
	}
	if c == nil || c.ssh == nil || out == nil {
		return setupError(errors.New("sshdeploy: invalid stream"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// This client is dedicated to one operation. Closing the transport also
	// unblocks session setup and reads when a peer ignores channel close.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	restore, _ := in.(*appRestoreInput) // before the optional sudo prefix
	if c.user != "root" {
		if _, err := c.Exec(ctx, "sudo -n true", nil); err == nil {
			cmd = "sudo -n sh -c " + shellQuote(cmd)
		} else if ctx.Err() != nil {
			return ctx.Err()
		} else if c.password == "" || strings.ContainsAny(c.password, "\r\n") {
			return setupError(errors.New("sshdeploy: passwordless sudo required"))
		} else {
			cmd = "sudo -k -S -p '' sh -c " + shellQuote(cmd)
			if in == nil {
				in = strings.NewReader("")
			}
			in = io.MultiReader(strings.NewReader(c.password+"\n"), in)
		}
	}
	sess, err := c.ssh.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return setupError(errors.New("sshdeploy: cannot open stream"))
	}
	defer sess.Close()
	var diagnostic streamDiagnostic
	sess.Stderr = &diagnostic
	stdin, err := sess.StdinPipe()
	if err != nil {
		return setupError(err)
	}
	// Copy synchronously so a failed destination closes the channel immediately
	// instead of waiting for a pg_dump blocked on the SSH window.
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return setupError(err)
	}
	if err = sess.Start(cmd); err == nil && restore != nil {
		// Only application restore needs a live, bidirectional channel after
		// upload. Other engines rely on stdin EOF to start or finish work.
		_, sendErr := io.Copy(stdin, in)
		if sendErr == nil && restore.left == 0 {
			sendErr = restore.confirm(stdin, stdout)
			if errors.Is(sendErr, errRestoreReply) {
				// Unread output can fill the SSH window and block Wait.
				_ = c.Close()
			}
		}
		_ = stdin.Close()
		err = sess.Wait()
		if err == nil {
			err = sendErr
		}
	} else if err == nil {
		// Join the input copier explicitly: Session.Stdin can still be
		// reading (and hashing) the archive when Session.Wait returns.
		sent := make(chan error, 1)
		go func() {
			var copyErr error
			if in != nil {
				_, copyErr = io.Copy(stdin, in)
			}
			if closeErr := stdin.Close(); copyErr == nil && closeErr != io.EOF {
				copyErr = closeErr
			}
			sent <- copyErr
		}()
		_, writeErr := io.Copy(out, stdout)
		if writeErr != nil {
			_ = c.Close()
		}
		err = sess.Wait()
		sendErr := <-sent
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if writeErr != nil {
			if engine == streamApp {
				return errors.New("Nginx 探测或归档写入失败，请检查大小限制和可用空间")
			}
			return redactError(writeErr, c.password)
		}
		if err == nil {
			err = sendErr
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			switch engine {
			case streamApp:
				return appExit(exit.ExitStatus())
			case streamRedis:
				return redisExit(exit.ExitStatus())
			case streamMySQL:
				return mysqlExit(exit.ExitStatus())
			default:
				return postgresExit(exit.ExitStatus())
			}
		}
		switch engine {
		case streamApp:
			return errors.New("Nginx 传输中断")
		case streamRedis:
			return errors.New("sshdeploy: Redis 传输中断")
		case streamMySQL:
			return errors.New("sshdeploy: MySQL 传输中断")
		default:
			return errors.New("sshdeploy: PostgreSQL 传输中断")
		}
	}
	if engine == streamApp && bool(diagnostic) {
		return errors.New("Nginx 探测或归档操作报告异常")
	}
	if engine == streamRedis && bool(diagnostic) {
		return errors.New("Redis 客户端或容器报告异常，操作未通过校验")
	}
	if engine == streamMySQL && bool(diagnostic) {
		return errors.New("MySQL 客户端或容器报告异常，操作未通过校验")
	}
	return nil
}

// runPrivWithStdin runs innerCmd with privileged permissions while streaming
// stdinData to innerCmd's stdin. Secrets in stdinData are never placed on the
// remote command line.
func (c *Client) runPrivWithStdin(ctx context.Context, innerCmd string, stdinData []byte, extraSecrets ...string) (string, error) {
	secrets := append([]string{c.password}, extraSecrets...)
	if c.user == "root" {
		out, err := c.Exec(ctx, innerCmd, bytes.NewReader(stdinData))
		return redactText(out, secrets...), redactError(err, secrets...)
	}
	// Check whether passwordless sudo is available before touching stdin.
	if _, err := c.Exec(ctx, "sudo -n true", nil); err == nil {
		out, err := c.Exec(ctx, "sudo -n sh -c "+shellQuote(innerCmd), bytes.NewReader(stdinData))
		return redactText(out, secrets...), redactError(err, secrets...)
	} else if c.password == "" {
		return "", redactError(fmt.Errorf("sshdeploy: passwordless sudo failed and no password supplied: %w", err), secrets...)
	}
	// `sudo -k -S` forces sudo to consume exactly one password line before
	// handing the remaining stdin bytes to `sh -c`.
	payload := make([]byte, 0, len(c.password)+1+len(stdinData))
	payload = append(payload, c.password...)
	payload = append(payload, '\n')
	payload = append(payload, stdinData...)
	out, err := c.Exec(ctx, "sudo -k -S -p '' sh -c "+shellQuote(innerCmd), bytes.NewReader(payload))
	return redactText(out, secrets...), redactError(err, secrets...)
}

// UploadFile streams body to remotePath atomically with SHA-256 verification.
// When wantSHA256 is non-empty and the existing remote file already matches,
// UploadFile returns (true, nil) without reading body. Otherwise it streams
// into a sibling .part-<rand> file, verifies the remote SHA-256 digest, applies
// mode, and atomically moves it into place. On any error or checksum mismatch,
// the temporary .part file is removed remotely.
func (c *Client) UploadFile(ctx context.Context, remotePath string, body io.Reader, wantSHA256 string, mode os.FileMode) (skipped bool, err error) {
	if c == nil || c.ssh == nil {
		return false, errors.New("sshdeploy: client is not connected")
	}
	if err := validateRemotePath(remotePath); err != nil {
		return false, err
	}
	if mode == 0 {
		mode = 0o644
	}
	modeStr := fmt.Sprintf("%04o", mode.Perm())
	wantSHA := strings.ToLower(strings.TrimSpace(wantSHA256))

	// 1. Check existing remote hash when wantSHA256 is provided.
	if wantSHA != "" {
		checkCmd := fmt.Sprintf(
			"if [ -f %s ]; then sha256sum %s 2>/dev/null || shasum -a 256 %s 2>/dev/null; fi",
			shellQuote(remotePath), shellQuote(remotePath), shellQuote(remotePath),
		)
		out, checkErr := c.RunPriv(ctx, checkCmd)
		if checkErr == nil {
			if got := parseSHA256Output(out); got != "" && strings.EqualFold(got, wantSHA) {
				return true, nil
			}
		}
	}

	if body == nil {
		return false, errors.New("sshdeploy: upload body is nil")
	}

	remoteDir := path.Dir(remotePath)
	randSuffix := randomHex(6)
	partPath := remotePath + ".part-" + randSuffix

	cleanupPath := func(p string) {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = c.RunPriv(cleanCtx, "rm -f "+shellQuote(p))
	}

	hasher := sha256.New()
	tee := io.TeeReader(body, hasher)

	var uploadOut string
	if c.user == "root" {
		uploadCmd := fmt.Sprintf(
			"mkdir -p %s && cat > %s && (sha256sum %s 2>/dev/null || shasum -a 256 %s)",
			shellQuote(remoteDir), shellQuote(partPath), shellQuote(partPath), shellQuote(partPath),
		)
		uploadOut, err = c.Exec(ctx, uploadCmd, tee)
		if err != nil {
			cleanupPath(partPath)
			return false, fmt.Errorf("sshdeploy: stream %s: %w", remotePath, err)
		}
	} else {
		// Ensure target directory exists via privilege escalation first.
		if _, err = c.RunPriv(ctx, "mkdir -p "+shellQuote(remoteDir)); err != nil {
			return false, fmt.Errorf("sshdeploy: mkdir %s: %w", remoteDir, err)
		}

		// Prefer direct write if target dir is writable by the SSH user;
		// otherwise stream directly into the sibling partPath via sudo without
		// ever staging large files in /tmp.
		inner := fmt.Sprintf(
			"cat > %s && (sha256sum %s 2>/dev/null || shasum -a 256 %s)",
			shellQuote(partPath), shellQuote(partPath), shellQuote(partPath),
		)
		if _, wErr := c.Exec(ctx, "test -w "+shellQuote(remoteDir), nil); wErr == nil {
			uploadOut, err = c.Exec(ctx, inner, tee)
			if err != nil {
				cleanupPath(partPath)
				return false, fmt.Errorf("sshdeploy: stream %s: %w", remotePath, err)
			}
		} else if _, sudoErr := c.Exec(ctx, "sudo -n true", nil); sudoErr == nil {
			uploadOut, err = c.Exec(ctx, "sudo -n sh -c "+shellQuote(inner), tee)
			if err != nil {
				cleanupPath(partPath)
				return false, fmt.Errorf("sshdeploy: stream %s via sudo: %w", remotePath, err)
			}
		} else {
			if c.password == "" {
				return false, fmt.Errorf("sshdeploy: stream %s: passwordless sudo unavailable and no password supplied", remotePath)
			}
			privStdin := io.MultiReader(strings.NewReader(c.password+"\n"), tee)
			uploadOut, err = c.Exec(ctx, "sudo -k -S -p '' sh -c "+shellQuote(inner), privStdin)
			if err != nil {
				cleanupPath(partPath)
				return false, fmt.Errorf("sshdeploy: stream %s via sudo: %w", remotePath, err)
			}
		}
	}

	streamedSHA := hex.EncodeToString(hasher.Sum(nil))
	expectedSHA := wantSHA
	if expectedSHA == "" {
		expectedSHA = streamedSHA
	} else if !strings.EqualFold(streamedSHA, wantSHA) {
		cleanupPath(partPath)
		return false, fmt.Errorf("sshdeploy: local stream sha256 mismatch for %s: expected %s, got %s", remotePath, wantSHA, streamedSHA)
	}

	gotRemoteSHA := parseSHA256Output(uploadOut)
	if gotRemoteSHA == "" || !strings.EqualFold(gotRemoteSHA, expectedSHA) {
		cleanupPath(partPath)
		return false, fmt.Errorf("sshdeploy: remote sha256 mismatch for %s: expected %s, got %q", remotePath, expectedSHA, strings.TrimSpace(uploadOut))
	}

	finalizeCmd := fmt.Sprintf("chmod %s %s && mv -f %s %s", modeStr, shellQuote(partPath), shellQuote(partPath), shellQuote(remotePath))
	if out, err := c.RunPriv(ctx, finalizeCmd); err != nil {
		cleanupPath(partPath)
		return false, fmt.Errorf("sshdeploy: finalize %s: %w (%s)", remotePath, err, strings.TrimSpace(out))
	}
	return false, nil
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
			return nil, errors.New("sshdeploy: password is required")
		}
		return ssh.Password(password), nil
	case "key":
		keyPEM := strings.TrimSpace(privateKeyPEM)
		if keyPEM == "" {
			return nil, errors.New("sshdeploy: private key PEM is required")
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
			return nil, fmt.Errorf("sshdeploy: parse private key: %w", err)
		}
		return ssh.PublicKeys(signer), nil
	default:
		return nil, fmt.Errorf("sshdeploy: unsupported auth type %q (want password or key)", at)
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

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validateRemotePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("sshdeploy: remote path must not be empty")
	}
	if strings.ContainsAny(p, "\r\n\x00") {
		return errors.New("sshdeploy: remote path must not contain newlines or NUL bytes")
	}
	if strings.Contains(p, "..") {
		return fmt.Errorf("sshdeploy: remote path %q must not contain '..'", p)
	}
	return nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func parseSHA256Output(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		fields := strings.Fields(lines[i])
		if len(fields) > 0 && isHexSHA256(fields[0]) {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func redactText(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}

func redactError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	orig := err.Error()
	redacted := redactText(orig, secrets...)
	if redacted == orig {
		return err
	}
	return errors.New(redacted)
}
