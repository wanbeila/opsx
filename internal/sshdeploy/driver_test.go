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

package sshdeploy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"golang.org/x/crypto/ssh"
)

type execCall struct {
	Cmd   string
	Stdin []byte
}

type execHandler func(cmd string, stdin []byte) (stdout string, exitCode uint32)

type execSplitHandler func(cmd string, stdin []byte) (stdout, stderr string, exitCode uint32)

type execStreamHandler func(cmd string, channel ssh.Channel) uint32

type mockSSHServer struct {
	host         string
	port         int
	hostFP       string
	ln           net.Listener
	mu           sync.Mutex
	calls        []execCall
	splitHandler execSplitHandler
}

func startMockSSHServer(t *testing.T, wantUser, wantPass string, handler execHandler) *mockSSHServer {
	t.Helper()
	return startMockSSHServerSplit(t, wantUser, wantPass, func(cmd string, stdin []byte) (string, string, uint32) {
		out, code := handler(cmd, stdin)
		return out, "", code
	})
}

func startMockSSHServerSplit(t *testing.T, wantUser, wantPass string, handler execSplitHandler) *mockSSHServer {
	t.Helper()
	return startMockSSHServerStream(t, wantUser, wantPass, handler, nil)
}

func startMockSSHServerStream(t *testing.T, wantUser, wantPass string, handler execSplitHandler, stream execStreamHandler) *mockSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return nil, nil
			}
			return nil, errors.New("invalid credentials")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	srv := &mockSSHServer{
		host:         host,
		port:         port,
		hostFP:       ssh.FingerprintSHA256(hostSigner.PublicKey()),
		ln:           ln,
		splitHandler: handler,
	}

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for req := range requests {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(req.Payload, &p)
							_ = req.Reply(true, nil)

							if stream != nil {
								code := stream(p.Cmd, channel)
								_ = channel.CloseWrite()
								_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: code}))
								return
							}

							var stdinBytes []byte
							// Read stdin only for commands expected to stream stdin so
							// non-stdin commands don't block waiting for EOF on mock channels.
							if strings.Contains(p.Cmd, "exec -T mysql ") || strings.Contains(p.Cmd, "pg_restore ") || strings.Contains(p.Cmd, "cat >") || strings.Contains(p.Cmd, "sudo -S") || strings.Contains(p.Cmd, "sudo -k -S") {
								stdinBytes, _ = io.ReadAll(channel)
							}

							srv.mu.Lock()
							srv.calls = append(srv.calls, execCall{Cmd: p.Cmd, Stdin: stdinBytes})
							h := srv.splitHandler
							srv.mu.Unlock()

							out, errOut, code := h(p.Cmd, stdinBytes)
							if errOut != "" {
								_, _ = channel.Stderr().Write([]byte(errOut))
							}
							if out != "" {
								_, _ = channel.Write([]byte(out))
							}
							_ = channel.CloseWrite()
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: code}))
							return
						}
					}(ch, chReqs)
				}
			}(raw)
		}
	}()

	return srv
}

func (s *mockSSHServer) recordedCalls() []execCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]execCall, len(s.calls))
	copy(out, s.calls)
	return out
}

type failOnReadReader struct{}

func (failOnReadReader) Read([]byte) (int, error) {
	return 0, errors.New("body must not be read when upload is skipped")
}

func TestSSHDialHandshakeTimeoutAndHostKeyPin(t *testing.T) {
	// 1. Stalling server: accepts TCP connection and never sends SSH banner.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			// Hold open without writing SSH banner.
			time.Sleep(5 * time.Second)
		}
	}()
	stallHost, stallPortStr, err := net.SplitHostPort(stallLn.Addr().String())
	require.NoError(t, err)
	stallPort, err := strconv.Atoi(stallPortStr)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err = Dial(ctx, ConnParams{
		Host:     stallHost,
		Port:     stallPort,
		User:     "root",
		AuthType: "password",
		Password: "secret-password-never-leak",
	})
	require.Error(t, err)
	require.Less(t, time.Since(start), 2*time.Second, "handshake should honor ctx deadline")
	require.NotContains(t, err.Error(), "secret-password-never-leak")

	// 2. Host key TOFU and pin mismatch.
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
		return "ok\n", 0
	})
	client, fp, err := Dial(context.Background(), ConnParams{
		Host:     srv.host,
		Port:     srv.port,
		User:     "root",
		AuthType: "password",
		Password: "pass123",
	})
	require.NoError(t, err)
	require.Equal(t, srv.hostFP, fp)
	require.NoError(t, client.Close())

	// Wrong host key fingerprint must be rejected.
	_, _, err = Dial(context.Background(), ConnParams{
		Host:      srv.host,
		Port:      srv.port,
		User:      "root",
		AuthType:  "password",
		Password:  "pass123",
		HostKeyFP: "SHA256:wrongfingerprint000000000000000000000000000",
	})
	require.Error(t, err)
}

func TestSSHRunPrivRootAndSudoFallback(t *testing.T) {
	t.Run("falls back to sudo -k -S when sudo -n true fails", func(t *testing.T) {
		srv := startMockSSHServer(t, "ops", "sudo-secret-pw", func(cmd string, stdin []byte) (string, uint32) {
			if cmd == "sudo -n true" {
				return "sudo: a password is required\n", 1
			}
			if strings.HasPrefix(cmd, "sudo -k -S ") {
				if strings.HasPrefix(string(stdin), "sudo-secret-pw\n") {
					return "priv-ok\n", 0
				}
				return "wrong password\n", 1
			}
			return "unexpected: " + cmd + "\n", 1
		})

		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "ops",
			AuthType: "password",
			Password: "sudo-secret-pw",
		})
		require.NoError(t, err)
		defer client.Close()

		out, err := client.RunPriv(context.Background(), "id -u")
		require.NoError(t, err)
		require.Equal(t, "priv-ok\n", out)
		require.NotContains(t, out, "sudo-secret-pw")
	})

	t.Run("does not re-run failing command or send password under NOPASSWD", func(t *testing.T) {
		var innerRuns int
		srv := startMockSSHServer(t, "ops", "sudo-secret-pw", func(cmd string, stdin []byte) (string, uint32) {
			if cmd == "sudo -n true" {
				return "", 0
			}
			if strings.Contains(cmd, "deploy-step") {
				innerRuns++
				require.NotContains(t, string(stdin), "sudo-secret-pw", "password must never be sent to failing command stdin")
				return "command failed\n", 1
			}
			return "", 1
		})

		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "ops",
			AuthType: "password",
			Password: "sudo-secret-pw",
		})
		require.NoError(t, err)
		defer client.Close()

		_, err = client.RunPriv(context.Background(), "deploy-step")
		require.Error(t, err)
		require.Equal(t, 1, innerRuns, "failing command under NOPASSWD must execute exactly once")
	})
}

func TestSSHUploadSkipsMatchingSHA256AndCleansPartOnFailure(t *testing.T) {
	payload := []byte("large-offline-image-tarball-content-for-testing")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	t.Run("skips transfer when remote sha256 matches", func(t *testing.T) {
		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
			if strings.Contains(cmd, "sha256sum") && !strings.Contains(cmd, "cat >") {
				return wantHex + "  /opt/opsx/apps/demo/images/app.tar\n", 0
			}
			return "", 1
		})
		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		skipped, err := client.UploadFile(context.Background(), "/opt/opsx/apps/demo/images/app.tar", failOnReadReader{}, wantHex, 0o644)
		require.NoError(t, err)
		require.True(t, skipped)
		calls := srv.recordedCalls()
		require.Len(t, calls, 1, "only remote sha256 check should run when hash matches")
		require.NotContains(t, calls[0].Cmd, "cat >")
	})

	t.Run("streams to part file, verifies hash, chmods and atomically renames", func(t *testing.T) {
		var uploaded []byte
		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, stdin []byte) (string, uint32) {
			switch {
			case strings.Contains(cmd, "cat >"):
				uploaded = append([]byte(nil), stdin...)
				h := sha256.Sum256(stdin)
				return hex.EncodeToString(h[:]) + "  /opt/opsx/apps/demo/images/app.tar.part-xxx\n", 0
			case strings.Contains(cmd, "sha256sum"):
				// Initial check: remote file does not exist yet.
				return "", 0
			case strings.Contains(cmd, "mv -f"):
				return "", 0
			default:
				return "", 0
			}
		})
		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		skipped, err := client.UploadFile(context.Background(), "/opt/opsx/apps/demo/images/app.tar", bytes.NewReader(payload), wantHex, 0o640)
		require.NoError(t, err)
		require.False(t, skipped)
		require.Equal(t, payload, uploaded)

		calls := srv.recordedCalls()
		var sawPartWrite, sawChmodMv bool
		for _, c := range calls {
			if strings.Contains(c.Cmd, ".part-") && strings.Contains(c.Cmd, "cat >") {
				sawPartWrite = true
			}
			if strings.Contains(c.Cmd, "chmod 0640") && strings.Contains(c.Cmd, "mv -f") && strings.Contains(c.Cmd, ".part-") {
				sawChmodMv = true
			}
		}
		require.True(t, sawPartWrite, "expected streaming write into .part-<rand>")
		require.True(t, sawChmodMv, "expected chmod and atomic mv -f from .part-<rand>")
	})

	t.Run("removes part file on checksum mismatch", func(t *testing.T) {
		badHex := strings.Repeat("0", 64)
		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, stdin []byte) (string, uint32) {
			switch {
			case strings.Contains(cmd, "cat >"):
				// Return a wrong remote hash to simulate corruption.
				return badHex + "  /opt/opsx/apps/demo/images/app.tar.part-xxx\n", 0
			case strings.Contains(cmd, "sha256sum"):
				return "", 0
			case strings.Contains(cmd, "rm -f"):
				return "", 0
			default:
				return "", 0
			}
		})
		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		skipped, err := client.UploadFile(context.Background(), "/opt/opsx/apps/demo/images/app.tar", bytes.NewReader(payload), wantHex, 0o644)
		require.Error(t, err)
		require.False(t, skipped)

		var sawPartCleanup, sawMv bool
		for _, c := range srv.recordedCalls() {
			if strings.Contains(c.Cmd, "rm -f") && strings.Contains(c.Cmd, "/opt/opsx/apps/demo/images/app.tar.part-") {
				sawPartCleanup = true
			}
			if strings.Contains(c.Cmd, "mv -f") {
				sawMv = true
			}
		}
		require.True(t, sawPartCleanup, "expected remote rm -f cleanup of .part file on hash mismatch")
		require.False(t, sawMv, "must not mv -f corrupted .part file into final destination")
	})

	t.Run("non-root sudo -n and sudo -S direct sibling part upload paths", func(t *testing.T) {
		for _, passwordless := range []bool{true, false} {
			name := "sudo-S-direct-part"
			if passwordless {
				name = "sudo-n-direct-part"
			}
			t.Run(name, func(t *testing.T) {
				var gotBytes []byte
				srv := startMockSSHServer(t, "ops", "ops-pass-secret", func(cmd string, stdin []byte) (string, uint32) {
					require.NotContains(t, cmd, "/tmp/", "upload must never stage multi-GB files in /tmp")
					switch {
					case cmd == "test -w '/opt/opsx/apps/demo/images'":
						return "", 1
					case cmd == "sudo -n true":
						if passwordless {
							return "", 0
						}
						return "sudo: a password is required\n", 1
					case strings.HasPrefix(cmd, "sudo -n ") && strings.Contains(cmd, "cat >"):
						gotBytes = append([]byte(nil), stdin...)
						h := sha256.Sum256(stdin)
						return hex.EncodeToString(h[:]) + "  /opt/opsx/apps/demo/images/app.tar.part-x\n", 0
					case strings.HasPrefix(cmd, "sudo -k -S ") && strings.Contains(cmd, "cat >"):
						require.True(t, strings.HasPrefix(string(stdin), "ops-pass-secret\n"), "sudo -k -S must receive password line first")
						bodyBytes := stdin[len("ops-pass-secret\n"):]
						gotBytes = append([]byte(nil), bodyBytes...)
						h := sha256.Sum256(bodyBytes)
						return hex.EncodeToString(h[:]) + "  /opt/opsx/apps/demo/images/app.tar.part-x\n", 0
					case strings.HasPrefix(cmd, "sudo -n "):
						if passwordless {
							return "", 0
						}
						return "sudo: a password is required\n", 1
					case strings.HasPrefix(cmd, "sudo -k -S "):
						if strings.HasPrefix(string(stdin), "ops-pass-secret\n") {
							return "", 0
						}
						return "wrong sudo password\n", 1
					default:
						return "", 0
					}
				})
				client, _, err := Dial(context.Background(), ConnParams{
					Host:     srv.host,
					Port:     srv.port,
					User:     "ops",
					AuthType: "password",
					Password: "ops-pass-secret",
				})
				require.NoError(t, err)
				defer client.Close()

				skipped, err := client.UploadFile(context.Background(), "/opt/opsx/apps/demo/images/app.tar", bytes.NewReader(payload), wantHex, 0o644)
				require.NoError(t, err)
				require.False(t, skipped)
				require.Equal(t, payload, gotBytes)
			})
		}

		t.Run("fails fast without reading body when password sudo unavailable", func(t *testing.T) {
			srv := startMockSSHServer(t, "ops", "unused-login", func(cmd string, _ []byte) (string, uint32) {
				if cmd == "sudo -n true" || strings.HasPrefix(cmd, "test -w ") {
					return "", 1
				}
				return "", 0
			})
			client, _, err := Dial(context.Background(), ConnParams{
				Host:     srv.host,
				Port:     srv.port,
				User:     "ops",
				AuthType: "password",
				Password: "unused-login",
			})
			require.NoError(t, err)
			defer client.Close()
			// Simulate key-based non-root login where sudo password is empty.
			client.password = ""

			_, err = client.UploadFile(context.Background(), "/opt/opsx/apps/demo/images/app.tar", failOnReadReader{}, "", 0o644)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "body must not be read", "must fail fast before reading body")
		})
	})

	t.Run("rejects unsafe paths", func(t *testing.T) {
		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
			return "", 0
		})
		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		for _, badPath := range []string{"", "/opt/../etc/passwd", "/opt/foo\nrm -rf /", "/opt/foo\x00bar"} {
			_, err := client.UploadFile(context.Background(), badPath, bytes.NewReader(payload), "", 0o644)
			require.Error(t, err, "path %q must be rejected", badPath)
		}
		require.Empty(t, srv.recordedCalls(), "unsafe paths must not execute any remote command")
	})
}

func TestSSHProbeChecksDockerDiskAndPort(t *testing.T) {
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
		switch {
		case strings.Contains(cmd, "docker info"):
			return "27.3.1\n2.29.7\n", 0
		case strings.Contains(cmd, "df -Pk"):
			// Must walk up ancestors with while [ ! -e "$p" ]
			if !strings.Contains(cmd, `while [ ! -e "$p" ]`) {
				return "missing ancestor walkup\n", 1
			}
			if strings.Contains(cmd, "/data/small") {
				// 256 MiB available (262144 KiB)
				return "262144\n", 0
			}
			// 20 GiB available (20971520 KiB)
			return "20971520\n", 0
		case strings.Contains(cmd, "ss -H -ltn"):
			if strings.Contains(cmd, ":8080") {
				return "LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n", 0
			}
			return "", 0
		case strings.Contains(cmd, "uname -r"):
			return "5.15.0-91-generic\n", 0
		case strings.Contains(cmd, "/sys/fs/cgroup/cgroup.controllers"):
			return "v2\n", 0
		case strings.Contains(cmd, "dpkg-query") || strings.Contains(cmd, "rpm -q"):
			// POSIX sh: loop must guarantee exit 0 when no conflicting packages exist.
			if !strings.HasSuffix(strings.TrimSpace(cmd), "; true") {
				return "", 1
			}
			if strings.Contains(cmd, "bad-pkg") {
				return "bad-pkg\n", 0
			}
			return "", 0
		default:
			return "", 1
		}
	})

	client, _, err := Dial(context.Background(), ConnParams{
		Host:     srv.host,
		Port:     srv.port,
		User:     "root",
		AuthType: "password",
		Password: "pass123",
	})
	require.NoError(t, err)
	defer client.Close()

	items := []pkgformat.PreflightItem{
		{Type: "docker_ready", Args: json.RawMessage(`{}`)},
		{Type: "disk_free", Args: json.RawMessage(`{"path":"/data/apps/demo","min":"10G"}`)},
		{Type: "disk_free", Args: json.RawMessage(`{"path":"/data/small","min":"512Mi"}`)},
		{Type: "port_free", Args: json.RawMessage(`{"port":9090}`)},
		{Type: "port_free", Args: json.RawMessage(`{"port":8080}`)},
		{Type: "kernel", Args: json.RawMessage(`{"constraint":">=4.18"}`)},
		{Type: "kernel", Args: json.RawMessage(`{"constraint":">=6.1"}`)},
		{Type: "cgroup", Args: json.RawMessage(`{"mode":"v2_or_v1"}`)},
		{Type: "cgroup", Args: json.RawMessage(`{"mode":"v1"}`)},
		{Type: "conflicts", Args: json.RawMessage(`{"packages":["ok-pkg"]}`)},
		{Type: "conflicts", Args: json.RawMessage(`{"packages":["ok-pkg","bad-pkg"]}`)},
	}

	results, err := client.Probe(context.Background(), items)
	require.NoError(t, err)
	require.Len(t, results, len(items))

	// docker_ready
	require.True(t, results[0].OK, results[0].Message)
	require.Contains(t, results[0].Message, "27.3.1")
	require.Contains(t, results[0].Message, "2.29.7")

	// disk_free pass (20.0 GiB >= 10G)
	require.True(t, results[1].OK, results[1].Message)
	require.Contains(t, results[1].Message, "20.0 GiB")

	// disk_free fail (256.0 MiB < 512Mi)
	require.False(t, results[2].OK, results[2].Message)
	require.Contains(t, results[2].Message, "256.0 MiB")

	// port_free pass (9090) & fail (8080)
	require.True(t, results[3].OK, results[3].Message)
	require.False(t, results[4].OK, results[4].Message)

	// kernel pass (>=4.18) & fail (>=6.1)
	require.True(t, results[5].OK, results[5].Message)
	require.False(t, results[6].OK, results[6].Message)

	// cgroup pass (v2_or_v1) & fail (v1)
	require.True(t, results[7].OK, results[7].Message)
	require.False(t, results[8].OK, results[8].Message)

	// conflicts pass & fail
	require.True(t, results[9].OK, results[9].Message)
	require.False(t, results[10].OK, results[10].Message)
	require.Contains(t, results[10].Message, "bad-pkg")
}

func TestSSHDeployComposeUsesEphemeralDockerConfig(t *testing.T) {
	const regPass = "SuperSecretRegistryPass!99"
	const regUser = "swr-user"
	const regServer = "swr.cn-north-4.myhuaweicloud.com"

	tarPayload := []byte("FAKE-DOCKER-IMAGE-TARBALL")
	tarSum := sha256.Sum256(tarPayload)
	tarHex := hex.EncodeToString(tarSum[:])

	var pullConfigStdin []byte
	var healthAttempts int
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, stdin []byte) (string, uint32) {
		switch {
		case strings.Contains(cmd, "DOCKER_CONFIG=") && strings.Contains(cmd, "pull"):
			pullConfigStdin = append([]byte(nil), stdin...)
			return "Pulling app... done\n", 0
		case strings.Contains(cmd, "cat >"):
			h := sha256.Sum256(stdin)
			return hex.EncodeToString(h[:]) + "  /tmp/part\n", 0
		case strings.Contains(cmd, "sha256sum"):
			return "", 0
		case strings.Contains(cmd, "docker load"):
			return "Loaded image: demo:1.0\n", 0
		case strings.Contains(cmd, "up -d"):
			return "Container demo-web-1 Started\n", 0
		case strings.Contains(cmd, "curl "):
			healthAttempts++
			if healthAttempts < 2 {
				return "connection refused", 7
			}
			return "", 0
		default:
			return "", 0
		}
	})

	client, _, err := Dial(context.Background(), ConnParams{
		Host:     srv.host,
		Port:     srv.port,
		User:     "root",
		AuthType: "password",
		Password: "pass123",
	})
	require.NoError(t, err)
	defer client.Close()

	var logs []string
	err = client.DeployCompose(context.Background(), DeployInput{
		Instance:   "my-demo",
		DeployRoot: "/opt/opsx/apps",
		Files: []deploy.RenderedFile{
			{
				Path:    "docker-compose.yml",
				Content: "services:\n  web:\n    image: swr.cn-north-4.myhuaweicloud.com/org/demo:1.0\n",
				Mode:    "0644",
			},
			{
				Path:    "conf/app.env",
				Content: "PORT=8080\n",
				Mode:    "0600",
			},
		},
		OfflineArtifacts: []ArtifactUpload{
			{
				Name:   "demo-1.0.tar",
				SHA256: tarHex,
				Open: func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(tarPayload)), nil
				},
			},
		},
		Registries: []deploy.RegistryCredential{
			{
				Server:   regServer,
				Username: regUser,
				Password: regPass,
			},
		},
		Health: &HealthCheck{
			Type:     "http",
			URL:      "http://127.0.0.1:8080/healthz",
			Period:   5 * time.Millisecond,
			Failures: 3,
		},
		Emit: func(stepID, msg string) {
			logs = append(logs, stepID+": "+msg)
		},
	})
	require.NoError(t, err)

	calls := srv.recordedCalls()
	var sawMkdirInstance, sawDockerLoad, sawEphemeralPull, sawComposeUp bool
	for _, c := range calls {
		// Never touch ~/.docker/config.json and never put password on command line.
		require.NotContains(t, c.Cmd, ".docker/config.json")
		require.NotContains(t, c.Cmd, regPass)

		if strings.Contains(c.Cmd, "mkdir -p") && strings.Contains(c.Cmd, "/opt/opsx/apps/my-demo") {
			sawMkdirInstance = true
		}
		if strings.Contains(c.Cmd, "docker load") && strings.Contains(c.Cmd, "/opt/opsx/apps/my-demo/images/demo-1.0.tar") {
			sawDockerLoad = true
		}
		if strings.Contains(c.Cmd, "mktemp -d") &&
			strings.Contains(c.Cmd, "chmod 700") &&
			strings.Contains(c.Cmd, "trap 'rm -rf \"$D\"' EXIT INT TERM") &&
			strings.Contains(c.Cmd, "DOCKER_CONFIG=\"$D\"") &&
			strings.Contains(c.Cmd, "docker compose") &&
			strings.Contains(c.Cmd, "pull") {
			sawEphemeralPull = true
		}
		if strings.Contains(c.Cmd, "docker compose") && strings.Contains(c.Cmd, "up -d") {
			sawComposeUp = true
		}
	}

	require.True(t, sawMkdirInstance, "expected mkdir -p for <DeployRoot>/<Instance>")
	require.True(t, sawDockerLoad, "expected docker load for offline .tar artifact")
	require.True(t, sawEphemeralPull, "expected ephemeral DOCKER_CONFIG with mktemp -d, chmod 700, trap cleanup, and docker compose pull")
	require.True(t, sawComposeUp, "expected docker compose up -d")
	require.Equal(t, 2, healthAttempts, "expected health check retry to succeed on 2nd attempt")

	// Verify config.json streamed to stdin has valid Base64 auth for registry server.
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	require.NoError(t, json.Unmarshal(pullConfigStdin, &cfg))
	wantAuth := base64.StdEncoding.EncodeToString([]byte(regUser + ":" + regPass))
	require.Equal(t, wantAuth, cfg.Auths[regServer].Auth)

	// Verify registry password and base64 token never appear in emitted logs.
	allLogs := strings.Join(logs, "\n")
	require.NotEmpty(t, allLogs)
	require.NotContains(t, allLogs, regPass)
	require.NotContains(t, allLogs, wantAuth)
}

func TestSSHComposeStatusAndLogs(t *testing.T) {
	t.Run("parses NDJSON format", func(t *testing.T) {
		ndjsonOut := strings.Join([]string{
			`{"Name":"demo-web-1","Service":"web","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:8080->80/tcp"}`,
			`{"Name":"demo-db-1","Service":"db","State":"running","Status":"Up 2 hours (healthy)","Publishers":[{"URL":"127.0.0.1","TargetPort":5432,"PublishedPort":5432,"Protocol":"tcp"}]}`,
		}, "\n") + "\n"

		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
			if strings.Contains(cmd, "docker compose ps") && strings.Contains(cmd, "--format json") {
				return ndjsonOut, 0
			}
			if strings.Contains(cmd, "docker compose logs") && strings.Contains(cmd, "--tail 50") {
				return "web-1 | server listening on :8080\n", 0
			}
			return "", 1
		})

		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		statuses, err := client.ComposeStatus(context.Background(), "/opt/opsx/apps/demo")
		require.NoError(t, err)
		require.Len(t, statuses, 2)
		require.Equal(t, ContainerStatus{
			Name:    "demo-web-1",
			Service: "web",
			State:   "running",
			Status:  "Up 2 hours",
			Ports:   "0.0.0.0:8080->80/tcp",
		}, statuses[0])
		require.Equal(t, "demo-db-1", statuses[1].Name)
		require.Equal(t, "db", statuses[1].Service)
		require.Equal(t, "127.0.0.1:5432->5432/tcp", statuses[1].Ports)

		logOut, err := client.ComposeLogs(context.Background(), "/opt/opsx/apps/demo", 50)
		require.NoError(t, err)
		require.Contains(t, logOut, "server listening on :8080")
	})

	t.Run("parses JSON array format", func(t *testing.T) {
		arrOut := `[{"Name":"demo-api-1","Service":"api","State":"exited","Status":"Exited (0) 3 minutes ago","Ports":""}]`
		srv := startMockSSHServer(t, "root", "pass123", func(cmd string, _ []byte) (string, uint32) {
			if strings.Contains(cmd, "docker compose ps") && strings.Contains(cmd, "--format json") {
				return arrOut, 0
			}
			return "", 1
		})

		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		statuses, err := client.ComposeStatus(context.Background(), "/opt/opsx/apps/demo")
		require.NoError(t, err)
		require.Len(t, statuses, 1)
		require.Equal(t, ContainerStatus{
			Name:    "demo-api-1",
			Service: "api",
			State:   "exited",
			Status:  "Exited (0) 3 minutes ago",
			Ports:   "",
		}, statuses[0])
	})

	t.Run("ignores stderr warnings while parsing JSON stdout", func(t *testing.T) {
		ndjsonOut := `{"Name":"demo-web-1","Service":"web","State":"running","Status":"Up 5m","Ports":"0.0.0.0:8080->80/tcp"}` + "\n"
		stderrWarn := `time="2026-12-03T12:00:00Z" level=warning msg="/opt/opsx/apps/demo/docker-compose.yml: the attribute ` + "`version`" + ` is obsolete, it will be ignored"` + "\n"
		srv := startMockSSHServerSplit(t, "root", "pass123", func(cmd string, _ []byte) (string, string, uint32) {
			if strings.Contains(cmd, "docker compose ps") && strings.Contains(cmd, "--format json") {
				return ndjsonOut, stderrWarn, 0
			}
			return "", "unexpected", 1
		})

		client, _, err := Dial(context.Background(), ConnParams{
			Host:     srv.host,
			Port:     srv.port,
			User:     "root",
			AuthType: "password",
			Password: "pass123",
		})
		require.NoError(t, err)
		defer client.Close()

		statuses, err := client.ComposeStatus(context.Background(), "/opt/opsx/apps/demo")
		require.NoError(t, err)
		require.Len(t, statuses, 1)
		require.Equal(t, "demo-web-1", statuses[0].Name)
		require.Equal(t, "running", statuses[0].State)
	})
}

func TestSSHInstallDockerOnline(t *testing.T) {
	var daemonJSON []byte
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, stdin []byte) (string, uint32) {
		switch {
		case strings.Contains(cmd, "cat >") && strings.Contains(cmd, "/etc/docker/daemon.json"):
			daemonJSON = append([]byte(nil), stdin...)
			h := sha256.Sum256(stdin)
			return hex.EncodeToString(h[:]) + "  /etc/docker/daemon.json.part-xxx\n", 0
		case strings.Contains(cmd, "mirrors.huaweicloud.com/docker-ce"):
			return "installed docker-ce\n", 0
		case strings.Contains(cmd, "systemctl"):
			return "active\n", 0
		case strings.Contains(cmd, "docker info"):
			return "27.3.1\n2.29.7\n", 0
		default:
			return "", 0
		}
	})

	client, _, err := Dial(context.Background(), ConnParams{
		Host:     srv.host,
		Port:     srv.port,
		User:     "root",
		AuthType: "password",
		Password: "pass123",
	})
	require.NoError(t, err)
	defer client.Close()

	var lines []string
	err = client.InstallDockerOnline(context.Background(), "huaweicloud", "/data/docker", func(s string) {
		lines = append(lines, s)
	})
	require.NoError(t, err)
	require.NotEmpty(t, lines)
	require.Contains(t, string(daemonJSON), `"/data/docker"`)

	// Invalid mirror rejected.
	err = client.InstallDockerOnline(context.Background(), "unknown-mirror", "/data/docker", nil)
	require.Error(t, err)

	// Unsafe dataRoot rejected.
	err = client.InstallDockerOnline(context.Background(), "huaweicloud", "/data/../etc", nil)
	require.Error(t, err)
}

func TestValidateRemovableInstanceDirRejectsProtectedPaths(t *testing.T) {
	for _, bad := range []string{"/", "/opt", "/var", "/etc", "/tmp", "/foo", "relative/path", "/opt/../etc"} {
		require.Error(t, validateRemovableInstanceDir(bad), "expected error for %q", bad)
	}
	for _, good := range []string{"/opt/apps/nginx", "/srv/opsx/mysql"} {
		require.NoError(t, validateRemovableInstanceDir(good), "expected ok for %q", good)
	}
}

func TestComposeMetaCommandReadsProjectAndFile(t *testing.T) {
	cmd := composeMetaCommand("/srv/custom-dir", "ps -a --format json")
	require.Contains(t, cmd, ".opsx-compose.env")
	require.Contains(t, cmd, "OPSX_COMPOSE_PROJECT")
	require.Contains(t, cmd, "OPSX_COMPOSE_FILE")
	require.Contains(t, cmd, `-p "$OPSX_P"`)
	require.Contains(t, cmd, `-f "$OPSX_F"`)
	require.Contains(t, cmd, "docker compose ps -a --format json")
}

func TestSSHPreflightIgnoresSudoStderrAndRejectsMissingPortTools(t *testing.T) {
	srv := startMockSSHServerSplit(t, "root", "pass123", func(cmd string, _ []byte) (string, string, uint32) {
		switch {
		case strings.Contains(cmd, "OPSX_NO_PORT_TOOL") && strings.Contains(cmd, "8080"):
			// Free port, but sudo/PAM prints warning to stderr.
			return "", "sudo: unable to resolve host app-01: Name or service not known\n", 0
		case strings.Contains(cmd, "OPSX_NO_PORT_TOOL") && strings.Contains(cmd, "9090"):
			// Host lacks both ss and netstat.
			return "OPSX_NO_PORT_TOOL\n", "", 0
		default:
			return "", "", 0
		}
	})
	client, _, err := Dial(context.Background(), ConnParams{
		Host: srv.host, Port: srv.port, User: "root", AuthType: "password", Password: "pass123",
	})
	require.NoError(t, err)
	defer client.Close()

	res, err := client.Probe(context.Background(), []pkgformat.PreflightItem{
		{Type: "port_free", Args: []byte(`{"port":8080}`)},
		{Type: "port_free", Args: []byte(`{"port":9090}`)},
	})
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.True(t, res[0].OK, "stderr warning must not trigger false port-in-use: %s", res[0].Message)
	require.False(t, res[1].OK, "missing ss/netstat must fail instead of false-passing")
	require.Contains(t, res[1].Message, "ss and netstat")
}

func TestSSHDeployComposeRechecksBeforeUp(t *testing.T) {
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, in []byte) (string, uint32) {
		if strings.Contains(cmd, "cat >") {
			h := sha256.Sum256(in)
			return hex.EncodeToString(h[:]) + "  /tmp/part\n", 0
		}
		return "", 0
	})
	client, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", AuthType: "password", Password: "pass123"})
	require.NoError(t, err)
	defer client.Close()
	changed := errors.New("volume changed")
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance: "web", DeployRoot: "/srv/apps",
		Files:      []deploy.RenderedFile{{Path: "docker-compose.yml", Content: "services: {}"}},
		Registries: []deploy.RegistryCredential{{Server: "example.test"}},
		BeforeUp: func(context.Context) error {
			calls := srv.recordedCalls()
			require.Contains(t, calls[len(calls)-1].Cmd, "pull")
			return changed
		},
	})
	require.ErrorIs(t, err, changed)
	for _, call := range srv.recordedCalls() {
		require.NotContains(t, call.Cmd, "up -d")
	}
}

func TestSSHDeployComposeSnapshotFailure(t *testing.T) {
	const instanceDir = "/opt/apps/web-own"
	var writesToActive, upCalls int
	srv := startMockSSHServer(t, "root", "pass123", func(cmd string, in []byte) (string, uint32) {
		switch {
		case strings.Contains(cmd, "OPSX_EXISTING") || (strings.Contains(cmd, "docker-compose.yml") && strings.Contains(cmd, "test -f")):
			return "OPSX_EXISTING\n", 0
		case strings.Contains(cmd, ".opsx-prev"):
			return "snapshot copy failed", 1
		case strings.Contains(cmd, "cat >"):
			h := sha256.Sum256(in)
			if isActiveInstanceWrite(cmd, instanceDir) {
				writesToActive++
			}
			return hex.EncodeToString(h[:]) + "  /tmp/part\n", 0
		case strings.Contains(cmd, "mv -f") || strings.Contains(cmd, "mv "):
			if isActiveInstanceWrite(cmd, instanceDir) {
				writesToActive++
			}
			return "", 0
		case strings.Contains(cmd, "up -d"):
			upCalls++
			return "Container web-own-1 Started\n", 0
		default:
			return "", 0
		}
	})

	client, _, err := Dial(t.Context(), ConnParams{
		Host: srv.host, Port: srv.port, User: "root", AuthType: "password", Password: "pass123",
	})
	require.NoError(t, err)
	defer client.Close()

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: "/opt/apps",
		Files: []deploy.RenderedFile{
			{Path: "docker-compose.yml", Content: "services:\n  web:\n    image: nginx:1.27\n", Mode: "0600"},
			{Path: "shared/default.conf", Content: "server { listen 80; }\n", Mode: "0644"},
		},
	})
	require.Error(t, err, "in-place update must stop when the healthy snapshot cannot be saved")
	require.Equal(t, 0, writesToActive, "snapshot failure must not overwrite the active release")
	require.Equal(t, 0, upCalls, "snapshot failure must not run compose up")
	require.True(t, writesToActive == 0 && upCalls == 0)
}

func isActiveInstanceWrite(cmd, instanceDir string) bool {
	if !strings.Contains(cmd, instanceDir) {
		return false
	}
	if strings.Contains(cmd, instanceDir+"/.opsx-prev") || strings.Contains(cmd, instanceDir+"/.opsx-next") {
		return false
	}
	return strings.Contains(cmd, "docker-compose.yml") ||
		strings.Contains(cmd, "compose.yml") ||
		strings.Contains(cmd, ".env") ||
		strings.Contains(cmd, "shared/") ||
		strings.Contains(cmd, ".opsx-compose.env")
}

func TestSSHDeployComposeSnapshotsHealthyV2OverOldPrev(t *testing.T) {
	host := startLocalComposeSSH(t)
	instanceDir := host.instanceDir("web-own")
	writeReleaseTree(t, instanceDir, "v1", "listen 81")
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, ".opsx-prev", "shared"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml"), []byte(composeFor("v1")), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, ".opsx-prev", "shared", "default.conf"), []byte("listen 81\n"), 0o644))
	writeReleaseTree(t, instanceDir, "v2", "listen 82")

	client := host.dial(t)
	var prevCompose, prevShared string
	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v3", "listen 83"),
		BeforeUp: func(context.Context) error {
			prevCompose = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml"))
			prevShared = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "shared", "default.conf"))
			return nil
		},
	})
	require.NoError(t, err)
	require.Contains(t, prevCompose, "image: nginx:v2", "old-style prev v1 must be replaced by healthy active v2 before overwrite")
	require.Contains(t, prevShared, "listen 82")
}

func TestSSHDeployComposeHealthyUpdateSnapshotsShared(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v1", "listen 81"),
	})
	require.NoError(t, err)

	var prevCompose, prevShared string
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v2", "listen 82"),
		BeforeUp: func(context.Context) error {
			prevCompose = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml"))
			prevShared = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "shared", "default.conf"))
			return nil
		},
	})
	require.NoError(t, err)
	require.Contains(t, prevCompose, "image: nginx:v1")
	require.Contains(t, prevShared, "listen 81", "healthy update must snapshot current shared/ files")
}

func TestSSHDeployComposeFailedCandidateKeepsPrev(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v1", "listen 81"),
	})
	require.NoError(t, err)

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v2", "listen 82"),
		Health:     &HealthCheck{Type: "exec", Command: []string{"false"}, Period: time.Millisecond, Failures: 1},
	})
	require.Error(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml")), "image: nginx:v1")

	var prevCompose string
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v3", "listen 83"),
		BeforeUp: func(context.Context) error {
			prevCompose = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml"))
			return nil
		},
	})
	require.NoError(t, err)
	require.Contains(t, prevCompose, "image: nginx:v1", "leftover failed candidate must not replace .opsx-prev")
	require.NotContains(t, prevCompose, "image: nginx:v2")
}

func TestSSHDeployComposeRecordsStagedImageIDs(t *testing.T) {
	host := startLocalComposeSSH(t)
	host.imageIDs["nginx:v1"] = "sha256:aaa111"
	host.imageIDs["nginx:v2"] = "sha256:bbb222"
	host.projectImageJSON = `[{"ID":"sha256:aaa111","Repository":"nginx","Tag":"v1"}]`
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v1", "listen 81"),
	})
	require.NoError(t, err)
	firstIDs := readFile(t, filepath.Join(instanceDir, ".opsx-images.json"))
	require.Contains(t, firstIDs, "sha256:aaa111", "first install must record candidate image IDs")

	host.projectImageJSON = `[{"ID":"sha256:aaa111","Repository":"nginx","Tag":"v1"}]`
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v2", "listen 82"),
	})
	require.NoError(t, err)
	updatedIDs := readFile(t, filepath.Join(instanceDir, ".opsx-images.json"))
	require.Contains(t, updatedIDs, "sha256:bbb222", "recorded image IDs must match the staged candidate images")
	require.NotContains(t, updatedIDs, "sha256:aaa111")
}

func TestSSHDeployComposePullsMissingCandidateImages(t *testing.T) {
	host := startLocalComposeSSH(t)
	host.requirePull = true
	host.imageIDs["nginx:v1"] = "sha256:aaa111"
	host.imageIDs["nginx:v2"] = "sha256:bbb222"
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	var firstSawPull, firstSawUp bool
	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v1", "listen 81"),
		BeforeUp: func(context.Context) error {
			firstSawPull = host.imageWasPulled("nginx:v1")
			return nil
		},
	})
	require.NoError(t, err, "first install must pull a missing public image before recording IDs")
	require.True(t, firstSawPull, "first install must pull the candidate image before compose up")
	require.True(t, host.pulledBeforeInspect("nginx:v1"), "first install must pull before recording image IDs")
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-images.json")), "sha256:aaa111")
	for _, call := range host.srv.recordedCalls() {
		if strings.Contains(call.Cmd, "up -d") {
			firstSawUp = true
		}
	}
	require.True(t, firstSawUp, "first install must reach compose up after pulling missing images")

	host.presentImages = map[string]bool{}
	host.inspectAfterPull = nil
	host.pulledImages = nil
	var upgradeSawPull, upgradeSawUp, upgradeUsedStagedCompose bool
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v2", "listen 82"),
		BeforeUp: func(context.Context) error {
			upgradeSawPull = host.imageWasPulled("nginx:v2")
			for _, call := range host.srv.recordedCalls() {
				if strings.Contains(call.Cmd, "docker compose") && strings.Contains(call.Cmd, "pull") && strings.Contains(call.Cmd, ".opsx-next") {
					upgradeUsedStagedCompose = true
				}
			}
			return nil
		},
	})
	require.NoError(t, err, "upgrade must pull a missing candidate image before recording IDs")
	require.True(t, upgradeSawPull, "upgrade must pull the staged candidate image before compose up")
	require.True(t, host.pulledBeforeInspect("nginx:v2"), "upgrade must pull before recording image IDs")
	require.True(t, upgradeUsedStagedCompose, "upgrade pull must use the staged Compose file")
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-images.json")), "sha256:bbb222")
	for _, call := range host.srv.recordedCalls() {
		if strings.Contains(call.Cmd, "up -d") {
			upgradeSawUp = true
		}
	}
	require.True(t, upgradeSawUp, "upgrade must reach compose up after pulling missing images")
}

func TestSSHDeployComposeFailedFirstInstallDoesNotInventPrev(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v1", "listen 81"),
		Health:     &HealthCheck{Type: "exec", Command: []string{"false"}, Period: time.Millisecond, Failures: 1},
	})
	require.Error(t, err)
	require.NoDirExists(t, filepath.Join(instanceDir, ".opsx-prev"), "failed first install must not invent a previous version")

	var prevDuringRetry bool
	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFiles("v2", "listen 82"),
		Health:     &HealthCheck{Type: "exec", Command: []string{"false"}, Period: time.Millisecond, Failures: 1},
		BeforeUp: func(context.Context) error {
			_, statErr := os.Stat(filepath.Join(instanceDir, ".opsx-prev"))
			prevDuringRetry = statErr == nil
			return nil
		},
	})
	require.Error(t, err)
	require.False(t, prevDuringRetry, "retry of a failed first install must keep first-install identity")
	require.NoDirExists(t, filepath.Join(instanceDir, ".opsx-prev"), "failed first-install retry must not snapshot a never-healthy tree")
}

func TestSSHDeployComposeOldStyleInstallStillSnapshots(t *testing.T) {
	host := startLocalComposeSSH(t)
	instanceDir := host.instanceDir("web-own")
	writeReleaseTree(t, instanceDir, "v1", "listen 81")
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "conf"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "conf", "app.conf"), []byte("v1\n"), 0o644))

	client := host.dial(t)
	var prevCompose, prevConf string
	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files: append(releaseFiles("v2", "listen 82"), deploy.RenderedFile{
			Path: "conf/app.conf", Content: "v2\n", Mode: "0644",
		}),
		BeforeUp: func(context.Context) error {
			prevCompose = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml"))
			prevConf = readFile(t, filepath.Join(instanceDir, ".opsx-prev", "conf", "app.conf"))
			return nil
		},
	})
	require.NoError(t, err)
	require.Contains(t, prevCompose, "image: nginx:v1", "old-style successful install must still snapshot before overwrite")
	require.Equal(t, "v1\n", prevConf, "snapshot must include managed config directories")
}

func TestSSHDeployComposeUpgradeKeepsPrevForRollback(t *testing.T) {
	host := startLocalComposeSSH(t)
	host.imageIDs["nginx:v1"] = "sha256:aaa111"
	host.imageIDs["nginx:v2"] = "sha256:bbb222"
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v1", "listen 81", "v1\n"),
	})
	require.NoError(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-images.json")), "sha256:aaa111")

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v2", "listen 82", "v2\n"),
	})
	require.NoError(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v2")
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml")), "image: nginx:v1", "successful upgrade must keep the pre-update healthy release in .opsx-prev")
	require.Equal(t, "listen 81\n", readFile(t, filepath.Join(instanceDir, ".opsx-prev", "shared", "default.conf")))
	require.Equal(t, "v1\n", readFile(t, filepath.Join(instanceDir, ".opsx-prev", "conf", "app.conf")))
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", ".opsx-images.json")), "sha256:aaa111")
	require.NotContains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", ".opsx-images.json")), "sha256:bbb222")
	require.NotContains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml")), "image: nginx:v2")

	_, err = client.RollbackCompose(t.Context(), instanceDir)
	require.NoError(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v1", "RollbackCompose must restore the v1 compose file")
	require.Equal(t, "listen 81\n", readFile(t, filepath.Join(instanceDir, "shared", "default.conf")))
	require.Equal(t, "v1\n", readFile(t, filepath.Join(instanceDir, "conf", "app.conf")))
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-images.json")), "sha256:aaa111")
}

func TestSSHDeployComposeRollbackRemovesCandidateOnlyFiles(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v1", "listen 81", "v1\n"),
	})
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "shared", "data"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "shared", "data", "volume-marker"), []byte("keep-me"), 0o644))

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files: append(releaseFilesWithConf("v2", "listen 82", "v2\n"),
			deploy.RenderedFile{Path: "conf/v2-only.conf", Content: "candidate\n", Mode: "0644"},
			deploy.RenderedFile{Path: "extra/only-v2.txt", Content: "candidate-dir\n", Mode: "0644"},
			deploy.RenderedFile{Path: "shared/v2-only.conf", Content: "candidate-shared\n", Mode: "0644"},
		),
	})
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(instanceDir, "conf", "v2-only.conf"))
	require.DirExists(t, filepath.Join(instanceDir, "extra"))
	require.FileExists(t, filepath.Join(instanceDir, "shared", "v2-only.conf"))

	_, err = client.RollbackCompose(t.Context(), instanceDir)
	require.NoError(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v1")
	require.Equal(t, "v1\n", readFile(t, filepath.Join(instanceDir, "conf", "app.conf")))
	require.NoFileExists(t, filepath.Join(instanceDir, "conf", "v2-only.conf"), "rollback must remove candidate-only nested files")
	require.NoDirExists(t, filepath.Join(instanceDir, "extra"), "rollback must remove candidate-only directories")
	require.NoFileExists(t, filepath.Join(instanceDir, "shared", "v2-only.conf"), "rollback must remove candidate-only shared files")
	require.Equal(t, []byte("keep-me"), []byte(readFile(t, filepath.Join(instanceDir, "shared", "data", "volume-marker"))), "rollback must keep volume data")
}

func TestSSHDeployComposeKeepsOpsxAndReleasesOnActivateAndRestore(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v1", "listen 81", "v1\n"),
	})
	require.NoError(t, err)

	activeJSON := `{"instance":"web-own","version":"v1"}`
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, ".opsx"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, ".opsx", "active.json"), []byte(activeJSON), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "releases", "1.0.0-1"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "releases", "1.0.0-1", "SHA256SUMS"), []byte("keep-history\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "shared", "data"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "shared", "data", "volume-marker"), []byte("keep-me"), 0o644))

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files: append(releaseFilesWithConf("v2", "listen 82", "v2\n"),
			deploy.RenderedFile{Path: "conf/v2-only.conf", Content: "candidate\n", Mode: "0644"},
			deploy.RenderedFile{Path: "extra/only-v2.txt", Content: "candidate-dir\n", Mode: "0644"},
		),
	})
	require.NoError(t, err)
	require.Equal(t, activeJSON, readFile(t, filepath.Join(instanceDir, ".opsx", "active.json")), "activate must keep .opsx/active.json")
	require.Equal(t, "keep-history\n", readFile(t, filepath.Join(instanceDir, "releases", "1.0.0-1", "SHA256SUMS")), "activate must keep offline releases/ history")
	require.FileExists(t, filepath.Join(instanceDir, "conf", "v2-only.conf"))
	require.DirExists(t, filepath.Join(instanceDir, "extra"))
	require.Equal(t, "keep-me", readFile(t, filepath.Join(instanceDir, "shared", "data", "volume-marker")))
	_, err = os.Stat(filepath.Join(instanceDir, ".opsx-prev", ".opsx"))
	require.Error(t, err, "snapshot must not copy live .opsx into .opsx-prev")
	_, err = os.Stat(filepath.Join(instanceDir, ".opsx-prev", "releases"))
	require.Error(t, err, "snapshot must not copy live releases/ into .opsx-prev")

	_, err = client.RollbackCompose(t.Context(), instanceDir)
	require.NoError(t, err)
	require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v1")
	require.Equal(t, activeJSON, readFile(t, filepath.Join(instanceDir, ".opsx", "active.json")), "restore must keep .opsx/active.json")
	require.Equal(t, "keep-history\n", readFile(t, filepath.Join(instanceDir, "releases", "1.0.0-1", "SHA256SUMS")), "restore must keep offline releases/ history")
	require.NoFileExists(t, filepath.Join(instanceDir, "conf", "v2-only.conf"), "restore must still remove a candidate-only managed file")
	require.NoDirExists(t, filepath.Join(instanceDir, "extra"), "restore must still remove a candidate-only directory")
	require.Equal(t, "keep-me", readFile(t, filepath.Join(instanceDir, "shared", "data", "volume-marker")), "restore must keep volume data")
}

func TestSSHDeployComposeRemovesDroppedTopLevelDirectories(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files: append(releaseFilesWithConf("v1", "listen 81", "v1\n"),
			deploy.RenderedFile{Path: "legacy/old.conf", Content: "legacy\n", Mode: "0644"},
		),
	})
	require.NoError(t, err)
	require.DirExists(t, filepath.Join(instanceDir, "legacy"))

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v2", "listen 82", "v2\n"),
	})
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(instanceDir, "legacy"), "upgrade must remove top-level directories the new release no longer ships")
}

func TestSSHDeployComposeRemovesNestedManagedFiles(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files: append(releaseFilesWithConf("v1", "listen 81", "v1\n"), deploy.RenderedFile{
			Path: "conf/legacy.conf", Content: "legacy\n", Mode: "0644",
		}),
	})
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(instanceDir, "conf", "legacy.conf"))

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v2", "listen 82", "v2\n"),
	})
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(instanceDir, "conf", "legacy.conf"), "upgrade must remove nested managed files the new release no longer ships")
	require.Equal(t, "v2\n", readFile(t, filepath.Join(instanceDir, "conf", "app.conf")))
}

func TestSSHDeployComposeActivationFailureRestoresPrev(t *testing.T) {
	host := startLocalComposeSSH(t)
	client := host.dial(t)
	instanceDir := host.instanceDir("web-own")

	err := client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v1", "listen 81", "v1\n"),
	})
	require.NoError(t, err)

	err = client.DeployCompose(t.Context(), DeployInput{
		Instance:   "web-own",
		DeployRoot: host.deployRoot,
		Files:      releaseFilesWithConf("v2", "listen 82", "v2\n"),
		BeforeUp: func(context.Context) error {
			require.NoError(t, os.Chmod(filepath.Join(instanceDir, "docker-compose.yml"), 0))
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(instanceDir, "docker-compose.yml"), 0o600) })
			return nil
		},
	})
	require.Error(t, err, "activation failure must fail the deploy")
	require.NoError(t, os.Chmod(filepath.Join(instanceDir, "docker-compose.yml"), 0o600))
	require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v1", "failed activation must restore the previous healthy compose file")
	require.Equal(t, "v1\n", readFile(t, filepath.Join(instanceDir, "conf", "app.conf")))
	require.Contains(t, readFile(t, filepath.Join(instanceDir, ".opsx-prev", "docker-compose.yml")), "image: nginx:v1")
}

type localComposeSSH struct {
	deployRoot       string
	imageIDs         map[string]string
	projectImageJSON string
	requirePull      bool
	presentImages    map[string]bool
	inspectAfterPull []string
	pulledImages     []string
	composePSJSON    string
	inspectOverride  map[string]string
	srv              *mockSSHServer
}

func startLocalComposeSSH(t *testing.T) *localComposeSSH {
	t.Helper()
	root := t.TempDir()
	host := &localComposeSSH{
		deployRoot:       filepath.Join(root, "apps"),
		imageIDs:         map[string]string{"nginx:v1": "sha256:v1", "nginx:v2": "sha256:v2", "nginx:v3": "sha256:v3"},
		projectImageJSON: "[]",
		presentImages:    map[string]bool{},
	}
	require.NoError(t, os.MkdirAll(host.deployRoot, 0o755))
	host.srv = startMockSSHServer(t, "root", "pass123", func(cmd string, stdin []byte) (string, uint32) {
		if out, code, handled := host.handleDocker(cmd); handled {
			return out, code
		}
		c := exec.Command("sh", "-c", cmd)
		c.Stdin = bytes.NewReader(stdin)
		out, err := c.CombinedOutput()
		if err != nil {
			return string(out), 1
		}
		return string(out), 0
	})
	return host
}

func (h *localComposeSSH) instanceDir(instance string) string {
	return filepath.Join(h.deployRoot, instance)
}

func (h *localComposeSSH) dial(t *testing.T) *Client {
	t.Helper()
	client, _, err := Dial(t.Context(), ConnParams{
		Host: h.srv.host, Port: h.srv.port, User: "root", AuthType: "password", Password: "pass123",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func (h *localComposeSSH) handleDocker(cmd string) (string, uint32, bool) {
	switch {
	case strings.Contains(cmd, "docker load"):
		h.markComposeImagesPresent(cmd)
		return "Loaded\n", 0, true
	case strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "pull"):
		h.markComposeImagesPresent(cmd)
		return "Pulled\n", 0, true
	case strings.Contains(cmd, ".opsx-prev") && strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "up -d"):
		restore := cmd
		if i := strings.Index(cmd, "; cd "); i >= 0 {
			restore = cmd[:i]
		}
		out, err := exec.Command("sh", "-c", restore).CombinedOutput()
		if err != nil {
			return string(out), 1, true
		}
		return string(out) + "Started\n", 0, true
	case strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "up -d"):
		return "Started\n", 0, true
	case strings.Contains(cmd, "ps -a --format json"):
		if h.composePSJSON != "" {
			return h.composePSJSON, 0, true
		}
		return `{"Name":"web-1","Service":"web","State":"running","Status":"Up 1 minute (healthy)"}` + "\n", 0, true
	case strings.Contains(cmd, "images --format json"):
		return h.projectImageJSON + "\n", 0, true
	case strings.Contains(cmd, "config --images"):
		images, err := imagesFromComposeFile(composeFileFromCmd(cmd))
		if err != nil {
			return err.Error(), 1, true
		}
		if strings.Contains(cmd, "image inspect") {
			parts := make([]string, 0, len(images)*2)
			for _, img := range images {
				id, ok := h.lookupImageID(img)
				if !ok {
					return "image not found: " + img, 1, true
				}
				h.inspectAfterPull = append(h.inspectAfterPull, img)
				parts = append(parts, id, img)
			}
			return strings.Join(parts, "\n") + "\n", 0, true
		}
		return strings.Join(images, "\n") + "\n", 0, true
	case strings.Contains(cmd, "image inspect"):
		for ref := range h.imageIDs {
			if strings.Contains(cmd, ref) {
				if override, ok := h.inspectOverride[ref]; ok {
					return override + "\n", 0, true
				}
				id, ok := h.lookupImageID(ref)
				if !ok {
					return "image not found: " + ref, 1, true
				}
				return id + "\n", 0, true
			}
		}
		return "image not found", 1, true
	default:
		return "", 0, false
	}
}

func (h *localComposeSSH) lookupImageID(img string) (string, bool) {
	id, ok := h.imageIDs[img]
	if !ok {
		return "", false
	}
	if h.requirePull && !h.presentImages[img] {
		return "", false
	}
	return id, true
}

func (h *localComposeSSH) markComposeImagesPresent(cmd string) {
	images, err := imagesFromComposeFile(composeFileFromCmd(cmd))
	if err != nil {
		return
	}
	if h.presentImages == nil {
		h.presentImages = map[string]bool{}
	}
	for _, img := range images {
		h.presentImages[img] = true
		h.pulledImages = append(h.pulledImages, img)
	}
}

func (h *localComposeSSH) imageWasPulled(img string) bool {
	for _, got := range h.pulledImages {
		if got == img {
			return true
		}
	}
	return false
}

func (h *localComposeSSH) pulledBeforeInspect(img string) bool {
	if !h.imageWasPulled(img) {
		return false
	}
	for _, got := range h.inspectAfterPull {
		if got == img {
			return true
		}
	}
	return false
}

func imagesFromComposeFile(composeFile string) ([]string, error) {
	body, err := os.ReadFile(composeFile)
	if err != nil {
		return nil, err
	}
	var images []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "image:") {
			images = append(images, strings.TrimSpace(strings.TrimPrefix(line, "image:")))
		}
	}
	return images, nil
}

func composeFileFromCmd(cmd string) string {
	const flag = "compose -f "
	i := strings.Index(cmd, flag)
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(cmd[i+len(flag):])
	if strings.HasPrefix(rest, "'") {
		rest = rest[1:]
		if j := strings.Index(rest, "'"); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	if j := strings.IndexAny(rest, " \t"); j >= 0 {
		return rest[:j]
	}
	return rest
}

func releaseFiles(version, shared string) []deploy.RenderedFile {
	return []deploy.RenderedFile{
		{Path: "docker-compose.yml", Content: composeFor(version), Mode: "0600"},
		{Path: "shared/default.conf", Content: shared + "\n", Mode: "0644"},
	}
}

func releaseFilesWithConf(version, shared, conf string) []deploy.RenderedFile {
	return append(releaseFiles(version, shared), deploy.RenderedFile{
		Path: "conf/app.conf", Content: conf, Mode: "0644",
	})
}

func composeFor(version string) string {
	return "services:\n  web:\n    image: nginx:" + version + "\n"
}

func writeReleaseTree(t *testing.T, instanceDir, version, shared string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "shared"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "docker-compose.yml"), []byte(composeFor(version)), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "shared", "default.conf"), []byte(shared+"\n"), 0o644))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func TestRollbackAndVerify(t *testing.T) {
	health := &HealthCheck{Type: "exec", Command: []string{"true"}, Failures: 1, Period: time.Millisecond}

	deployHealthy := func(t *testing.T, host *localComposeSSH, client *Client, instance, version, shared string) string {
		t.Helper()
		err := client.DeployCompose(t.Context(), DeployInput{
			Instance:   instance,
			DeployRoot: host.deployRoot,
			Files:      releaseFiles(version, shared),
			Health:     health,
		})
		require.NoError(t, err)
		return host.instanceDir(instance)
	}

	t.Run("successful restore and verify", func(t *testing.T) {
		host := startLocalComposeSSH(t)
		client := host.dial(t)
		instanceDir := deployHealthy(t, host, client, "web-rb", "v1", "listen 81")
		err := client.DeployCompose(t.Context(), DeployInput{
			Instance:   "web-rb",
			DeployRoot: host.deployRoot,
			Files:      releaseFiles("v2", "listen 82"),
			Health:     health,
		})
		require.NoError(t, err)
		require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v2")

		require.NoError(t, client.RollbackAndVerify(t.Context(), instanceDir, nil))
		require.Contains(t, readFile(t, filepath.Join(instanceDir, "docker-compose.yml")), "image: nginx:v1")
		require.Equal(t, "listen 81\n", readFile(t, filepath.Join(instanceDir, "shared", "default.conf")))
		require.FileExists(t, filepath.Join(instanceDir, ".opsx-healthy"))
	})

	t.Run("probe failure", func(t *testing.T) {
		host := startLocalComposeSSH(t)
		client := host.dial(t)
		instanceDir := deployHealthy(t, host, client, "web-probe", "v1", "listen 81")
		err := client.DeployCompose(t.Context(), DeployInput{
			Instance:   "web-probe",
			DeployRoot: host.deployRoot,
			Files:      releaseFiles("v2", "listen 82"),
			Health:     health,
		})
		require.NoError(t, err)

		bad := &HealthCheck{Type: "exec", Command: []string{"false"}, Failures: 1, Period: time.Millisecond}
		err = client.RollbackAndVerify(t.Context(), instanceDir, bad)
		require.Error(t, err)
		require.Contains(t, err.Error(), "rollback health")
	})

	t.Run("runtime failure", func(t *testing.T) {
		host := startLocalComposeSSH(t)
		client := host.dial(t)
		instanceDir := deployHealthy(t, host, client, "web-runtime", "v1", "listen 81")
		err := client.DeployCompose(t.Context(), DeployInput{
			Instance:   "web-runtime",
			DeployRoot: host.deployRoot,
			Files:      releaseFiles("v2", "listen 82"),
			Health:     health,
		})
		require.NoError(t, err)
		host.composePSJSON = `{"Name":"web-1","Service":"web","State":"exited","Status":"Exited (1)"}` + "\n"

		err = client.RollbackAndVerify(t.Context(), instanceDir, health)
		require.Error(t, err)
		require.Contains(t, err.Error(), "rollback runtime")
	})

	t.Run("identity failure", func(t *testing.T) {
		host := startLocalComposeSSH(t)
		client := host.dial(t)
		instanceDir := deployHealthy(t, host, client, "web-ident", "v1", "listen 81")
		err := client.DeployCompose(t.Context(), DeployInput{
			Instance:   "web-ident",
			DeployRoot: host.deployRoot,
			Files:      releaseFiles("v2", "listen 82"),
			Health:     health,
		})
		require.NoError(t, err)
		host.inspectOverride = map[string]string{"nginx:v1": "sha256:deadbeef"}

		err = client.RollbackAndVerify(t.Context(), instanceDir, health)
		require.Error(t, err)
		require.Contains(t, err.Error(), "rollback identity")
	})
}
