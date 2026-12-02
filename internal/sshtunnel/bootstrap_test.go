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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestBootstrapHelpers(t *testing.T) {
	arch, err := mapLinuxArch("x86_64")
	require.NoError(t, err)
	require.Equal(t, "amd64", arch)

	arch, err = mapLinuxArch("aarch64")
	require.NoError(t, err)
	require.Equal(t, "arm64", arch)

	arch, err = mapLinuxArch("loongarch64")
	require.NoError(t, err)
	require.Equal(t, "loong64", arch)

	_, err = mapLinuxArch("mips")
	require.Error(t, err)

	require.Equal(t, `'abc'\''def'`, shellQuote("abc'def"))
	require.Equal(t, "node-1234", parseJoinedNodeID("节点 ID: node-1234\n提示..."))

	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "agent-binaries")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	binPath := filepath.Join(binDir, "opsx-agent-linux-amd64")
	require.NoError(t, os.WriteFile(binPath, []byte("ELF-dummy"), 0o755))
	got, err := ResolveAgentBinary(dataDir, "amd64")
	require.NoError(t, err)
	require.Equal(t, binPath, got)
}

func TestBootstrapAgentOverSSH(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "pass123" {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	fakeBinary := []byte("FAKE-OPSX-AGENT-BINARY-BYTES")
	wantSum := sha256.Sum256(fakeBinary)
	wantHex := hex.EncodeToString(wantSum[:])

	var receivedCmds []string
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
							receivedCmds = append(receivedCmds, p.Cmd)
							var out string
							switch {
							case strings.Contains(p.Cmd, "uname -s"):
								out = "Linux\nx86_64\n"
							case strings.Contains(p.Cmd, "cat >"):
								gotBytes, _ := io.ReadAll(channel)
								sum := sha256.Sum256(gotBytes)
								out = hex.EncodeToString(sum[:]) + "  /tmp/bin\n"
							case strings.Contains(p.Cmd, " install"):
								out = "agent 已安装\n"
							case strings.Contains(p.Cmd, " join "):
								out = "节点 ID: node-tx-999\ntoken-echo=secret-join-tok\n"
							case strings.Contains(p.Cmd, "systemctl"):
								out = "active\n"
							}
							_, _ = channel.Write([]byte(out))
							_ = channel.CloseWrite()
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: 0}))
							return
						}
					}(ch, chReqs)
				}
			}(raw)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	var streamed []BootstrapEvent
	res, err := BootstrapAgent(context.Background(), BootstrapOptions{
		SSHHost:           host,
		SSHPort:           port,
		SSHUser:           "root",
		AuthType:          "password",
		Password:          "pass123",
		ServerURL:         "https://127.0.0.1:18443",
		Token:             "secret-join-tok",
		CAPin:             "sha256:abcdef",
		EnablePortForward: true,
		EnableTerminal:    true,
		BinaryProvider: func(arch string) (io.ReadCloser, string, error) {
			require.Equal(t, "amd64", arch)
			return io.NopCloser(bytes.NewReader(fakeBinary)), "test-binary", nil
		},
		OnEvent: func(ev BootstrapEvent) {
			streamed = append(streamed, ev)
		},
	})
	require.NoError(t, err)
	require.Equal(t, "amd64", res.Arch)
	require.Equal(t, "node-tx-999", res.NodeID)
	require.Equal(t, ssh.FingerprintSHA256(hostSigner.PublicKey()), res.HostKeyFingerprint)
	require.Len(t, res.Steps, 6)
	require.Contains(t, res.Steps[2].Output, wantHex[:12])
	// Join token must be redacted from returned output.
	require.NotContains(t, res.Steps[4].Output, "secret-join-tok")
	// Real-time progress events must include both running and ok transitions.
	require.GreaterOrEqual(t, len(streamed), 12)
}
