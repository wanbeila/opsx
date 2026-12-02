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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type testSSHServer struct {
	addr        string
	hostFP      string
	remoteBound chan string
	closeFn     func()
}

func startTestSSHServer(t *testing.T, wantUser, wantPass string, allowedPub ssh.PublicKey) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass && wantPass != "" {
				return nil, nil
			}
			return nil, io.EOF
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == wantUser && allowedPub != nil && string(key.Marshal()) == string(allowedPub.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	boundCh := make(chan string, 4)
	done := make(chan struct{})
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
				go func() {
					for nc := range chans {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}()

				var fwdListeners []net.Listener
				defer func() {
					for _, fl := range fwdListeners {
						_ = fl.Close()
					}
				}()

				for req := range reqs {
					switch req.Type {
					case "keepalive@openssh.com":
						_ = req.Reply(true, nil)
					case "tcpip-forward":
						var payload struct {
							Addr string
							Port uint32
						}
						if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
							_ = req.Reply(false, nil)
							continue
						}
						fl, err := net.Listen("tcp", net.JoinHostPort(payload.Addr, strconv.Itoa(int(payload.Port))))
						if err != nil {
							_ = req.Reply(false, nil)
							continue
						}
						fwdListeners = append(fwdListeners, fl)
						actualPort := fl.Addr().(*net.TCPAddr).Port
						select {
						case boundCh <- fl.Addr().String():
						default:
						}
						var resp struct{ Port uint32 }
						resp.Port = uint32(actualPort)
						_ = req.Reply(true, ssh.Marshal(&resp))

						go func(listener net.Listener, bindAddr string, bindPort uint32) {
							for {
								rc, err := listener.Accept()
								if err != nil {
									return
								}
								go func(inConn net.Conn) {
									defer inConn.Close()
									origAddr := inConn.RemoteAddr().(*net.TCPAddr)
									openPayload := ssh.Marshal(struct {
										ConnectedAddr  string
										ConnectedPort  uint32
										OriginatorAddr string
										OriginatorPort uint32
									}{
										ConnectedAddr:  bindAddr,
										ConnectedPort:  bindPort,
										OriginatorAddr: origAddr.IP.String(),
										OriginatorPort: uint32(origAddr.Port),
									})
									ch, chReqs, err := sc.OpenChannel("forwarded-tcpip", openPayload)
									if err != nil {
										return
									}
									defer ch.Close()
									go ssh.DiscardRequests(chReqs)
									go func() {
										_, _ = io.Copy(ch, inConn)
										_ = ch.CloseWrite()
									}()
									_, _ = io.Copy(inConn, ch)
								}(rc)
							}
						}(fl, payload.Addr, uint32(actualPort))
					default:
						_ = req.Reply(false, nil)
					}
				}
			}(raw)
		}
	}()

	srv := &testSSHServer{
		addr:        ln.Addr().String(),
		hostFP:      ssh.FingerprintSHA256(hostSigner.PublicKey()),
		remoteBound: boundCh,
		closeFn: func() {
			close(done)
			_ = ln.Close()
		},
	}
	t.Cleanup(srv.closeFn)
	return srv
}

func TestManagerReverseTunnelForwardsTrafficAndPinsHostKey(t *testing.T) {
	// Local "control plane" echo server.
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer localLn.Close()
	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err == nil && n > 0 {
					_, _ = conn.Write(append([]byte("cp:"), buf[:n]...))
				}
			}(c)
		}
	}()

	// Client ed25519 key for key auth.
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sshPub, err := ssh.NewPublicKey(cliPub)
	require.NoError(t, err)
	keyBlock, err := ssh.MarshalPrivateKey(cliPriv, "")
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(keyBlock))

	sshSrv := startTestSSHServer(t, "ops", "secret123", sshPub)
	host, portStr, err := net.SplitHostPort(sshSrv.addr)
	require.NoError(t, err)
	sshPort, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	mgr := NewManager(func() string { return localLn.Addr().String() })
	t.Cleanup(mgr.Close)

	// Wrong host key fingerprint is rejected immediately.
	_, err = mgr.Start(context.Background(), StartOptions{
		SSHHost:            host,
		SSHPort:            sshPort,
		SSHUser:            "ops",
		AuthType:           "password",
		Password:           "secret123",
		HostKeyFingerprint: "SHA256:wrongfingerprint",
		RemoteBindPort:     19443,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "指纹不匹配")

	// Start with ed25519 key auth and a free remote port.
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	remotePort := freeLn.Addr().(*net.TCPAddr).Port
	require.NoError(t, freeLn.Close())

	view, err := mgr.Start(context.Background(), StartOptions{
		Name:           "tencent-test",
		SSHHost:        host,
		SSHPort:        sshPort,
		SSHUser:        "ops",
		AuthType:       "key",
		PrivateKeyPEM:  keyPEM,
		RemoteBindPort: remotePort,
		CreatedBy:      "admin",
	})
	require.NoError(t, err)
	require.Equal(t, "connected", view.Status)
	require.Equal(t, sshSrv.hostFP, view.HostKeyFingerprint)
	require.Equal(t, "https://127.0.0.1:"+strconv.Itoa(remotePort), view.RemoteServerURL)

	// Connect to the remote reverse listener (simulating opsx-agent on Tencent Cloud).
	conn, err := net.DialTimeout("tcp", view.RemoteBindAddr, 3*time.Second)
	require.NoError(t, err)
	_, err = conn.Write([]byte("hello-from-cloud"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "cp:hello-from-cloud", string(buf[:n]))
	require.NoError(t, conn.Close())

	require.Eventually(t, func() bool {
		list := mgr.List()
		return len(list) == 1 && list[0].TotalConns >= 1 && list[0].BytesIn > 0 && list[0].BytesOut > 0
	}, 2*time.Second, 20*time.Millisecond)

	require.NoError(t, mgr.Stop(view.ID))
	require.Empty(t, mgr.List())
}
