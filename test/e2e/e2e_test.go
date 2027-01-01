//go:build e2e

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

// Package e2e exercises the opsx and opsx-agent command lines in process:
// server start, token creation, agent join, online status, revocation and
// graceful shutdown. See doc.go for how to run this package.
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// syncBuffer is a concurrency-safe buffer used to capture the output of
// commands running in other goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runServerCLI executes a fresh opsx command with the given arguments,
// capturing stdout in out.
func runServerCLI(t *testing.T, out io.Writer, args ...string) error {
	t.Helper()
	cmd := cli.NewServerCommand()
	cmd.SetArgs(args)
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	return cmd.Execute()
}

// nodeView mirrors the JSON emitted by "opsx node list --json".
type nodeView struct {
	ID            string     `json:"id"`
	Hostname      string     `json:"hostname"`
	Group         string     `json:"group"`
	Status        string     `json:"status"`
	LastSeen      *time.Time `json:"last_seen"`
	AgentVersion  string     `json:"agent_version"`
	SuspectedCopy bool       `json:"suspected_copy"`
	Outdated      bool       `json:"outdated"`
}

// listNodes runs "opsx node list --json" and decodes the result.
func listNodes(t *testing.T, dataDir string) ([]nodeView, error) {
	t.Helper()
	var buf bytes.Buffer
	if err := runServerCLI(t, &buf, "node", "list", "--data-dir", dataDir, "--json"); err != nil {
		return nil, err
	}
	var nodes []nodeView
	if err := json.Unmarshal(buf.Bytes(), &nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

// parseNodeID extracts the node ID printed by "opsx-agent join".
func parseNodeID(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if id, ok := strings.CutPrefix(line, "节点 ID: "); ok {
			return strings.TrimSpace(id)
		}
	}
	return ""
}

// freePort reserves an ephemeral port and releases it again.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

// startMonitorAgent runs the joined agent with a private execution listener.
// The run CLI starts os.Args[0] as its exec child, which in a Go test
// would launch the test suite again.
func startMonitorAgent(t *testing.T, configPath string, metricsInterval time.Duration) (*syncBuffer, func()) {
	t.Helper()
	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.StateDir = filepath.Dir(configPath)
	cfg.PolicyFile = filepath.Join(cfg.StateDir, "policy.yaml")
	require.NoError(t, agent.SaveConfig(configPath, cfg))
	policy, err := agent.LoadPolicy(cfg.PolicyFile)
	require.NoError(t, err)
	require.Equal(t, agent.ModeMonitor, policy.Mode)

	ctx, cancel := context.WithCancel(t.Context())
	log := &syncBuffer{}
	opts := startLocalExec(t, ctx, agent.Options{
		Config:           cfg,
		ConfigPath:       configPath,
		Policy:           policy,
		Timing:           wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval:  metricsInterval,
		WALDir:           filepath.Join(cfg.StateDir, "wal"),
		ArtifactCacheDir: filepath.Join(cfg.StateDir, "cache"),
		Logger:           slog.New(slog.NewTextHandler(log, nil)),
	})
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, opts) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err, "agent run: %s", log.String())
		case <-time.After(5 * time.Second):
			t.Error("agent run did not return within 5s of cancellation")
		}
	})
	t.Cleanup(stop)
	return log, stop
}

// TestEndToEnd walks the full lifecycle with an in-process agent:
// server start → token create → agent join → agent run → node online →
// node delete → agent revoked → graceful shutdown.
func TestEndToEnd(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	serverDir := t.TempDir()
	agentDir := t.TempDir()
	masterKeyFile := filepath.Join(serverDir, "master.key")

	// 1. Run the control plane in a goroutine with fast test timings.
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	srvCmd := cli.NewServerCommand()
	srvCmd.SetArgs([]string{"server",
		"--data-dir", serverDir,
		"--listen", addr,
		"--advertise", "127.0.0.1",
		"--master-key-file", masterKeyFile,
		"--deny-sweep-interval", "200ms",
		"--heartbeat-interval", "100ms",
	})
	srvCmd.SetOut(io.Discard)
	srvCmd.SetErr(io.Discard)
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvCmd.ExecuteContext(srvCtx) }()

	// Wait until the enrollment endpoint answers over TLS.
	readyClient := &http.Client{
		Timeout: 500 * time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // readiness probe only
				MinVersion:         tls.VersionTLS13,
			},
		},
	}
	require.Eventually(t, func() bool {
		resp, err := readyClient.Get("https://" + addr + "/api/v1/agent/ca")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 50*time.Millisecond, "control plane did not become ready")

	// 2. token create prints token, CA fingerprint and the join command.
	var tokenOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &tokenOut, "token", "create", "--data-dir", serverDir))
	lines := strings.Split(strings.TrimSpace(tokenOut.String()), "\n")
	require.Len(t, lines, 3, "token create must print exactly three lines")
	token, pin, joinCmd := lines[0], lines[1], lines[2]
	require.Contains(t, token, ".")
	require.True(t, strings.HasPrefix(pin, "sha256:"), "fingerprint %q", pin)
	require.Contains(t, joinCmd, "opsx-agent join --server https://127.0.0.1")
	require.Contains(t, joinCmd, "--token "+token)
	require.Contains(t, joinCmd, "--ca-pin sha256:")

	// 3. Join using the token and pin from step 2 (the advertised address
	// carries no port, so dial the actual test port).
	configPath := filepath.Join(agentDir, "agent.yaml")
	pkiDir := filepath.Join(agentDir, "pki")
	var joinOut bytes.Buffer
	joinCmdObj := cli.NewAgentCommand()
	joinCmdObj.SetArgs([]string{"join",
		"--server", "https://" + addr,
		"--token", token,
		"--ca-pin", pin,
		"--config", configPath,
		"--pki-dir", pkiDir,
	})
	joinCmdObj.SetOut(&joinOut)
	joinCmdObj.SetErr(io.Discard)
	require.NoError(t, joinCmdObj.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID, "join output must contain the node ID: %q", joinOut.String())

	// 4. Run the agent with the same heartbeat interval.
	agentLog, stopAgent := startMonitorAgent(t, configPath, 0)

	// 5. The node becomes online within 5 seconds.
	require.Eventually(t, func() bool {
		nodes, err := listNodes(t, serverDir)
		if err != nil {
			return false
		}
		for _, n := range nodes {
			if n.ID == nodeID {
				return n.Status == "online"
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "node %s never became online", nodeID)

	// 6. Delete the node: it disappears from the list and the agent logs
	// that it has been revoked.
	require.NoError(t, runServerCLI(t, io.Discard,
		"node", "delete", nodeID, "--data-dir", serverDir, "--reason", "e2e 测试吊销"))
	require.Eventually(t, func() bool {
		nodes, err := listNodes(t, serverDir)
		return err == nil && len(nodes) == 0
	}, 2*time.Second, 50*time.Millisecond, "node list not empty after delete")
	require.Eventually(t, func() bool {
		return strings.Contains(agentLog.String(), "已被吊销")
	}, 5*time.Second, 100*time.Millisecond, "agent never logged revocation")

	// 7. Both the agent and server must stop within 5 seconds each.
	stopAgent()
	srvCancel()
	select {
	case err := <-srvDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return within 5s of cancellation")
	}
}

// TestTokenCreateWithoutRunningServer verifies that token creation only
// needs an initialized data directory, not a running control plane (and
// no master key).
func TestTokenCreateWithoutRunningServer(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	dir := t.TempDir()
	srv, err := server.New(context.Background(), server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Close())

	var buf bytes.Buffer
	require.NoError(t, runServerCLI(t, &buf,
		"token", "create", "--data-dir", dir, "--group", "g1", "--ttl", "30m"))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 3)
	token, pin, joinCmd := lines[0], lines[1], lines[2]
	require.Contains(t, token, ".")
	require.True(t, strings.HasPrefix(pin, "sha256:"))
	require.Contains(t, joinCmd, "opsx-agent join --server https://127.0.0.1")
	require.Contains(t, joinCmd, "--token "+token)
	require.Contains(t, joinCmd, "--ca-pin "+pin)

	// The token was persisted with the requested group and TTL.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	id, _, ok := strings.Cut(token, ".")
	require.True(t, ok)
	tok, err := st.GetJoinToken(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, "g1", tok.Group)
	require.Nil(t, tok.UsedAt)
	require.WithinDuration(t, time.Now().Add(30*time.Minute), tok.ExpiresAt, time.Minute)
}
