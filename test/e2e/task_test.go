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

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// taskEnv is a running control plane with an initialized admin session
// and a joined (but not yet running) agent, ready for task tests.
type taskEnv struct {
	srv      *server.Server
	base     string
	client   *http.Client
	csrf     string
	nodeID   string
	agentDir string
	cfg      agent.Config
}

// startTaskEnv boots a control plane with fast test timings, completes
// init → login → join-token creation through the management API and
// joins an agent via the CLI (the same flow as TestFullAdminWorkflow).
func startTaskEnv(t *testing.T) *taskEnv {
	t.Helper()
	t.Setenv("OPSX_MASTER_KEY", "")

	serverDir := t.TempDir()
	agentDir := t.TempDir()

	srv, err := server.New(context.Background(), server.Options{
		DataDir:       serverDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(serverDir, "master.key"),
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + srv.Addr()

	client := initFlowClient(t)

	// Initialize the admin account and log in for a session + CSRF token.
	resp, body := postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": srv.InitToken(), "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)
	resp, body = postJSON(t, client, base+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login: %s", body)
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &loginResp))
	require.Len(t, loginResp.CSRFToken, 64)

	// Create a one-time join token and join the agent with its CA pin.
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", loginResp.CSRFToken,
		map[string]string{"group": "e2e-task", "ttl": "1h"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "create token: %s", body)
	var tokenResp struct {
		Token         string `json:"token"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tokenResp))

	configPath := filepath.Join(agentDir, "agent.yaml")
	var joinOut syncBuffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", base,
		"--token", tokenResp.Token,
		"--ca-pin", tokenResp.CAFingerprint,
		"--config", configPath,
		"--pki-dir", filepath.Join(agentDir, "pki"),
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID, "join output must contain the node ID: %q", joinOut.String())

	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.PolicyFile = filepath.Join(agentDir, "policy.yaml")
	cfg.StateDir = agentDir
	require.NoError(t, agent.SaveConfig(configPath, cfg))

	return &taskEnv{
		srv:      srv,
		base:     base,
		client:   client,
		csrf:     loginResp.CSRFToken,
		nodeID:   nodeID,
		agentDir: agentDir,
		cfg:      cfg,
	}
}

// runAgent starts agent.Run in manage mode with workDir as the only
// writable path prefix, waits until the node is online and registers a
// cleanup that stops the agent before the control plane shuts down.
// servers overrides the configured control-plane URLs (used to route the
// connection through a cuttable proxy); nil keeps the join-time URLs.
// The returned buffer captures the agent log for failure diagnostics.
func (e *taskEnv) runAgent(t *testing.T, workDir string, servers []string) *syncBuffer {
	t.Helper()
	cfg := e.cfg
	if len(servers) > 0 {
		cfg.Servers = servers
	}

	agentCtx, agentCancel := context.WithCancel(context.Background())
	agentLog := &syncBuffer{}
	agentDone := make(chan error, 1)
	opts := agent.Options{
		Config: cfg,
		Policy: agent.Policy{
			Mode:  agent.ModeManage,
			Paths: agent.Paths{Writable: []string{workDir}},
		},
		Timing:          wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval: time.Hour,
		WALDir:          filepath.Join(e.agentDir, "wal"),
		Logger:          slog.New(slog.NewTextHandler(agentLog, nil)),
	}
	opts = startLocalExec(t, agentCtx, opts)
	go func() {
		agentDone <- agent.Run(agentCtx, opts)
	}()
	t.Cleanup(func() {
		agentCancel()
		select {
		case err := <-agentDone:
			require.NoError(t, err, "agent run: %s", agentLog.String())
		case <-time.After(5 * time.Second):
			t.Error("agent run did not return within 5s of cancellation")
		}
	})

	require.Eventually(t, func() bool {
		resp, body := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/nodes", "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var parsed struct {
			Nodes []adminNodeEntry `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return false
		}
		for _, n := range parsed.Nodes {
			if n.ID == e.nodeID && n.Status == "online" {
				return true
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "node %s never became online", e.nodeID)
	return agentLog
}

// e2eTaskStep is one step of a POST /api/v1/tasks body.
type e2eTaskStep struct {
	ID             string         `json:"id"`
	IdempotencyKey string         `json:"idempotency_key"`
	Module         string         `json:"module"`
	Args           map[string]any `json:"args"`
	TimeoutSeconds int64          `json:"timeout_seconds,omitempty"`
}

// e2eTask mirrors the task object of management API responses.
type e2eTask struct {
	ID       string `json:"id"`
	NodeID   string `json:"node_id"`
	Instance string `json:"instance"`
	Status   string `json:"status"`
}

// e2eTaskEvent mirrors one event of GET /api/v1/tasks/{id}.
type e2eTaskEvent struct {
	TaskID  string          `json:"task_id"`
	StepID  string          `json:"step_id"`
	Seq     int64           `json:"seq"`
	Type    string          `json:"type"`
	Message string          `json:"message"`
	Result  json.RawMessage `json:"result"`
}

// fileWriteStep builds a file.write step writing content to path.
func fileWriteStep(id, key, path, content string) e2eTaskStep {
	return e2eTaskStep{
		ID:             id,
		IdempotencyKey: key,
		Module:         "file.write",
		Args:           map[string]any{"path": path, "content": content},
		TimeoutSeconds: 10,
	}
}

// taskCreate posts a new task and returns the created task (201).
func taskCreate(t *testing.T, e *taskEnv, instance string, steps []e2eTaskStep) e2eTask {
	t.Helper()
	resp, body := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/tasks", e.csrf,
		map[string]any{"node_id": e.nodeID, "instance": instance, "steps": steps})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create task: %s", body)
	var parsed struct {
		Task e2eTask `json:"task"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &parsed))
	require.NotEmpty(t, parsed.Task.ID)
	return parsed.Task
}

// taskGet reads a task with its events (200).
func taskGet(t *testing.T, e *taskEnv, id string) (e2eTask, []e2eTaskEvent) {
	t.Helper()
	resp, body := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/tasks/"+id, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "get task: %s", body)
	var parsed struct {
		Task   e2eTask        `json:"task"`
		Events []e2eTaskEvent `json:"events"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &parsed))
	return parsed.Task, parsed.Events
}

// taskWaitStatus polls until the task reaches the wanted status and
// returns the task plus its events at that point.
func taskWaitStatus(t *testing.T, e *taskEnv, id, want string, timeout time.Duration) (e2eTask, []e2eTaskEvent) {
	t.Helper()
	var task e2eTask
	var events []e2eTaskEvent
	require.Eventually(t, func() bool {
		task, events = taskGet(t, e, id)
		return task.Status == want
	}, timeout, 50*time.Millisecond, "task %s never reached status %q (last %q)", id, want, task.Status)
	return task, events
}

// requireSeqUnbroken asserts the events carry exactly the seqs 1..N in
// order: no duplicates and no gaps (replayed events must deduplicate).
func requireSeqUnbroken(t *testing.T, events []e2eTaskEvent) {
	t.Helper()
	require.NotEmpty(t, events)
	for i, ev := range events {
		require.Equal(t, int64(i+1), ev.Seq, "event %d must carry seq %d, got %d", i, i+1, ev.Seq)
	}
}

// stepResult decodes the {"path","sha256"} result of a file.write step.
type stepResult struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// requireFileWriteEvents checks the event stream of a succeeded
// two-step file.write task: unbroken seqs, task_started first,
// task_succeeded last, and a step_succeeded per step whose result hash
// matches the written content.
func requireFileWriteEvents(t *testing.T, events []e2eTaskEvent, steps []e2eTaskStep, contents []string) {
	t.Helper()
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_succeeded", events[len(events)-1].Type)
	for i, step := range steps {
		var succeeded *e2eTaskEvent
		var started, logged bool
		for j := range events {
			ev := &events[j]
			if ev.StepID != step.ID {
				continue
			}
			switch ev.Type {
			case "step_started":
				started = true
			case "log":
				logged = true
			case "step_succeeded":
				succeeded = ev
			}
		}
		require.True(t, started, "step %s must have a step_started event", step.ID)
		require.True(t, logged, "step %s must have a log event", step.ID)
		require.NotNil(t, succeeded, "step %s must have a step_succeeded event", step.ID)
		var result stepResult
		require.NoError(t, json.Unmarshal(succeeded.Result, &result))
		require.Equal(t, step.Args["path"], result.Path)
		sum := sha256.Sum256([]byte(contents[i]))
		require.Equal(t, hex.EncodeToString(sum[:]), result.SHA256, "step %s result hash", step.ID)
	}
}

// TestTaskEndToEnd walks the full task lifecycle over the management
// API against a real control plane and a manage-mode agent: create a
// two-step file.write task → succeeded within 5s with correct file
// contents and complete events → a long-running task locks its instance
// (second create yields 409) → cancel yields cancelled → the terminal
// task releases the lock so a new task on the same instance succeeds.
func TestTaskEndToEnd(t *testing.T) {
	e := startTaskEnv(t)
	workDir := t.TempDir()
	e.runAgent(t, workDir, nil)

	// 1. A two-step file.write task (cross-platform, no shell needed).
	firstPath := filepath.Join(workDir, "hello.txt")
	secondPath := filepath.Join(workDir, "sub", "second.txt")
	const firstContent = "你好，opsx 任务引擎"
	const secondContent = "step two"
	steps := []e2eTaskStep{
		fileWriteStep("s1", "key-1", firstPath, firstContent),
		fileWriteStep("s2", "key-2", secondPath, secondContent),
	}
	created := taskCreate(t, e, "app", steps)
	require.Equal(t, e.nodeID, created.NodeID)
	require.Equal(t, "app", created.Instance)

	// 2. The task succeeds within 5 seconds; both files carry the exact
	// content and the event stream is complete with matching hashes.
	task, events := taskWaitStatus(t, e, created.ID, "succeeded", 5*time.Second)
	require.Equal(t, created.ID, task.ID)
	blob, err := os.ReadFile(firstPath)
	require.NoError(t, err)
	require.Equal(t, firstContent, string(blob))
	blob, err = os.ReadFile(secondPath)
	require.NoError(t, err)
	require.Equal(t, secondContent, string(blob))
	requireFileWriteEvents(t, events, steps, []string{firstContent, secondContent})

	// 3. Instance lock: a long-running health.wait task (probing a port
	// nobody listens on) holds the "app" lock; a second task on the same
	// instance is rejected with 409 while it runs.
	deadAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	longTask := taskCreate(t, e, "app", []e2eTaskStep{{
		ID:             "wait",
		IdempotencyKey: "wait-key",
		Module:         "health.wait",
		Args: map[string]any{
			"type": "tcp", "addr": deadAddr,
			"period": "200ms", "timeout": "30s", "failures": 100000,
		},
		TimeoutSeconds: 60,
	}})
	taskWaitStatus(t, e, longTask.ID, "running", 5*time.Second)

	resp, body := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/tasks", e.csrf,
		map[string]any{
			"node_id":  e.nodeID,
			"instance": "app",
			"steps":    []e2eTaskStep{fileWriteStep("x1", "x-key", filepath.Join(workDir, "locked.txt"), "nope")},
		})
	require.Equal(t, http.StatusConflict, resp.StatusCode, "second task on locked instance: %s", body)

	// 4. Cancelling the long task yields 204 and the task ends cancelled
	// with a task_cancelled event.
	resp, body = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/tasks/"+longTask.ID+"/cancel", e.csrf, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "cancel task: %s", body)
	_, events = taskWaitStatus(t, e, longTask.ID, "cancelled", 5*time.Second)
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_cancelled", events[len(events)-1].Type)

	// 5. The terminal task released the instance lock: a new task on the
	// same instance is accepted and succeeds.
	afterPath := filepath.Join(workDir, "after-cancel.txt")
	const afterContent = "lock released"
	afterSteps := []e2eTaskStep{fileWriteStep("a1", "a-key", afterPath, afterContent)}
	afterTask := taskCreate(t, e, "app", afterSteps)
	_, events = taskWaitStatus(t, e, afterTask.ID, "succeeded", 5*time.Second)
	blob, err = os.ReadFile(afterPath)
	require.NoError(t, err)
	require.Equal(t, afterContent, string(blob))
	requireFileWriteEvents(t, events, afterSteps, []string{afterContent})
}

// taskCutProxy is a TCP proxy in front of the control plane whose live
// connections can be dropped abruptly (cut) and whose acceptance can be
// paused so the agent cannot reconnect until resume. It simulates a
// network outage without touching the agent's graceful-shutdown path.
type taskCutProxy struct {
	ln     net.Listener
	target string

	mu     sync.Mutex
	paused bool
	pipes  []net.Conn
	wg     sync.WaitGroup
}

// newTaskCutProxy starts a proxy forwarding to target (host:port). The
// cleanup closes the listener and every live pipe.
func newTaskCutProxy(t *testing.T, target string) *taskCutProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &taskCutProxy{ln: ln, target: target}
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		p.paused = true
		conns := p.pipes
		p.pipes = nil
		p.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		p.wg.Wait()
	})
	go p.acceptLoop()
	return p
}

// addr returns the proxy's listen address (host:port).
func (p *taskCutProxy) addr() string { return p.ln.Addr().String() }

func (p *taskCutProxy) acceptLoop() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		upstream, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}
		// The paused check and the pipe registration share the lock with
		// cut, so a connection is either registered before cut (and then
		// closed by it) or refused after cut — never left alive.
		p.mu.Lock()
		if p.paused {
			p.mu.Unlock()
			_ = client.Close()
			_ = upstream.Close()
			continue
		}
		p.pipes = append(p.pipes, client, upstream)
		p.mu.Unlock()
		p.wg.Add(2)
		go p.pipe(client, upstream)
		go p.pipe(upstream, client)
	}
}

func (p *taskCutProxy) pipe(dst, src net.Conn) {
	defer p.wg.Done()
	_, _ = io.Copy(dst, src)
	_ = dst.Close()
	_ = src.Close()
}

// cut drops every live connection without an orderly shutdown and
// refuses new ones until resume.
func (p *taskCutProxy) cut() {
	p.mu.Lock()
	p.paused = true
	conns := p.pipes
	p.pipes = nil
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// resume allows the agent to reconnect again.
func (p *taskCutProxy) resume() {
	p.mu.Lock()
	p.paused = false
	p.mu.Unlock()
}

// TestTaskOfflineCompletion verifies tasks survive a broken connection:
// the agent keeps executing while disconnected, persists every event
// locally, and after reconnecting the Replay re-report settles the task
// as succeeded on the control plane with an unbroken, duplicate-free
// event sequence. The outage is simulated with a cuttable TCP proxy;
// the task's health.wait step only passes once a listener starts during
// the outage, so completion provably happens while disconnected.
func TestTaskOfflineCompletion(t *testing.T) {
	e := startTaskEnv(t)
	workDir := t.TempDir()

	// Route the agent through the proxy; join itself already happened
	// directly against the control plane.
	proxy := newTaskCutProxy(t, e.srv.Addr())
	agentLog := e.runAgent(t, workDir, []string{"https://" + proxy.addr()})

	// The task: write a file, wait for a TCP port that is not listening
	// yet, then write a second file. The middle step keeps the task
	// running across the outage. The probe period doubles as the per-dial
	// budget; 500ms leaves headroom when the machine is busy running the
	// rest of the suite in parallel.
	healthPort := freePort(t)
	healthAddr := fmt.Sprintf("127.0.0.1:%d", healthPort)
	beforePath := filepath.Join(workDir, "before.txt")
	afterPath := filepath.Join(workDir, "after.txt")
	const beforeContent = "before disconnect"
	const afterContent = "after disconnect"
	task := taskCreate(t, e, "offline", []e2eTaskStep{
		fileWriteStep("s1", "k1", beforePath, beforeContent),
		{
			ID:             "s2",
			IdempotencyKey: "k2",
			Module:         "health.wait",
			Args: map[string]any{
				"type": "tcp", "addr": healthAddr,
				"period": "500ms", "timeout": "60s", "failures": 100000,
			},
			TimeoutSeconds: 120,
		},
		fileWriteStep("s3", "k3", afterPath, afterContent),
	})

	// Wait until the first step succeeded so the cut lands mid-task,
	// inside the health.wait step.
	require.Eventually(t, func() bool {
		_, events := taskGet(t, e, task.ID)
		for _, ev := range events {
			if ev.StepID == "s1" && ev.Type == "step_succeeded" {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "step s1 never succeeded before the cut")

	// Cut the connection abruptly. The node goes offline, but the task
	// stays running on the control plane: the event stream died without
	// a terminal event.
	proxy.cut()
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/nodes/"+e.nodeID, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var n adminNodeEntry
		return json.Unmarshal([]byte(body), &n) == nil && n.Status == "offline"
	}, 5*time.Second, 100*time.Millisecond, "node never went offline after the cut")
	running, eventsBefore := taskGet(t, e, task.ID)
	require.Equal(t, "running", running.Status, "task must stay running while the agent is disconnected")

	// The agent keeps executing: start the health listener so the
	// health.wait step passes and the task finishes while disconnected.
	healthLn, err := net.Listen("tcp", healthAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = healthLn.Close() })
	go func() {
		for {
			c, err := healthLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Wait for the task to finish locally without any control-plane
	// contact. The executor persists every event before emitting it, and
	// while disconnected each emit logs a stream-send failure — so the
	// task_succeeded send-failure line in the agent log proves the
	// terminal event was persisted offline.
	//
	// The log is polled instead of the task cache file on purpose: on
	// Windows os.ReadFile holds a handle without FILE_SHARE_DELETE,
	// which would make the executor's atomic cache rename fail with a
	// sharing violation and kill the task. The window is generous
	// because the suite runs packages in parallel on a busy machine.
	cachePath := filepath.Join(e.agentDir, "tasks", task.ID+".json")
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(agentLog.String(), "type=task_succeeded") {
		if time.Now().After(deadline) {
			cache, _ := os.ReadFile(cachePath)
			t.Fatalf("agent never completed the task while disconnected\ncache: %s\nagent log: %s",
				cache, agentLog.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The task is terminal now, so reading its cache and output files
	// can no longer race the executor's writes.
	cacheBlob, err := os.ReadFile(cachePath)
	require.NoError(t, err)
	var cached struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(cacheBlob, &cached))
	require.Equal(t, "succeeded", cached.Status, "local task cache: %s", cacheBlob)
	blob, err := os.ReadFile(beforePath)
	require.NoError(t, err)
	require.Equal(t, beforeContent, string(blob))
	blob, err = os.ReadFile(afterPath)
	require.NoError(t, err)
	require.Equal(t, afterContent, string(blob))

	// Let the agent reconnect. Hello triggers the Replay re-report of
	// every unacknowledged event, settling the task on the control plane.
	proxy.resume()
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/nodes/"+e.nodeID, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var n adminNodeEntry
		return json.Unmarshal([]byte(body), &n) == nil && n.Status == "online"
	}, 20*time.Second, 100*time.Millisecond, "node never came back online after resume")
	final, events := taskWaitStatus(t, e, task.ID, "succeeded", 20*time.Second)
	require.Equal(t, task.ID, final.ID)

	// The replayed events deduplicate into an unbroken 1..N sequence,
	// and events emitted during the outage (s3 success, terminal event)
	// arrived: the sequence grew past what the server had at cut time.
	requireSeqUnbroken(t, events)
	require.Greater(t, len(events), len(eventsBefore), "replay must deliver the events emitted while disconnected")
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_succeeded", events[len(events)-1].Type)
	succeededSteps := make(map[string]bool)
	var healthResult struct {
		Type     string `json:"type"`
		Attempts int    `json:"attempts"`
	}
	for _, ev := range events {
		if ev.Type != "step_succeeded" {
			continue
		}
		succeededSteps[ev.StepID] = true
		if ev.StepID == "s2" {
			require.NoError(t, json.Unmarshal(ev.Result, &healthResult))
		}
	}
	require.True(t, succeededSteps["s1"], "s1 must have a step_succeeded event")
	require.True(t, succeededSteps["s2"], "s2 must have a step_succeeded event")
	require.True(t, succeededSteps["s3"], "s3 (executed while disconnected) must have a step_succeeded event")
	require.Equal(t, "tcp", healthResult.Type)
	require.Positive(t, healthResult.Attempts, "health.wait must have probed before the listener started")
}

// execPipeListener joins the network process to an in-process execution
// server with net.Pipe, so tests do not need a Unix socket.
type execPipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newExecPipeListener() *execPipeListener {
	return &execPipeListener{ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *execPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *execPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *execPipeListener) Addr() net.Addr { return pipeAddr("exec") }

func (l *execPipeListener) Dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.ch <- server:
		return client, nil
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// startLocalExec runs the execution process beside the network agent.
// Tasks are dispatched over the pipe; the network process does not
// execute modules.
func startLocalExec(t *testing.T, ctx context.Context, opts agent.Options) agent.Options {
	t.Helper()
	ln := newExecPipeListener()
	go func() {
		err := agent.ServeExecListener(ctx, opts, ln, "")
		if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("exec serve: %v", err)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	opts.ExecDial = ln.Dial
	return opts
}
