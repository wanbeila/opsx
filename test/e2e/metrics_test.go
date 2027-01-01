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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/agent/metrics"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// queryEnvelope mirrors the Prometheus-compatible JSON printed by
// "opsx query". Value holds the single [timestamp, value] pair of an
// instant-query series; Values holds the pairs of a range-query series.
type queryEnvelope struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
			Values [][]any           `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// runQuery executes "opsx query" and decodes the JSON envelope.
func runQuery(t *testing.T, dataDir string, args ...string) (queryEnvelope, error) {
	t.Helper()
	var buf bytes.Buffer
	full := append([]string{"query", "--data-dir", dataDir}, args...)
	if err := runServerCLI(t, &buf, full...); err != nil {
		return queryEnvelope{}, err
	}
	var env queryEnvelope
	if err := json.Unmarshal(buf.Bytes(), &env); err != nil {
		return queryEnvelope{}, fmt.Errorf("decode query output %q: %w", buf.String(), err)
	}
	return env, nil
}

// TestEndToEndMetrics walks the full metrics pipeline:
// server start → token create → agent join → in-process agent with a 1s
// collection interval → opsx query (instant and range) returns the
// reported host metrics.
func TestEndToEndMetrics(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	serverDir := t.TempDir()
	agentDir := t.TempDir()
	masterKeyFile := filepath.Join(serverDir, "master.key")

	// 1. Run the control plane with fast test timings and explicit TSDB
	// flags.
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
		"--tsdb-retention", "15d",
		"--series-limit-per-target", "10000",
		"--series-limit-per-node", "50000",
	})
	srvCmd.SetOut(io.Discard)
	srvCmd.SetErr(io.Discard)
	srvDone := make(chan error, 1)
	go func() { srvDone <- srvCmd.ExecuteContext(srvCtx) }()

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

	// 2. Create a join token and read the CA pin from its output.
	var tokenOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &tokenOut, "token", "create", "--data-dir", serverDir))
	lines := strings.Split(strings.TrimSpace(tokenOut.String()), "\n")
	require.Len(t, lines, 3)
	token, pin := lines[0], lines[1]

	// 3. Join the agent.
	configPath := filepath.Join(agentDir, "agent.yaml")
	pkiDir := filepath.Join(agentDir, "pki")
	var joinOut bytes.Buffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", "https://" + addr,
		"--token", token,
		"--ca-pin", pin,
		"--config", configPath,
		"--pki-dir", pkiDir,
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID, "join output must contain the node ID: %q", joinOut.String())

	// 4. Run the agent with a 1s metrics interval and an explicit WAL dir.
	_, stopAgent := startMonitorAgent(t, configPath, time.Second)

	// 5. The node becomes online.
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

	// 6. Within a few collection rounds the instant query returns the
	// reported cpu_usage_idle series for this node. The query runs while
	// the control plane keeps writing to the same TSDB.
	expr := fmt.Sprintf(`cpu_usage_idle{node_id=%q}`, nodeID)
	var env queryEnvelope
	require.Eventually(t, func() bool {
		var err error
		env, err = runQuery(t, serverDir, "--instant", expr)
		return err == nil && env.Status == "success" && len(env.Data.Result) > 0
	}, 15*time.Second, 500*time.Millisecond, "instant query never returned samples")
	require.Equal(t, "vector", env.Data.ResultType)
	for _, s := range env.Data.Result {
		require.Equal(t, "cpu_usage_idle", s.Metric["__name__"])
		require.Equal(t, nodeID, s.Metric["node_id"])
		require.Len(t, s.Value, 2)
		v, ok := s.Value[1].(string)
		require.True(t, ok, "sample value must be a string, got %T", s.Value[1])
		_, err := strconv.ParseFloat(v, 64)
		require.NoError(t, err, "sample value %q must be numeric", v)
	}

	// 7. The range query over the last minute returns a matrix with the
	// collected points. The end carries a small buffer because RFC3339
	// truncates to seconds while sample timestamps have millisecond
	// precision: the freshest sample must not fall past the end.
	now := time.Now().UTC().Truncate(time.Second)
	env, err := runQuery(t, serverDir,
		"--range", expr,
		"--start", now.Add(-time.Minute).Format(time.RFC3339),
		"--end", now.Add(2*time.Second).Format(time.RFC3339),
		"--step", "1s",
	)
	require.NoError(t, err)
	require.Equal(t, "success", env.Status)
	require.Equal(t, "matrix", env.Data.ResultType)
	require.NotEmpty(t, env.Data.Result)
	points := 0
	for _, s := range env.Data.Result {
		require.Equal(t, nodeID, s.Metric["node_id"])
		points += len(s.Values)
	}
	require.Positive(t, points, "range query must contain sample points")

	// 8. Both the agent and server must stop within 5 seconds each.
	stopAgent()
	srvCancel()
	select {
	case err := <-srvDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not return within 5s of cancellation")
	}
}

// TestQueryCommandOffline exercises "opsx query" against a stopped
// control plane's data directory: instant and range queries, the JSON
// output shape, and argument validation.
func TestQueryCommandOffline(t *testing.T) {
	dir := t.TempDir()
	ts := time.Now().UTC().Truncate(time.Second)

	db, err := tsdb.Open(filepath.Join(dir, "tsdb"), 0, 0)
	require.NoError(t, err)
	series := &prompb.TimeSeries{
		Labels: []prompb.Label{
			{Name: "__name__", Value: "cpu_usage_idle"},
			{Name: "node_id", Value: "n1"},
		},
	}
	for i := 0; i < 3; i++ {
		series.Samples = append(series.Samples, prompb.Sample{
			Timestamp: ts.Add(time.Duration(i) * time.Second).UnixMilli(),
			Value:     float64(90 + i),
		})
	}
	require.NoError(t, db.Write([]*prompb.TimeSeries{series}))
	require.NoError(t, db.Close())

	expr := `cpu_usage_idle{node_id="n1"}`

	// Instant query at the last sample's timestamp.
	env, err := runQuery(t, dir, "--instant", expr, "--time", ts.Add(2*time.Second).Format(time.RFC3339))
	require.NoError(t, err)
	require.Equal(t, "success", env.Status)
	require.Equal(t, "vector", env.Data.ResultType)
	require.Len(t, env.Data.Result, 1)
	s := env.Data.Result[0]
	require.Equal(t, "cpu_usage_idle", s.Metric["__name__"])
	require.Equal(t, "n1", s.Metric["node_id"])
	require.Len(t, s.Value, 2)
	require.Equal(t, float64(ts.Add(2*time.Second).Unix()), s.Value[0])
	require.Equal(t, "92", s.Value[1])

	// Range query over the three samples.
	env, err = runQuery(t, dir,
		"--range", expr,
		"--start", ts.Format(time.RFC3339),
		"--end", ts.Add(2*time.Second).Format(time.RFC3339),
		"--step", "1s",
	)
	require.NoError(t, err)
	require.Equal(t, "success", env.Status)
	require.Equal(t, "matrix", env.Data.ResultType)
	require.Len(t, env.Data.Result, 1)
	require.Len(t, env.Data.Result[0].Values, 3)
	for i, p := range env.Data.Result[0].Values {
		require.Equal(t, float64(ts.Add(time.Duration(i)*time.Second).Unix()), p[0])
		require.Equal(t, strconv.Itoa(90+i), p[1])
	}

	// Argument validation.
	_, err = runQuery(t, dir)
	require.ErrorContains(t, err, "--instant")
	_, err = runQuery(t, dir, "--instant", expr, "--range", expr)
	require.ErrorContains(t, err, "--instant")
	_, err = runQuery(t, dir, "--range", expr, "--start", ts.Format(time.RFC3339), "--end", ts.Format(time.RFC3339))
	require.ErrorContains(t, err, "--step")
	_, err = runQuery(t, dir, "--range", expr, "--start", "not-a-time", "--end", ts.Format(time.RFC3339), "--step", "1s")
	require.ErrorContains(t, err, "--start")
	_, err = runQuery(t, dir, "--instant", expr, "--time", "not-a-time")
	require.ErrorContains(t, err, "--time")

	// An uninitialized data directory is rejected with guidance.
	_, err = runQuery(t, t.TempDir(), "--instant", expr)
	require.ErrorContains(t, err, "opsx server")

	// Invalid retention values are rejected before the server starts.
	err = runServerCLI(t, io.Discard, "server",
		"--data-dir", t.TempDir(), "--advertise", "127.0.0.1", "--tsdb-retention", "bogus")
	require.ErrorContains(t, err, "--tsdb-retention")
}

func countWALSamples(t *testing.T, dir string) (hostCount, targetCount int) {
	t.Helper()
	r, err := metrics.NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	for _, b := range batches {
		if b.Target == "" || b.Target == "agent" {
			hostCount += len(b.Samples)
			continue
		}
		targetCount += len(b.Samples)
	}
	return hostCount, targetCount
}

func rangeSampleTimes(t *testing.T, dataDir, expr string, start, end time.Time) []time.Time {
	t.Helper()
	env, err := runQuery(t, dataDir,
		"--range", expr,
		"--start", start.UTC().Format(time.RFC3339),
		"--end", end.UTC().Format(time.RFC3339),
		"--step", "1s",
	)
	if err != nil || env.Status != "success" {
		return nil
	}
	var out []time.Time
	for _, s := range env.Data.Result {
		for _, p := range s.Values {
			sec, ok := p[0].(float64)
			if !ok {
				continue
			}
			out = append(out, time.Unix(int64(sec), 0).UTC())
		}
	}
	return out
}

func countTimesInWindow(times []time.Time, start, end time.Time) int {
	n := 0
	for _, ts := range times {
		if !ts.Before(start) && !ts.After(end) {
			n++
		}
	}
	return n
}

// TestMetricsReconnectTimeline disconnects the agent three times, checks
// that host and target samples continue in the WAL, that original
// timestamps cover the outage after replay, that the node identity stays
// unique, and that an explicit empty target set stops scrape while host
// collection continues.
func TestMetricsReconnectTimeline(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")
	ctx := context.Background()

	dataDir := t.TempDir()
	agentDir := t.TempDir()
	srv, err := server.New(ctx, server.Options{
		DataDir:       dataDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dataDir, "master.key"),
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })

	st, err := store.Open(ctx, filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	token, err := (&enroll.Service{Store: st}).CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	configPath := filepath.Join(agentDir, "agent.yaml")
	var joinOut bytes.Buffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", "https://" + srv.Addr(),
		"--token", token,
		"--ca-pin", srv.CAFingerprint(),
		"--config", configPath,
		"--pki-dir", filepath.Join(agentDir, "pki"),
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID)

	var hits atomic.Int32
	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("# TYPE reconnect_up gauge\nreconnect_up 1\n"))
	}))
	t.Cleanup(metricsSrv.Close)

	targetID := "dep-reconnect/" + nodeID + "/0"
	require.NoError(t, st.ReplaceScrapeTargets(ctx, "dep-reconnect", nodeID, []store.ScrapeTarget{{
		ID: targetID, DeploymentID: "dep-reconnect", NodeID: nodeID,
		Job: "app", Instance: "web", Version: "1.0.0", URL: metricsSrv.URL, IntervalSeconds: 5,
	}}))

	proxy := newTaskCutProxy(t, srv.Addr())
	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.Servers = []string{"https://" + proxy.addr()}
	cfg.StateDir = agentDir
	cfg.PolicyFile = filepath.Join(agentDir, "policy.yaml")
	require.NoError(t, agent.SaveConfig(configPath, cfg))
	policy, err := agent.LoadPolicy(cfg.PolicyFile)
	require.NoError(t, err)
	require.Equal(t, agent.ModeMonitor, policy.Mode)

	agentCtx, agentCancel := context.WithCancel(context.Background())
	agentLog := &syncBuffer{}
	agentDone := make(chan error, 1)
	opts := startLocalExec(t, agentCtx, agent.Options{
		Config:          cfg,
		ConfigPath:      configPath,
		Policy:          policy,
		Timing:          wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval: time.Second,
		WALDir:          filepath.Join(agentDir, "wal"),
		Logger:          slog.New(slog.NewTextHandler(agentLog, nil)),
	})
	go func() { agentDone <- agent.Run(agentCtx, opts) }()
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
		n, err := st.GetNode(ctx, nodeID)
		return err == nil && n.Status == store.StatusOnline
	}, 5*time.Second, 100*time.Millisecond, "node never became online")
	require.Eventually(t, func() bool { return hits.Load() > 0 }, 10*time.Second, 50*time.Millisecond,
		"scrape target was never pulled")

	hostExpr := fmt.Sprintf(`cpu_usage_idle{node_id=%q}`, nodeID)
	targetExpr := fmt.Sprintf(`reconnect_up{node_id=%q,target=%q}`, nodeID, targetID)
	require.Eventually(t, func() bool {
		env, err := runQuery(t, dataDir, "--instant", hostExpr)
		return err == nil && env.Status == "success" && len(env.Data.Result) > 0
	}, 15*time.Second, 200*time.Millisecond, "host samples never arrived")
	require.Eventually(t, func() bool {
		env, err := runQuery(t, dataDir, "--instant", targetExpr)
		return err == nil && env.Status == "success" && len(env.Data.Result) > 0
	}, 15*time.Second, 200*time.Millisecond, "target samples never arrived")

	walDir := filepath.Join(agentDir, "wal")
	for i := 0; i < 3; i++ {
		proxy.cut()
		require.Eventually(t, func() bool {
			n, err := st.GetNode(ctx, nodeID)
			return err == nil && n.Status == store.StatusOffline
		}, 5*time.Second, 100*time.Millisecond, "node never went offline after cut %d", i+1)

		gapStart := time.Now().UTC().Add(-time.Second)
		require.Eventually(t, func() bool {
			hostCount, targetCount := countWALSamples(t, walDir)
			return hostCount > 0 && targetCount > 0
		}, 12*time.Second, 100*time.Millisecond, "disconnect %d produced no host or target WAL samples", i+1)
		hostCount, targetCount := countWALSamples(t, walDir)
		require.Greater(t, hostCount, 0)
		require.Greater(t, targetCount, 0)
		gapEnd := time.Now().UTC().Add(time.Second)

		proxy.resume()
		require.Eventually(t, func() bool {
			n, err := st.GetNode(ctx, nodeID)
			return err == nil && n.Status == store.StatusOnline
		}, 8*time.Second, 100*time.Millisecond, "node never came back online after cut %d", i+1)

		require.Eventually(t, func() bool {
			hostTimes := rangeSampleTimes(t, dataDir, hostExpr, gapStart.Add(-2*time.Second), time.Now().UTC().Add(2*time.Second))
			targetTimes := rangeSampleTimes(t, dataDir, targetExpr, gapStart.Add(-2*time.Second), time.Now().UTC().Add(2*time.Second))
			return countTimesInWindow(hostTimes, gapStart, gapEnd) > 0 && countTimesInWindow(targetTimes, gapStart, gapEnd) > 0
		}, 20*time.Second, 300*time.Millisecond, "replayed samples did not cover disconnect window %d", i+1)
	}

	nodes, err := listNodes(t, dataDir)
	require.NoError(t, err)
	nodeCount := 0
	for _, n := range nodes {
		if n.ID == nodeID {
			nodeCount++
		}
	}
	require.Equal(t, 1, nodeCount)

	var sessAgent agentv1.AgentServiceClient
	require.Eventually(t, func() bool {
		sess, ok := srv.Session(nodeID)
		if !ok {
			return false
		}
		sessAgent = sess.AgentClient()
		return sessAgent != nil
	}, 3*time.Second, 50*time.Millisecond)
	rpcCtx, rpcCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, err = sessAgent.ReloadScrapeTargets(rpcCtx, &agentv1.ScrapeTargets{})
	rpcCancel()
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		before := hits.Load()
		time.Sleep(200 * time.Millisecond)
		return hits.Load() == before
	}, 6*time.Second, 200*time.Millisecond, "in-flight scrape did not settle after empty target set")
	hitsAfterClear := hits.Load()
	hostBefore, err := runQuery(t, dataDir, "--instant", hostExpr)
	require.NoError(t, err)
	require.NotEmpty(t, hostBefore.Data.Result)
	clearedAt := time.Now()
	require.Eventually(t, func() bool {
		if time.Since(clearedAt) < 6*time.Second {
			return false
		}
		hostAfter, err := runQuery(t, dataDir, "--instant", hostExpr)
		return err == nil && len(hostAfter.Data.Result) > 0 &&
			hostAfter.Data.Result[0].Value[0] != hostBefore.Data.Result[0].Value[0]
	}, 10*time.Second, 200*time.Millisecond, "host collection must continue after the empty target set")
	require.Equal(t, hitsAfterClear, hits.Load(), "empty target set must stop scrape")
}
