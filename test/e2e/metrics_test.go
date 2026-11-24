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
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/tsdb"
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

// TestEndToEndMetrics walks the full metrics pipeline through the command
// lines: server start → token create → agent join → agent run with a 1s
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

	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.PolicyFile = filepath.Join(agentDir, "policy.yaml")
	cfg.StateDir = agentDir
	require.NoError(t, agent.SaveConfig(configPath, cfg))

	// 4. Run the agent with a 1s metrics interval and an explicit WAL dir.
	agentCtx, agentCancel := context.WithCancel(context.Background())
	defer agentCancel()
	runCmd := cli.NewAgentCommand()
	runCmd.SetArgs([]string{"run",
		"--config", configPath,
		"--heartbeat-interval", "100ms",
		"--metrics-interval", "1s",
		"--wal-dir", filepath.Join(agentDir, "wal"),
	})
	runCmd.SetOut(io.Discard)
	runCmd.SetErr(io.Discard)
	agentDone := make(chan error, 1)
	go func() { agentDone <- runCmd.ExecuteContext(agentCtx) }()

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
	env, err = runQuery(t, serverDir,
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

	// 8. Cancel both contexts; both commands must return within 5 seconds.
	agentCancel()
	select {
	case err := <-agentDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("agent run did not return within 5s of cancellation")
	}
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
