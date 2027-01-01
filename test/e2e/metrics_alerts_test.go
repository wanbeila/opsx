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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestMetricsRemoteWrite(t *testing.T) {
	e, _ := startPackageEnv(t)
	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/remote_write", "", []byte("nope"))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, raw)

	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/api-tokens", e.csrf, map[string]string{
		"name": "write", "scope": "metrics.write", "expires_at": expires,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, raw)
	var created struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &created))
	require.NotEmpty(t, created.Token)

	ts := time.Now().UnixMilli()
	status, body := postRemoteWrite(t, e, created.Token, []prompb.TimeSeries{{
		Labels: []prompb.Label{
			{Name: "__name__", Value: "remote_up"},
			{Name: "job", Value: "e2e"},
		},
		Samples: []prompb.Sample{{Value: 1, Timestamp: ts}},
	}})
	require.Equal(t, http.StatusNoContent, status, body)

	require.Eventually(t, func() bool {
		return metricPresent(t, e, `remote_up{job="e2e"}`)
	}, 10*time.Second, 200*time.Millisecond)
}

func TestMetricsDiskMaintenance(t *testing.T) {
	e, _ := startPackageEnv(t)
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)

	resp, raw := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/alert-channels", e.csrf, map[string]any{
		"kind": "webhook", "name": "e2e",
		"config":       map[string]string{"url": hook.URL},
		"match_labels": map[string]string{"mountpoint": "/"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, raw)

	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/api-tokens", e.csrf, map[string]string{
		"name": "disk", "scope": "metrics.write", "expires_at": expires,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, raw)
	var created struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &created))

	ts := time.Now().UnixMilli()
	labels := []prompb.Label{
		{Name: "node_id", Value: e.nodeID},
		{Name: "mountpoint", Value: "/"},
	}
	series := func(name string, value float64) prompb.TimeSeries {
		lbls := append([]prompb.Label{{Name: "__name__", Value: name}}, labels...)
		return prompb.TimeSeries{Labels: lbls, Samples: []prompb.Sample{{Value: value, Timestamp: ts}}}
	}
	status, body := postRemoteWrite(t, e, created.Token, []prompb.TimeSeries{
		series("disk_used_bytes", 90),
		series("disk_total_bytes", 100),
	})
	require.Equal(t, http.StatusNoContent, status, body)

	require.Eventually(t, func() bool {
		return alertState(t, e, "disk_usage") == "firing" && hits.Load() >= 1
	}, 45*time.Second, 500*time.Millisecond)
	before := hits.Load()

	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	resp, raw = adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/nodes/"+e.nodeID+"/maintenance", e.csrf, map[string]string{
		"until": until, "reason": "e2e",
	})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, raw)

	require.Eventually(t, func() bool {
		return alertState(t, e, "disk_usage") == "suppressed"
	}, 45*time.Second, 500*time.Millisecond)
	require.Equal(t, before, hits.Load(), "maintenance must not send another firing")
}

func TestMetricsScrape(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("package scrape reaches running only as root on linux")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# TYPE app_up gauge\napp_up 1\n"))
	}))
	t.Cleanup(up.Close)
	e, serverDir := startPackageEnv(t)
	startFastAgent(t, e)
	dep := deployMetricsPackage(t, e, serverDir, "1.0.0", metricsPort(up))
	depWaitNode(t, e, dep.ID, "running", "1.0.0", 60*time.Second)
	require.Eventually(t, func() bool { return metricPresent(t, e, "app_up") }, 20*time.Second, 500*time.Millisecond)
	require.Eventually(t, func() bool { return metricPresent(t, e, "cpu_usage_idle") }, 20*time.Second, 500*time.Millisecond)
}

func TestMetricsScrapeDownKeepsHost(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("package scrape reaches running only as root on linux")
	}
	e, serverDir := startPackageEnv(t)
	startFastAgent(t, e)
	closed := freePort(t)
	dep := deployMetricsPackage(t, e, serverDir, "1.0.0", fmt.Sprintf("%d", closed))
	depWaitNode(t, e, dep.ID, "running", "1.0.0", 60*time.Second)
	require.Eventually(t, func() bool { return metricPresent(t, e, "cpu_usage_idle") }, 20*time.Second, 500*time.Millisecond)
	require.Eventually(t, func() bool { return metricPresent(t, e, `opsx_scrape_up == 0`) }, 20*time.Second, 500*time.Millisecond)
	require.Eventually(t, func() bool { return metricPresent(t, e, "cpu_usage_idle") }, 20*time.Second, 500*time.Millisecond)
}

func deployMetricsPackage(t *testing.T, e *taskEnv, serverDir, version, port string) depView {
	t.Helper()
	manifest := append(depSystemdManifest(version, "true", "switch"),
		[]byte("\nmetrics:\n  - port: \""+port+"\"\n    path: /metrics\n")...)
	pkgID := importDepPackage(t, serverDir, manifest, "app.tgz", deployArtifact(t), map[string][]byte{
		"templates/config.json.tmpl": []byte("{\"log_level\":\"{{ .Params.log_level }}\"}\n"),
	})
	dep := depCreate(t, e, "e2e-scrape", pkgID, "systemd", map[string]any{"log_level": "debug"})
	depPost(t, e, dep.ID, "deploy", nil, http.StatusAccepted)
	return dep
}

func metricsPort(srv *httptest.Server) string {
	u, err := url.Parse(srv.URL)
	if err != nil {
		return ""
	}
	return u.Port()
}

func TestStartFastAgentRunsExecSteps(t *testing.T) {
	e := startTaskEnv(t)
	startFastAgent(t, e)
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
	}, 5*time.Second, 100*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	created := taskCreate(t, e, "fast-exec", []e2eTaskStep{{
		ID:             "wait",
		IdempotencyKey: "fast-exec-wait",
		Module:         "health.wait",
		Args: map[string]any{
			"type": "tcp", "addr": ln.Addr().String(),
			"period": "50ms", "timeout": "2s", "failures": 3,
		},
		TimeoutSeconds: 10,
	}})
	deadline := time.Now().Add(15 * time.Second)
	var task e2eTask
	var events []e2eTaskEvent
	for time.Now().Before(deadline) {
		task, events = taskGet(t, e, created.ID)
		if task.Status == "succeeded" || task.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if task.Status != "succeeded" {
		t.Fatalf("status %q events %+v", task.Status, events)
	}
}

func startFastAgent(t *testing.T, e *taskEnv) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	opts := agent.Options{
		Config: e.cfg,
		Policy: agent.Policy{
			Mode:    agent.ModeManage,
			Paths:   agent.Paths{Writable: []string{"/opt/opsx/apps"}},
			Systemd: agent.Systemd{UnitPrefix: "opsx-"},
		},
		Timing:                wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval:       time.Second,
		WALDir:                filepath.Join(e.agentDir, "wal"),
		ArtifactCacheDir:      filepath.Join(e.agentDir, "cache"),
		ArtifactCacheMaxBytes: 64 << 20,
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	opts = startLocalExec(t, ctx, opts)
	go func() {
		done <- agent.Run(ctx, opts)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("agent did not stop")
		}
	})
}

func postRemoteWrite(t *testing.T, e *taskEnv, token string, series []prompb.TimeSeries) (int, string) {
	t.Helper()
	req := &prompb.WriteRequest{Timeseries: series}
	raw, err := req.Marshal()
	require.NoError(t, err)
	httpReq, err := http.NewRequest(http.MethodPost, e.base+"/api/v1/remote_write", bytes.NewReader(snappy.Encode(nil, raw)))
	require.NoError(t, err)
	httpReq.Header.Set("Content-Type", "application/x-protobuf")
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(httpReq)
	require.NoError(t, err)
	body, err := readAll(resp)
	require.NoError(t, err)
	return resp.StatusCode, body
}

func readAll(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, err := buf.ReadFrom(resp.Body)
	return buf.String(), err
}

func metricPresent(t *testing.T, e *taskEnv, query string) bool {
	t.Helper()
	q := url.Values{}
	q.Set("query", query)
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/metrics/query?"+q.Encode(), "", nil)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var env queryEnvelope
	if json.Unmarshal([]byte(raw), &env) != nil {
		return false
	}
	return len(env.Data.Result) > 0
}

func alertState(t *testing.T, e *taskEnv, ruleID string) string {
	t.Helper()
	resp, raw := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/alerts", "", nil)
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var body struct {
		Alerts []struct {
			RuleID string `json:"rule_id"`
			State  string `json:"state"`
		} `json:"alerts"`
	}
	if json.Unmarshal([]byte(raw), &body) != nil {
		return ""
	}
	for _, alert := range body.Alerts {
		if alert.RuleID == ruleID {
			return alert.State
		}
	}
	return ""
}
