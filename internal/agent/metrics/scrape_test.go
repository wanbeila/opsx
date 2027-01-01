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

package metrics

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

func TestScrapeText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("# TYPE up gauge\nup 1\n"))
	}))
	t.Cleanup(srv.Close)

	s := NewScraper("n1", nil, nil)
	got, err := s.ScrapeOnce(context.Background(), &agentv1.ScrapeTarget{
		Id: "t1", Url: srv.URL, Job: "system-server", Instance: "web", Version: "2.3.0",
	})
	require.NoError(t, err)
	require.Equal(t, "n1", got.NodeID)
	require.Len(t, got.Samples, 1)
	sample := got.Samples[0]
	require.Equal(t, "up", sample.Name)
	require.Equal(t, 1.0, sample.Value)
	require.Equal(t, map[string]string{
		"job": "system-server", "instance": "web", "version": "2.3.0", "target": "t1",
	}, sample.Labels)
}

func TestScrapeStampsDeployment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# TYPE up gauge\nup 1\n"))
	}))
	t.Cleanup(srv.Close)
	s := NewScraper("n1", nil, nil)
	got, err := s.ScrapeOnce(context.Background(), &agentv1.ScrapeTarget{
		Id: "dep-1/n1/0", Url: srv.URL, Job: "app", Instance: "myapp", Version: "1.0.0",
	})
	require.NoError(t, err)
	require.Equal(t, "dep-1", got.Samples[0].Labels["deployment"])
}

func TestScrapeRejectsNonLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)

	s := NewScraper("n1", nil, nil)
	for _, raw := range []string{
		"http://169.254.169.254/latest",
		"http://10.0.0.8/metrics",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := s.ScrapeOnce(ctx, &agentv1.ScrapeTarget{Id: "bad", Url: raw})
		require.Error(t, err)
		require.NoError(t, ctx.Err(), "rejection must happen before a dial")
		cancel()
	}
	require.Equal(t, int32(0), hits.Load())
}

func TestScrapeDoesNotFollowRedirect(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetHits.Add(1)
	}))
	t.Cleanup(target.Close)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	t.Cleanup(source.Close)

	s := NewScraper("n1", nil, nil)
	_, err := s.ScrapeOnce(context.Background(), &agentv1.ScrapeTarget{Id: "t", Url: source.URL})
	require.Error(t, err)
	require.Equal(t, int32(0), targetHits.Load())
}

func TestReloadReplacesTargets(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		_, _ = w.Write([]byte("up 1\n"))
	}))
	t.Cleanup(serverA.Close)
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		_, _ = w.Write([]byte("up 1\n"))
	}))
	t.Cleanup(serverB.Close)

	s := NewScraper("n1", nil, nil)
	s.Replace([]*agentv1.ScrapeTarget{{Id: "a", Url: serverA.URL, IntervalSeconds: 15}})
	require.NoError(t, s.ScrapeCurrent(context.Background()))
	s.Replace([]*agentv1.ScrapeTarget{{Id: "b", Url: serverB.URL, IntervalSeconds: 15}})
	require.NoError(t, s.ScrapeCurrent(context.Background()))
	require.Equal(t, int32(1), hitsA.Load())
	require.Equal(t, int32(1), hitsB.Load())
}

func TestScrapeOutcome(t *testing.T) {
	target := func(url string) *agentv1.ScrapeTarget {
		return &agentv1.ScrapeTarget{
			Id: "dep-1/n1/0", Url: url, Job: "app", Instance: "web", Version: "1.0.0", IntervalSeconds: 15,
		}
	}
	at := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	fail := scrapeOutcome(target("http://127.0.0.1/metrics"), at, false)
	require.Equal(t, "opsx_scrape_up", fail.Name)
	require.Equal(t, 0.0, fail.Value)
	require.Equal(t, at, fail.Timestamp)
	require.Equal(t, map[string]string{
		"job": "app", "instance": "web", "version": "1.0.0", "target": "dep-1/n1/0", "deployment": "dep-1",
	}, fail.Labels)
	okSample := scrapeOutcome(target("http://127.0.0.1/metrics"), at, true)
	require.Equal(t, 1.0, okSample.Value)

	timeoutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(scrapeTimeout + time.Second)
		_, _ = w.Write([]byte("up 1\n"))
	}))
	t.Cleanup(timeoutSrv.Close)
	statusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(statusSrv.Close)
	parseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not prometheus text {{{\n"))
	}))
	t.Cleanup(parseSrv.Close)
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# TYPE up gauge\nup 1\n"))
	}))
	t.Cleanup(okSrv.Close)
	forgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# TYPE opsx_scrape_up gauge\nopsx_scrape_up 0\n# TYPE up gauge\nup 1\n"))
	}))
	t.Cleanup(forgeSrv.Close)

	for _, tc := range []struct {
		name string
		url  string
		want float64
	}{
		{name: "timeout", url: timeoutSrv.URL, want: 0},
		{name: "status", url: statusSrv.URL, want: 0},
		{name: "parse", url: parseSrv.URL, want: 0},
		{name: "success", url: okSrv.URL, want: 1},
		{name: "forge", url: forgeSrv.URL, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			samples := scrapeCurrentSamples(t, target(tc.url))
			var outcomes []Sample
			for _, sample := range samples {
				if sample.Name == "opsx_scrape_up" {
					outcomes = append(outcomes, sample)
				}
			}
			require.Len(t, outcomes, 1, "scheduler must emit one reserved scrape result")
			require.Equal(t, tc.want, outcomes[0].Value)
			require.Equal(t, "app", outcomes[0].Labels["job"])
			require.Equal(t, "web", outcomes[0].Labels["instance"])
			require.Equal(t, "1.0.0", outcomes[0].Labels["version"])
			require.Equal(t, "dep-1/n1/0", outcomes[0].Labels["target"])
			require.Equal(t, "dep-1", outcomes[0].Labels["deployment"])
			require.Equal(t, "n1", outcomes[0].Labels["node_id"])
		})
	}
}

func scrapeCurrentSamples(t *testing.T, target *agentv1.ScrapeTarget) []Sample {
	t.Helper()
	client := &mockControlClient{}
	pusher, _, _ := newTestPusher(t, client, nil)
	s := NewScraper("n1", pusher, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Replace([]*agentv1.ScrapeTarget{target})
	require.NoError(t, s.ScrapeCurrent(context.Background()))
	var samples []Sample
	for _, batch := range client.received() {
		for _, ts := range batch.GetTimeseries() {
			var name string
			labels := map[string]string{}
			for _, l := range ts.GetLabels() {
				if l.GetName() == "__name__" {
					name = l.GetValue()
					continue
				}
				labels[l.GetName()] = l.GetValue()
			}
			for _, sample := range ts.GetSamples() {
				samples = append(samples, Sample{
					Name: name, Labels: labels, Timestamp: time.UnixMilli(sample.GetTimestamp()), Value: sample.GetValue(),
				})
			}
		}
	}
	return samples
}
