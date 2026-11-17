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

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// openTestTSDB opens a fresh TSDB in a temporary directory and registers
// cleanup.
func openTestTSDB(t *testing.T) *tsdb.DB {
	t.Helper()
	db, err := tsdb.Open(t.TempDir(), tsdb.DefaultRetention, tsdb.DefaultOOOWindow)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

// writeTestSample writes one float sample of metric for nodeID at ts.
func writeTestSample(t *testing.T, db *tsdb.DB, metric, nodeID string, ts time.Time, value float64) {
	t.Helper()
	require.NoError(t, db.Write([]*prompb.TimeSeries{{
		Labels: []prompb.Label{
			{Name: "__name__", Value: metric},
			{Name: "node_id", Value: nodeID},
		},
		Samples: []prompb.Sample{{Timestamp: ts.UnixMilli(), Value: value}},
	}}))
}

// queryResult mirrors the Prometheus-style query response envelope.
type queryResult struct {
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

func TestMetricsQuery(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	ts := time.Now().Truncate(time.Second)
	writeTestSample(t, db, "opsx_cpu_usage", "node-1", ts, 42.5)

	path := "/api/v1/metrics/query?query=opsx_cpu_usage&time=" + url.QueryEscape(ts.Format(time.RFC3339))
	req := withSession(httptest.NewRequest(http.MethodGet, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	var body queryResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "success", body.Status)
	require.Equal(t, "vector", body.Data.ResultType)
	require.Len(t, body.Data.Result, 1)
	require.Equal(t, "node-1", body.Data.Result[0].Metric["node_id"])
	require.Equal(t, "opsx_cpu_usage", body.Data.Result[0].Metric["__name__"])
	require.Len(t, body.Data.Result[0].Value, 2)
	require.Equal(t, float64(ts.Unix()), body.Data.Result[0].Value[0])
	require.Equal(t, "42.5", body.Data.Result[0].Value[1])
}

func TestMetricsQueryDefaultTime(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	// Without a time parameter the query evaluates at now; a fresh
	// sample is within the lookback window.
	writeTestSample(t, db, "opsx_cpu_usage", "node-1", time.Now(), 7)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query?query=opsx_cpu_usage", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	var body queryResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Data.Result, 1)
	require.Equal(t, "7", body.Data.Result[0].Value[1])
}

func TestMetricsQueryEmptyResult(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query?query=no_such_metric", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	// An empty vector renders as [], not null.
	require.Contains(t, w.Body.String(), `"result":[]`)
}

func TestMetricsQueryErrors(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	cases := []struct {
		name  string
		query string
	}{
		{"missing query", ""},
		{"invalid promql", "?query=sum("},
		{"invalid time", "?query=up&time=yesterday"},
	}
	for _, tc := range cases {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query"+tc.query, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s", tc.name)
	}

	// Without a configured TSDB the endpoint reports 501.
	h = NewRouter(st, RouterOptions{})
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query?query=up", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestMetricsQueryRange(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	start := time.Now().Truncate(time.Minute).Add(-4 * time.Minute)
	for i := range 5 {
		writeTestSample(t, db, "opsx_cpu_usage", "node-1", start.Add(time.Duration(i)*time.Minute), float64(i))
	}
	end := start.Add(4 * time.Minute)

	path := fmt.Sprintf("/api/v1/metrics/query_range?query=opsx_cpu_usage&start=%s&end=%s&step=1m",
		url.QueryEscape(start.Format(time.RFC3339)), url.QueryEscape(end.Format(time.RFC3339)))
	req := withSession(httptest.NewRequest(http.MethodGet, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	var body queryResult
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "success", body.Status)
	require.Equal(t, "matrix", body.Data.ResultType)
	require.Len(t, body.Data.Result, 1)
	require.Equal(t, "node-1", body.Data.Result[0].Metric["node_id"])
	values := body.Data.Result[0].Values
	require.Len(t, values, 5)
	require.Equal(t, "0", values[0][1])
	require.Equal(t, "4", values[4][1])
}

func TestMetricsQueryRangeErrors(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	sess := newSession(t, st)

	now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	earlier := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
	cases := []struct {
		name  string
		query string
	}{
		{"missing query", "?start=" + earlier + "&end=" + now},
		{"missing start", "?query=up&end=" + now},
		{"missing end", "?query=up&start=" + earlier},
		{"invalid start", "?query=up&start=yesterday&end=" + now},
		{"end before start", "?query=up&start=" + now + "&end=" + earlier},
		{"invalid step", "?query=up&start=" + earlier + "&end=" + now + "&step=fast"},
		{"zero step", "?query=up&start=" + earlier + "&end=" + now + "&step=0s"},
		{"too many points", "?query=up&start=2025-01-01T00:00:00Z&end=2026-01-01T00:00:00Z&step=1s"},
		{"invalid promql", "?query=sum(&start=" + earlier + "&end=" + now},
	}
	for _, tc := range cases {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query_range"+tc.query, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s", tc.name)
	}

	// Without a configured TSDB the endpoint reports 501.
	h = NewRouter(st, RouterOptions{})
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/metrics/query_range?query=up", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotImplemented, w.Code)
}
