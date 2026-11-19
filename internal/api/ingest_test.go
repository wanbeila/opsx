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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

func TestAPITokenShownOnce(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	body := `{"name":"push","scope":"metrics.write","expires_at":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}`
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/api-tokens", strings.NewReader(body)), sess), newCSRFToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotEmpty(t, created.Token)

	get := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/api-tokens", nil), sess)
	gw := httptest.NewRecorder()
	h.ServeHTTP(gw, get)
	require.Equal(t, http.StatusOK, gw.Code, gw.Body.String())
	require.NotContains(t, gw.Body.String(), created.Token)
	require.NotContains(t, gw.Body.String(), "hash")
}

func TestRemoteWriteRequiresToken(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, TSDB: db, Limiter: tsdb.NewSeriesLimiter(0, 0)})
	plain := snappyWrite(t, "up", "remote", 1)
	ts := time.Now().Truncate(time.Second)

	post := func(auth string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/remote_write", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/x-protobuf")
		req.Header.Set("Content-Encoding", "snappy")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	require.Equal(t, http.StatusUnauthorized, post("", plain).Code)
	require.Equal(t, http.StatusUnauthorized, post("Bearer not-a-token", plain).Code)

	expired := "expired-token-value"
	sum := sha256.Sum256([]byte(expired))
	require.NoError(t, st.CreateAPIToken(t.Context(), "expired", "old", hex.EncodeToString(sum[:]), "metrics.write", time.Now().Add(-time.Minute)))
	require.Equal(t, http.StatusUnauthorized, post("Bearer "+expired, plain).Code)
	readOnly := createAPIToken(t, h, st, "metrics.read", time.Now().Add(time.Hour))
	require.Equal(t, http.StatusForbidden, post("Bearer "+readOnly, plain).Code)
	require.Empty(t, queryMetric(t, h, st, "up", ts))

	write := createAPIToken(t, h, st, "metrics.write", time.Now().Add(time.Hour))
	sample := snappyWriteAt(t, "up", "remote", ts, 1)
	require.Equal(t, http.StatusNoContent, post("Bearer "+write, sample).Code)
	require.NotEmpty(t, queryMetric(t, h, st, "up", ts))
}

func TestRemoteWriteRejectsCookie(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db, Limiter: tsdb.NewSeriesLimiter(0, 0)})
	sess := newSession(t, st)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/remote_write", bytes.NewReader(snappyWrite(t, "up", "remote", 1))), sess)
	req.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestRemoteWriteSeriesLimit(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db, Limiter: tsdb.NewSeriesLimiter(1, 0)})
	token := createAPIToken(t, h, st, "metrics.write", time.Now().Add(time.Hour))
	ts := time.Now().Truncate(time.Second)
	body := snappySeries(t, ts, map[string]float64{"one": 1, "two": 2})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/remote_write", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	found := 0
	if queryMetric(t, h, st, "one", ts) != "" {
		found++
	}
	if queryMetric(t, h, st, "two", ts) != "" {
		found++
	}
	require.Equal(t, 1, found)
}

func TestOTLPGaugeIngest(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db, Limiter: tsdb.NewSeriesLimiter(0, 0)})
	token := createAPIToken(t, h, st, "metrics.write", time.Now().Add(time.Hour))
	ts := time.Now().Truncate(time.Second)
	body := otlpGauge(t, "orders", "checkout", ts, 3)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/otlp/v1/metrics", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotEmpty(t, queryMetric(t, h, st, "orders", ts))
}

func TestOTLPRequiresToken(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db})
	ts := time.Now().Truncate(time.Second)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/otlp/v1/metrics", bytes.NewReader(otlpGauge(t, "orders", "checkout", ts, 3)))
	req.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Empty(t, queryMetric(t, h, st, "orders", ts))
}

func TestOTLPSkipsHistogram(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{TSDB: db, Limiter: tsdb.NewSeriesLimiter(0, 0)})
	token := createAPIToken(t, h, st, "metrics.write", time.Now().Add(time.Hour))
	reqMsg := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: "latency",
					Data: &metricspb.Metric_Histogram{Histogram: &metricspb.Histogram{}},
				}},
			}},
		}},
	}
	raw, err := proto.Marshal(reqMsg)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/otlp/v1/metrics", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-protobuf")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Empty(t, queryMetric(t, h, st, "latency", time.Now()))
}

func otlpGauge(t *testing.T, name, service string, ts time.Time, value float64) []byte {
	t.Helper()
	msg := &colmetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{
				Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: service}},
			}}},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: name,
					Data: &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{
						DataPoints: []*metricspb.NumberDataPoint{{
							TimeUnixNano: uint64(ts.UnixNano()),
							Value:        &metricspb.NumberDataPoint_AsDouble{AsDouble: value},
						}},
					}},
				}},
			}},
		}},
	}
	raw, err := proto.Marshal(msg)
	require.NoError(t, err)
	return raw
}

func createAPIToken(t *testing.T, h http.Handler, st *store.Store, scope string, exp time.Time) string {
	t.Helper()
	sess := newSession(t, st)
	body := `{"name":"t","scope":"` + scope + `","expires_at":"` + exp.Format(time.RFC3339) + `"}`
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/api-tokens", strings.NewReader(body)), sess), newCSRFToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	return created.Token
}

func queryMetric(t *testing.T, h http.Handler, st *store.Store, metric string, ts time.Time) string {
	t.Helper()
	sess := newSession(t, st)
	path := "/api/v1/metrics/query?query=" + url.QueryEscape(metric) + "&time=" + url.QueryEscape(ts.Format(time.RFC3339))
	req := withSession(httptest.NewRequest(http.MethodGet, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	if strings.Contains(w.Body.String(), `"result":[]`) || strings.Contains(w.Body.String(), `"result":null`) {
		return ""
	}
	return w.Body.String()
}

func TestPromQueryAcceptsUnixTime(t *testing.T) {
	st := openTestStore(t)
	db := openTestTSDB(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, TSDB: db, Limiter: tsdb.NewSeriesLimiter(0, 0)})
	sess := newSession(t, st)
	body := `{"name":"read","scope":"metrics.read","expires_at":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}`
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/api-tokens", strings.NewReader(body)), sess), newCSRFToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))

	get := func(raw string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, raw, nil)
		req.Header.Set("Authorization", "Bearer "+created.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	w = get("/api/v1/prom/api/v1/query?query=up&time=1700000000")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = get("/api/v1/prom/api/v1/query_range?query=up&start=1700000000&end=1700003600&step=15")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func snappyWrite(t *testing.T, metric, job string, value float64) []byte {
	t.Helper()
	return snappySeries(t, time.Now(), map[string]float64{metric: value}, job)
}

func snappyWriteAt(t *testing.T, metric, job string, ts time.Time, value float64) []byte {
	t.Helper()
	return snappySeries(t, ts, map[string]float64{metric: value}, job)
}

func snappySeries(t *testing.T, ts time.Time, samples map[string]float64, job ...string) []byte {
	t.Helper()
	j := "remote"
	if len(job) > 0 {
		j = job[0]
	}
	req := &prompb.WriteRequest{}
	for name, value := range samples {
		req.Timeseries = append(req.Timeseries, prompb.TimeSeries{
			Labels: []prompb.Label{
				{Name: "__name__", Value: name},
				{Name: "job", Value: j},
			},
			Samples: []prompb.Sample{{Timestamp: ts.UnixMilli(), Value: value}},
		})
	}
	raw, err := req.Marshal()
	require.NoError(t, err)
	return snappy.Encode(nil, raw)
}
