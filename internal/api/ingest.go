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
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"

	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

const remoteNodeKey = "remote"

type ingestAPI struct {
	st      *store.Store
	db      *tsdb.DB
	limiter *tsdb.SeriesLimiter
	onDrop  func(nodeID, target string, dropped int)
}

func (a *ingestAPI) remoteWrite(w http.ResponseWriter, r *http.Request) {
	scope, status := bearerScope(r, a.st)
	if status != 0 {
		writeError(w, status, "unauthorized")
		return
	}
	if scope != store.APITokenScopeWrite {
		writeError(w, http.StatusForbidden, "metrics.write scope required")
		return
	}
	if r.Header.Get("Content-Type") != "application/x-protobuf" {
		writeError(w, http.StatusUnsupportedMediaType, "content type must be application/x-protobuf")
		return
	}
	if a.db == nil {
		writeError(w, http.StatusNotImplemented, "metrics storage not configured")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body")
		return
	}
	decoded, err := snappy.Decode(nil, body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "snappy decode")
		return
	}
	var req prompb.WriteRequest
	if err := req.Unmarshal(decoded); err != nil {
		writeError(w, http.StatusBadRequest, "decode write request")
		return
	}
	series := make([]*prompb.TimeSeries, 0, len(req.Timeseries))
	for i := range req.Timeseries {
		series = append(series, &req.Timeseries[i])
	}
	target := "remote_write"
	if len(series) > 0 {
		for _, l := range series[0].Labels {
			if l.Name == "job" && l.Value != "" {
				target = l.Value
				break
			}
		}
	}
	dropped := 0
	if a.limiter != nil {
		series, dropped = a.limiter.Check(remoteNodeKey, target, series)
	}
	if dropped > 0 && a.onDrop != nil {
		a.onDrop(remoteNodeKey, target, dropped)
	}
	if err := a.writeSeries(r.Context(), series); err != nil {
		writeError(w, http.StatusInternalServerError, "write metrics")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *ingestAPI) otlpMetrics(w http.ResponseWriter, r *http.Request) {
	scope, status := bearerScope(r, a.st)
	if status != 0 {
		writeError(w, status, "unauthorized")
		return
	}
	if scope != store.APITokenScopeWrite {
		writeError(w, http.StatusForbidden, "metrics.write scope required")
		return
	}
	if a.db == nil {
		writeError(w, http.StatusNotImplemented, "metrics storage not configured")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body")
		return
	}
	var req colmetricspb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "decode otlp metrics")
		return
	}
	series, target := otlpSeries(&req)
	dropped := 0
	if a.limiter != nil {
		series, dropped = a.limiter.Check(remoteNodeKey, target, series)
	}
	if dropped > 0 && a.onDrop != nil {
		a.onDrop(remoteNodeKey, target, dropped)
	}
	if err := a.writeSeries(r.Context(), series); err != nil {
		writeError(w, http.StatusInternalServerError, "write metrics")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// writeSeries stores the batch locally unless metrics_local=false, then
// forwards it to metrics_remote_write.
func (a *ingestAPI) writeSeries(ctx context.Context, series []*prompb.TimeSeries) error {
	if a.db == nil {
		return errors.New("metrics storage not configured")
	}
	local, endpoint := metricsSink(ctx, a.st)
	return a.db.Maintain(ctx, local, endpoint, series)
}

func metricsSink(ctx context.Context, st *store.Store) (bool, string) {
	local := true
	if raw, err := st.GetSetting(ctx, tsdb.SettingMetricsLocal); err == nil && strings.TrimSpace(raw) == "false" {
		local = false
	}
	endpoint := ""
	if raw, err := st.GetSetting(ctx, tsdb.SettingMetricsRemoteWrite); err == nil {
		endpoint = strings.TrimSpace(raw)
	}
	return local, endpoint
}

func otlpSeries(req *colmetricspb.ExportMetricsServiceRequest) ([]*prompb.TimeSeries, string) {
	target := "otlp"
	var series []*prompb.TimeSeries
	for _, rm := range req.GetResourceMetrics() {
		job := attrString(rm.GetResource().GetAttributes(), "service.name")
		if job == "" {
			job = "otlp"
		}
		if target == "otlp" && job != "otlp" {
			target = job
		}
		for _, sm := range rm.GetScopeMetrics() {
			for _, metric := range sm.GetMetrics() {
				for _, point := range otlpNumberPoints(metric) {
					value, ok := otlpNumber(point)
					if !ok || metric.GetName() == "" {
						continue
					}
					labels := []prompb.Label{
						{Name: "__name__", Value: metric.GetName()},
						{Name: "job", Value: job},
					}
					for _, kv := range point.GetAttributes() {
						if kv.GetKey() == "" || kv.GetKey() == "__name__" || kv.GetKey() == "job" {
							continue
						}
						labels = append(labels, prompb.Label{Name: kv.GetKey(), Value: anyString(kv.GetValue())})
					}
					series = append(series, &prompb.TimeSeries{
						Labels:  labels,
						Samples: []prompb.Sample{{Value: value, Timestamp: int64(point.GetTimeUnixNano() / 1e6)}},
					})
				}
			}
		}
	}
	return series, target
}

func otlpNumberPoints(metric *metricspb.Metric) []*metricspb.NumberDataPoint {
	switch data := metric.GetData().(type) {
	case *metricspb.Metric_Gauge:
		if data.Gauge == nil {
			return nil
		}
		return data.Gauge.GetDataPoints()
	case *metricspb.Metric_Sum:
		if data.Sum == nil {
			return nil
		}
		return data.Sum.GetDataPoints()
	default:
		return nil
	}
}

func otlpNumber(point *metricspb.NumberDataPoint) (float64, bool) {
	switch value := point.GetValue().(type) {
	case *metricspb.NumberDataPoint_AsDouble:
		return value.AsDouble, true
	case *metricspb.NumberDataPoint_AsInt:
		return float64(value.AsInt), true
	default:
		return 0, false
	}
}

func attrString(attrs []*commonpb.KeyValue, key string) string {
	for _, kv := range attrs {
		if kv.GetKey() == key {
			return anyString(kv.GetValue())
		}
	}
	return ""
}

func anyString(v *commonpb.AnyValue) string {
	switch value := v.GetValue().(type) {
	case *commonpb.AnyValue_StringValue:
		return value.StringValue
	case *commonpb.AnyValue_IntValue:
		return strconv.FormatInt(value.IntValue, 10)
	case *commonpb.AnyValue_DoubleValue:
		return strconv.FormatFloat(value.DoubleValue, 'f', -1, 64)
	case *commonpb.AnyValue_BoolValue:
		if value.BoolValue {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func (a *ingestAPI) promQuery(w http.ResponseWriter, r *http.Request) {
	if !a.allowRead(w, r) {
		return
	}
	if err := mergeForm(r); err != nil {
		writeError(w, http.StatusBadRequest, "invalid form")
		return
	}
	metricsQueryHandler(a.db)(w, r)
}

func (a *ingestAPI) promQueryRange(w http.ResponseWriter, r *http.Request) {
	if !a.allowRead(w, r) {
		return
	}
	if err := mergeForm(r); err != nil {
		writeError(w, http.StatusBadRequest, "invalid form")
		return
	}
	metricsQueryRangeHandler(a.db)(w, r)
}

func mergeForm(r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	q := r.URL.Query()
	for k, vs := range r.PostForm {
		if q.Get(k) != "" {
			continue
		}
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	r.URL.RawQuery = q.Encode()
	return nil
}

func (a *ingestAPI) allowRead(w http.ResponseWriter, r *http.Request) bool {
	scope, status := bearerScope(r, a.st)
	if status != 0 {
		writeError(w, status, "unauthorized")
		return false
	}
	if scope != store.APITokenScopeRead {
		writeError(w, http.StatusForbidden, "metrics.read scope required")
		return false
	}
	return true
}
