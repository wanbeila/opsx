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
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/prometheus/promql"
	"github.com/prometheus/prometheus/promql/parser"

	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// maxRangePoints caps how many evaluation steps one range query may
// request, mirroring the Prometheus HTTP API limit so a single request
// cannot exhaust the query engine.
const maxRangePoints = 11000

// metricsQueryHandler serves GET /api/v1/metrics/query?query=<promql>&time=<rfc3339>:
// an instant PromQL query evaluated at time (default: now). When no TSDB
// is configured the endpoint reports 501.
func metricsQueryHandler(db *tsdb.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			writeError(w, http.StatusNotImplemented, "metrics storage not configured")
			return
		}
		query := r.URL.Query().Get("query")
		if query == "" {
			writeError(w, http.StatusBadRequest, "query parameter is required")
			return
		}
		ts, ok := timeParam(w, r, "time", time.Now())
		if !ok {
			return
		}
		val, err := db.InstantQuery(r.Context(), query, ts)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeQueryResult(w, val)
	}
}

// metricsQueryRangeHandler serves
// GET /api/v1/metrics/query_range?query=<promql>&start=<rfc3339>&end=<rfc3339>&step=<duration>:
// a range PromQL query over [start, end] at the given step (default 1m).
// When no TSDB is configured the endpoint reports 501.
func metricsQueryRangeHandler(db *tsdb.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			writeError(w, http.StatusNotImplemented, "metrics storage not configured")
			return
		}
		q := r.URL.Query()
		query := q.Get("query")
		if query == "" {
			writeError(w, http.StatusBadRequest, "query parameter is required")
			return
		}
		if q.Get("start") == "" || q.Get("end") == "" {
			writeError(w, http.StatusBadRequest, "start and end parameters are required")
			return
		}
		start, ok := timeParam(w, r, "start", time.Time{})
		if !ok {
			return
		}
		end, ok := timeParam(w, r, "end", time.Time{})
		if !ok {
			return
		}
		if !end.After(start) {
			writeError(w, http.StatusBadRequest, "end must be after start")
			return
		}
		step := time.Minute
		if v := q.Get("step"); v != "" {
			d, err := parsePromStep(v)
			if err != nil {
				writeError(w, http.StatusBadRequest, `step must be a positive duration such as "1m" or seconds`)
				return
			}
			step = d
		}
		if end.Sub(start)/step > maxRangePoints {
			writeError(w, http.StatusBadRequest, "range exceeds 11000 evaluation points")
			return
		}
		val, err := db.RangeQuery(r.Context(), query, start, end, step)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeQueryResult(w, val)
	}
}

// timeParam parses an RFC3339 timestamp query parameter. An empty value
// yields def; a malformed value writes a 400 response and returns
// ok=false.
func timeParam(w http.ResponseWriter, r *http.Request, name string, def time.Time) (time.Time, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	t, err := parsePromTime(v)
	if err != nil {
		writeError(w, http.StatusBadRequest, name+" must be an RFC3339 timestamp or unix time")
		return time.Time{}, false
	}
	return t, true
}

func parsePromTime(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return time.Time{}, err
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}

func parsePromStep(v string) (time.Duration, error) {
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 {
		if err == nil {
			err = strconv.ErrRange
		}
		return 0, err
	}
	return time.Duration(f * float64(time.Second)), nil
}

// writeQueryResult renders a PromQL value in the Prometheus HTTP API
// response shape: {"status":"success","data":{"resultType":...,"result":...}}.
// Empty vectors and matrices are normalized to [] rather than null.
func writeQueryResult(w http.ResponseWriter, val parser.Value) {
	switch v := val.(type) {
	case promql.Vector:
		if v == nil {
			val = promql.Vector{}
		}
	case promql.Matrix:
		if v == nil {
			val = promql.Matrix{}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data": map[string]any{
			"resultType": string(val.Type()),
			"result":     val,
		},
	})
}
