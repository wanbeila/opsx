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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql"
	"github.com/prometheus/prometheus/promql/parser"
	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// newQueryCommand builds "opsx query", evaluating PromQL against the
// control plane's metrics storage. It opens the TSDB read-only, so it
// works both while the control plane is running and after it stopped.
// Results are printed in the Prometheus HTTP API JSON format:
//
//	{"status":"success","data":{"resultType":"vector","result":[...]}}
func newQueryCommand() *cobra.Command {
	var (
		dataDir string
		instant string
		rangeQ  string
		start   string
		end     string
		step    time.Duration
		at      string
	)
	cmd := &cobra.Command{
		Use:   "query",
		Short: "执行 PromQL 指标查询",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (instant == "") == (rangeQ == "") {
				return errors.New("必须且只能指定 --instant 或 --range 之一")
			}

			// Validate the time arguments before touching the storage.
			var (
				ts             time.Time
				startTS, endTS time.Time
				err            error
			)
			if instant != "" {
				ts = time.Now()
				if at != "" {
					ts, err = time.Parse(time.RFC3339, at)
					if err != nil {
						return fmt.Errorf("--time 须为 RFC3339 格式: %w", err)
					}
				}
			} else {
				if start == "" || end == "" || step <= 0 {
					return errors.New("--range 需要 --start、--end（RFC3339）和 --step（如 1m）")
				}
				startTS, err = time.Parse(time.RFC3339, start)
				if err != nil {
					return fmt.Errorf("--start 须为 RFC3339 格式: %w", err)
				}
				endTS, err = time.Parse(time.RFC3339, end)
				if err != nil {
					return fmt.Errorf("--end 须为 RFC3339 格式: %w", err)
				}
				if endTS.Before(startTS) {
					return errors.New("--end 不能早于 --start")
				}
			}

			db, err := openQueryDB(dataDir)
			if err != nil {
				return err
			}
			defer db.Close()
			ctx := cmd.Context()

			var val parser.Value
			if instant != "" {
				val, err = db.InstantQuery(ctx, instant, ts)
			} else {
				val, err = db.RangeQuery(ctx, rangeQ, startTS, endTS, step)
			}
			if err != nil {
				return err
			}

			data, err := formatQueryValue(val)
			if err != nil {
				return err
			}
			blob, err := json.Marshal(queryResponse{Status: "success", Data: data})
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(blob))
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&instant, "instant", "", "即时查询的 PromQL 表达式")
	cmd.Flags().StringVar(&rangeQ, "range", "", "范围查询的 PromQL 表达式")
	cmd.Flags().StringVar(&start, "start", "", "范围查询起始时间（RFC3339）")
	cmd.Flags().StringVar(&end, "end", "", "范围查询结束时间（RFC3339）")
	cmd.Flags().DurationVar(&step, "step", 0, "范围查询步长（Go duration，如 1m）")
	cmd.Flags().StringVar(&at, "time", "", "即时查询求值时间（RFC3339，默认当前时间）")
	return cmd
}

// openQueryDB opens the metrics storage inside the control-plane data
// directory for read-only querying.
func openQueryDB(dataDir string) (*tsdb.ReadOnly, error) {
	dir := filepath.Join(dataDir, "tsdb")
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("数据目录尚未初始化指标存储，请先运行 opsx server")
		}
		return nil, err
	}
	db, err := tsdb.OpenReadOnly(dir)
	if err != nil {
		return nil, fmt.Errorf("打开指标存储: %w", err)
	}
	return db, nil
}

// queryResponse is the Prometheus-compatible JSON envelope printed by
// "opsx query".
type queryResponse struct {
	Status string    `json:"status"`
	Data   queryData `json:"data"`
}

type queryData struct {
	ResultType string `json:"resultType"`
	Result     any    `json:"result"`
}

// vectorSample is one instant-query result series: the metric labels and
// a single [timestamp, value] pair.
type vectorSample struct {
	Metric map[string]string `json:"metric"`
	Value  [2]any            `json:"value"`
}

// matrixSample is one range-query result series: the metric labels and
// the [timestamp, value] pairs over the queried range.
type matrixSample struct {
	Metric map[string]string `json:"metric"`
	Values [][2]any          `json:"values"`
}

// formatQueryValue renders a PromQL result in the Prometheus HTTP API
// shape: timestamps are float Unix seconds, values are strings.
func formatQueryValue(v parser.Value) (queryData, error) {
	switch val := v.(type) {
	case promql.Vector:
		samples := make([]vectorSample, 0, len(val))
		for _, s := range val {
			samples = append(samples, vectorSample{
				Metric: labelsMap(s.Metric),
				Value:  [2]any{float64(s.T) / 1000, formatFloat(s.F)},
			})
		}
		return queryData{ResultType: "vector", Result: samples}, nil
	case promql.Matrix:
		samples := make([]matrixSample, 0, len(val))
		for _, s := range val {
			points := make([][2]any, 0, len(s.Floats))
			for _, p := range s.Floats {
				points = append(points, [2]any{float64(p.T) / 1000, formatFloat(p.F)})
			}
			samples = append(samples, matrixSample{
				Metric: labelsMap(s.Metric),
				Values: points,
			})
		}
		return queryData{ResultType: "matrix", Result: samples}, nil
	case promql.Scalar:
		return queryData{
			ResultType: "scalar",
			Result:     [2]any{float64(val.T) / 1000, formatFloat(val.V)},
		}, nil
	case promql.String:
		return queryData{
			ResultType: "string",
			Result:     [2]any{float64(val.T) / 1000, val.V},
		}, nil
	default:
		return queryData{}, fmt.Errorf("不支持的查询结果类型 %T", v)
	}
}

// labelsMap converts metric labels to the JSON object used by the
// Prometheus API (including __name__).
func labelsMap(ls labels.Labels) map[string]string {
	m := make(map[string]string, ls.Len())
	ls.Range(func(l labels.Label) { m[l.Name] = l.Value })
	return m
}

// formatFloat renders a sample value the way the Prometheus API does:
// shortest decimal form, with explicit NaN / ±Inf spellings.
func formatFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	default:
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
}
