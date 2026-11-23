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

package tsdb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/golang/snappy"
	"github.com/prometheus/prometheus/prompb"
)

const (
	// SettingMetricsRemoteWrite is the settings key for the outward
	// Prometheus remote_write address. Empty means do not send.
	SettingMetricsRemoteWrite = "metrics_remote_write"
	// SettingMetricsLocal is the settings key that stops local TSDB
	// writes when its value is "false".
	SettingMetricsLocal = "metrics_local"
)

// errLocalNeedsRemote is returned when local writes are turned off and no
// external address is configured.
var errLocalNeedsRemote = errors.New("关闭本地时序库必须配置外部地址")

// forwardClient posts remote_write requests. Tests replace it to count dials.
var forwardClient = &http.Client{Timeout: 10 * time.Second}

// Forward sends one snappy-compressed Prometheus remote_write body.
// An empty endpoint does not dial.
func Forward(ctx context.Context, endpoint string, body []byte) error {
	if strings.TrimSpace(endpoint) == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	resp, err := forwardClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("tsdb: remote_write: %s", resp.Status)
	}
	return nil
}

// Maintain writes series to the local TSDB when local is true, then forwards
// them. A failed forward is logged and retried on the next call. Local
// samples are left in place. metrics_local=false with an empty endpoint
// returns errLocalNeedsRemote before anything is written.
func (db *DB) Maintain(ctx context.Context, local bool, endpoint string, series []*prompb.TimeSeries) error {
	endpoint = strings.TrimSpace(endpoint)
	if !local && endpoint == "" {
		return errLocalNeedsRemote
	}
	if local && len(series) > 0 {
		if err := db.Write(series); err != nil {
			return err
		}
	}
	if endpoint == "" {
		return nil
	}
	var extra []byte
	if len(series) > 0 {
		body, err := encodeRemoteWrite(series)
		if err != nil {
			return err
		}
		extra = body
	}
	db.flushForward(ctx, endpoint, extra)
	return nil
}

// flushForward sends any previously failed bodies and extra. Failures are
// logged and kept for the next round.
func (db *DB) flushForward(ctx context.Context, endpoint string, extra []byte) {
	db.forwardMu.Lock()
	batch := db.pending
	db.pending = nil
	db.forwardMu.Unlock()
	if len(extra) > 0 {
		batch = append(batch, extra)
	}
	if len(batch) == 0 {
		return
	}
	var failed [][]byte
	for _, body := range batch {
		if err := Forward(ctx, endpoint, body); err != nil {
			slog.Warn("tsdb: remote_write failed, will retry", "err", err)
			failed = append(failed, body)
		}
	}
	if len(failed) == 0 {
		return
	}
	db.forwardMu.Lock()
	db.pending = append(failed, db.pending...)
	db.forwardMu.Unlock()
}

// encodeRemoteWrite builds the snappy-compressed WriteRequest body already
// used by the control plane's remote_write ingest.
func encodeRemoteWrite(series []*prompb.TimeSeries) ([]byte, error) {
	req := &prompb.WriteRequest{Timeseries: make([]prompb.TimeSeries, 0, len(series))}
	for _, ts := range series {
		if ts == nil {
			continue
		}
		req.Timeseries = append(req.Timeseries, *ts)
	}
	raw, err := req.Marshal()
	if err != nil {
		return nil, fmt.Errorf("tsdb: encode remote_write: %w", err)
	}
	return snappy.Encode(nil, raw), nil
}
