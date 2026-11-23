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
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/promql"
	"github.com/stretchr/testify/require"
)

// TestRemoteWriteFailureKeepsLocal checks that a remote_write peer
// returning 500 does not remove the sample already stored locally.
func TestRemoteWriteFailureKeepsLocal(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	db := openTestDB(t, t.TempDir())
	ctx := context.Background()
	ts := time.Now().Truncate(time.Second)
	_ = db.Maintain(ctx, true, srv.URL, []*prompb.TimeSeries{
		testSeries("opsx_up", "n1", ts, 7),
	})
	// The failed body is retried on the next round and still is not
	// removed from the local TSDB.
	_ = db.Maintain(ctx, true, srv.URL, nil)

	val, err := db.InstantQuery(ctx, "opsx_up", ts)
	require.NoError(t, err)
	vec, ok := val.(promql.Vector)
	require.True(t, ok, "expected Vector, got %T", val)
	require.Len(t, vec, 1)
	require.Equal(t, 7.0, vec[0].F)
	require.GreaterOrEqual(t, hits.Load(), int32(2))
}

// TestLocalOffNeedsRemote rejects turning the local TSDB off without an
// external address.
func TestLocalOffNeedsRemote(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	err := db.Maintain(context.Background(), false, "", nil)
	require.EqualError(t, err, "关闭本地时序库必须配置外部地址")
}

// TestEmptyEndpointDoesNotDial keeps the dial count at zero when the
// remote_write address is empty.
func TestEmptyEndpointDoesNotDial(t *testing.T) {
	var dials atomic.Int32
	prev := forwardClient
	forwardClient = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	t.Cleanup(func() { forwardClient = prev })

	db := openTestDB(t, t.TempDir())
	ts := time.Now().Truncate(time.Second)
	err := db.Maintain(context.Background(), true, "", []*prompb.TimeSeries{
		testSeries("opsx_up", "n1", ts, 1),
	})
	require.NoError(t, err)
	require.Equal(t, int32(0), dials.Load())
}
