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

package agent

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/relay"
	"github.com/suaniao-tech/opsx/internal/wire"
)

func TestEmptyRelaysDialsServers(t *testing.T) {
	order, _ := relay.DialOrder(nil, -1, time.Now(), time.Time{})
	require.Empty(t, order)

	path := t.TempDir() + "/agent.yaml"
	require.NoError(t, SaveConfig(path, Config{Servers: []string{"https://cp.example:8443"}}))
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.Empty(t, cfg.Relays)
}

func TestSetRelaysPersistsConfig(t *testing.T) {
	path := t.TempDir() + "/agent.yaml"
	require.NoError(t, SaveConfig(path, Config{Servers: []string{"https://cp.example:8443"}}))
	svc := &agentService{configPath: path}
	_, err := svc.SetRelays(t.Context(), &agentv1.RelayList{Addresses: []string{"10.0.0.5:7443"}})
	require.NoError(t, err)
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.Equal(t, []string{"10.0.0.5:7443"}, cfg.Relays)
}

func TestDialRelayOutlivesCancel(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := wire.Accept(w, r)
		if err != nil {
			return
		}
		time.Sleep(time.Second)
		sess.Close()
	}))
	defer srv.Close()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	via := probe.Addr().String()
	probe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&relay.Server{}).Serve(ctx, via, srv.Listener.Addr().String())
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", via, 50*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 2*time.Second, 10*time.Millisecond)

	runner := &runner{
		opts:   Options{Config: Config{Servers: []string{srv.URL}}, Version: "test"},
		tlsCfg: &tls.Config{InsecureSkipVerify: true},
	}
	dialCtx, dialCancel := context.WithCancel(context.Background())
	sess, err := runner.dialRelay(dialCtx, via)
	require.NoError(t, err)
	dialCancel()
	time.Sleep(50 * time.Millisecond)
	stream, err := sess.Open()
	require.NoError(t, err)
	stream.Close()
	sess.Close()
}
