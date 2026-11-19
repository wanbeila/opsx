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

package server

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestHelloPushesStoredTargets(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	got := make(chan *agentv1.ScrapeTargets, 1)
	ta.agent = &fakeAgentService{hostname: ta.hostname, reloaded: got}
	ta.connect(t, srv)
	require.NoError(t, srv.store.ReplaceScrapeTargets(t.Context(), "dep-1", ta.nodeID, []store.ScrapeTarget{{
		ID: "s1", DeploymentID: "dep-1", NodeID: ta.nodeID,
		Job: "app", Instance: "web", Version: "1.0.0",
		URL: "http://127.0.0.1:9187/metrics", IntervalSeconds: 15,
	}}))

	_, err := ta.control.Hello(t.Context(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	select {
	case msg := <-got:
		require.Len(t, msg.GetTargets(), 1)
		require.Equal(t, "http://127.0.0.1:9187/metrics", msg.GetTargets()[0].GetUrl())
	case <-time.After(2 * time.Second):
		t.Fatal("Hello did not push stored scrape targets")
	}

	ta2 := testNode(t, srv)
	inner := make(chan *agentv1.ScrapeTargets, 1)
	ta2.agent = &fakeAgentService{
		hostname:  ta2.hostname,
		reloadErr: errors.New("reload failed"),
		reloaded:  inner,
	}
	ta2.connect(t, srv)
	_, err = ta2.control.Hello(t.Context(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	select {
	case <-inner:
	case <-time.After(2 * time.Second):
		t.Fatal("Hello returned before the failing reload was attempted")
	}
}
