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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

func stageForTest(ctx context.Context, currentPath, nextPath string, sigOK bool, now time.Time) error {
	_, err := agent.Stage(ctx, currentPath, nextPath, sigOK, now)
	return err
}

func TestUpgradeDoesNotStartItself(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "opsx-agent")
	next := filepath.Join(dir, "opsx-agent.next")
	require.NoError(t, os.WriteFile(current, []byte("old-agent"), 0o755))
	require.NoError(t, os.WriteFile(next, []byte("new-agent"), 0o755))

	start := time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	up := NewAgentUpgrader(func() time.Time { return start }, stageForTest)
	up.SetNodes([]AgentUpgradeNode{{
		ID:          "node-1",
		CurrentPath: current,
		NextPath:    next,
		SigOK:       true,
	}})

	st := openTestStore(t)
	_ = NewRouter(st, RouterOptions{AgentUpgrade: up})

	up.Advance(start.Add(30 * time.Minute))

	require.Empty(t, up.State("node-1"))
	got, err := os.ReadFile(current)
	require.NoError(t, err)
	require.Equal(t, []byte("old-agent"), got)
	_, err = os.Stat(current + ".prev")
	require.True(t, os.IsNotExist(err))
}

func TestUpgradeStopsLaterBatches(t *testing.T) {
	dir := t.TempDir()
	firstCurrent := filepath.Join(dir, "node-1")
	firstNext := filepath.Join(dir, "node-1.next")
	secondCurrent := filepath.Join(dir, "node-2")
	secondNext := filepath.Join(dir, "node-2.next")
	require.NoError(t, os.WriteFile(firstCurrent, []byte("node-1-old"), 0o755))
	require.NoError(t, os.WriteFile(firstNext, []byte("node-1-new"), 0o755))
	require.NoError(t, os.WriteFile(secondCurrent, []byte("node-2-old"), 0o755))
	require.NoError(t, os.WriteFile(secondNext, []byte("node-2-new"), 0o755))

	up := NewAgentUpgrader(func() time.Time {
		return time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	}, stageForTest)
	up.SetNodes([]AgentUpgradeNode{
		{ID: "node-1", CurrentPath: firstCurrent, NextPath: firstNext, SigOK: false},
		{ID: "node-2", CurrentPath: secondCurrent, NextPath: secondNext, SigOK: true},
	})

	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{AgentUpgrade: up})
	sess := newSession(t, st)

	body := bytes.NewBufferString(`{"artifact_id":"sha256-agent","batch":1,"max_failures":0}`)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/agents/upgrade", body), sess)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, true, resp["stopped"])
	require.NotEqual(t, "completed", resp["status"])

	got, err := os.ReadFile(secondCurrent)
	require.NoError(t, err)
	require.Equal(t, []byte("node-2-old"), got)
	_, err = os.Stat(secondCurrent + ".prev")
	require.True(t, os.IsNotExist(err))
}

func TestUpgradeWithNoNodesIsNotSuccess(t *testing.T) {
	up := NewAgentUpgrader(func() time.Time {
		return time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)
	}, stageForTest)
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{AgentUpgrade: up})
	sess := newSession(t, st)

	body := bytes.NewBufferString(`{"artifact_id":"sha256-agent","batch":1,"max_failures":0}`)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/agents/upgrade", body), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.NotContains(t, w.Body.String(), "completed")
}

func TestUpgradeDynamicStoreNodesAndDispatcher(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	// Seed an artifact and mixed nodes: 2 online agents, 1 offline agent, 1 online SSH node.
	const artSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	require.NoError(t, st.PutArtifactMeta(ctx, store.ArtifactMeta{
		SHA256:    artSHA,
		Size:      1024,
		Name:      "opsx-agent-linux-amd64",
		CreatedAt: time.Now(),
	}))
	for _, n := range []store.Node{
		{ID: "agent-1", Hostname: "a1", Role: pki.RoleAgent, Group: "prod", Status: store.StatusOnline, AccessMode: store.AccessModeAgent, CreatedAt: time.Now()},
		{ID: "agent-2", Hostname: "a2", Role: pki.RoleAgent, Group: "prod", Status: store.StatusOnline, AccessMode: store.AccessModeAgent, CreatedAt: time.Now()},
		{ID: "agent-off", Hostname: "a3", Role: pki.RoleAgent, Group: "prod", Status: store.StatusOffline, AccessMode: store.AccessModeAgent, CreatedAt: time.Now()},
		{ID: "ssh-1", Hostname: "s1", Role: pki.RoleAgent, Group: "prod", Status: store.StatusOnline, AccessMode: store.AccessModeSSH, CreatedAt: time.Now()},
	} {
		require.NoError(t, st.CreateNode(ctx, n))
	}

	var upgraded []string
	up := NewAgentUpgrader(time.Now, nil)
	up.SetStoreAndDispatcher(st, func(_ context.Context, node store.Node, artifactID string) error {
		require.Equal(t, artSHA, artifactID)
		upgraded = append(upgraded, node.ID)
		return nil
	})

	h := NewRouter(st, RouterOptions{AgentUpgrade: up})
	sess := newSession(t, st)

	body := bytes.NewBufferString(`{"artifact_id":"` + artSHA + `","batch":1,"max_failures":0}`)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/agents/upgrade", body), sess)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, "completed", resp["status"])
	require.Equal(t, float64(0), resp["failed"])
	require.ElementsMatch(t, []string{"agent-1", "agent-2"}, upgraded)
}
