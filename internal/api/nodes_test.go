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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/store"
)

// testAPINode builds a node record for API tests.
func testAPINode(id, status, group string) store.Node {
	return store.Node{
		ID:           id,
		Hostname:     id + ".example.com",
		Role:         pki.RoleAgent,
		Group:        group,
		Identity:     identity.Features{MachineID: "mid-" + id, Hostname: id},
		Status:       status,
		AgentVersion: "0.1.0",
		CreatedAt:    time.Now(),
	}
}

// createTestNode inserts a node record, failing the test on error.
func createTestNode(t *testing.T, st *store.Store, n store.Node) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), n))
}

func TestNodesListReturnsAll(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOffline, "prod"))
	createTestNode(t, st, testAPINode("node-3", store.StatusOnline, "dev"))

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Nodes []map[string]any `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Nodes, 3)
}

func TestNodesListFilters(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-2", store.StatusOffline, "prod"))
	createTestNode(t, st, testAPINode("node-3", store.StatusOnline, "dev"))

	cases := []struct {
		query string
		want  int
	}{
		{"?status=online", 2},
		{"?group=prod", 2},
		{"?status=online&group=prod", 1},
		{"?status=stopped", 0},
		{"?group=no-such-group", 0},
	}
	for _, tc := range cases {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes"+tc.query, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "query %s", tc.query)

		var body struct {
			Nodes []map[string]any `json:"nodes"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.Len(t, body.Nodes, tc.want, "query %s", tc.query)
	}
}

func TestNodesGet(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	n := testAPINode("node-1", store.StatusOnline, "prod")
	n.AgentVersion = "0.2.0"
	seen := time.Now().Truncate(time.Millisecond)
	n.LastSeen = &seen
	createTestNode(t, st, n)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "node-1", body["id"])
	require.Equal(t, "node-1.example.com", body["hostname"])
	require.Equal(t, store.StatusOnline, body["status"])
	require.Equal(t, "0.2.0", body["agent_version"])
	require.Equal(t, "prod", body["group"])
	require.NotNil(t, body["last_seen"])
	ident, ok := body["identity"].(map[string]any)
	require.True(t, ok, "identity must be an object")
	require.Equal(t, "mid-node-1", ident["machine_id"])

	// Unknown ids yield 404 with the standard error shape.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/no-such-node", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
	var errBody map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &errBody))
	require.NotEmpty(t, errBody["error"])
}

func TestNodesDelete(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	ctx := context.Background()

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1", nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Empty(t, w.Body.String())

	// The node is gone and denylisted so it cannot silently rejoin.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
	denied, err := st.IsDenied(ctx, "node-1")
	require.NoError(t, err)
	require.True(t, denied)

	// Exactly one audit record, written by the middleware (not the
	// handler), with a success result.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "node.delete", entries[0].Action)
	require.Equal(t, "node", entries[0].TargetType)
	require.Equal(t, "node-1", entries[0].TargetID)
	require.Equal(t, "success", entries[0].Result)
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestNodesDeleteNotFound(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/no-such-node", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}
