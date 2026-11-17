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
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// seedAuditLog writes three records spanning the last two hours.
func seedAuditLog(t *testing.T, st *store.Store) time.Time {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	entries := []audit.Entry{
		{Timestamp: now.Add(-2 * time.Hour), Actor: "admin", SourceIP: "192.0.2.1", Action: "user.login", Result: "success"},
		{Timestamp: now.Add(-time.Hour), Actor: "admin", SourceIP: "192.0.2.1", Action: "token.create", TargetType: "token", TargetID: "t1", Params: `{"group":"prod"}`, Result: "success"},
		{Timestamp: now.Add(-30 * time.Minute), Actor: "admin", SourceIP: "192.0.2.1", Action: "node.delete", TargetType: "node", TargetID: "n1", Result: "success"},
	}
	for _, e := range entries {
		require.NoError(t, audit.Log(ctx, st, e))
	}
	return now
}

// listAuditLogs performs an authenticated GET /api/v1/audit/logs and
// decodes the response, requiring a 200 status.
func listAuditLogs(t *testing.T, h http.Handler, sess *auth.Session, query string) []map[string]any {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs"+query, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var body struct {
		Logs []map[string]any `json:"logs"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Logs
}

func TestAuditLogsList(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	seedAuditLog(t, st)

	logs := listAuditLogs(t, h, sess, "")
	require.Len(t, logs, 3)

	// Newest first, with the record fields exposed.
	require.Equal(t, "node.delete", logs[0]["action"])
	require.Equal(t, "token.create", logs[1]["action"])
	require.Equal(t, "user.login", logs[2]["action"])
	require.Equal(t, "admin", logs[0]["actor"])
	require.Equal(t, "192.0.2.1", logs[0]["source_ip"])
	require.Equal(t, "node", logs[0]["target_type"])
	require.Equal(t, "n1", logs[0]["target_id"])
	require.Equal(t, "success", logs[0]["result"])
	require.NotEmpty(t, logs[0]["timestamp"])
	require.NotEmpty(t, logs[0]["id"])
	require.Equal(t, `{"group":"prod"}`, logs[1]["params"])

	// Reading the audit log must not itself create audit records, and
	// the internal hash chain links are not exposed.
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestAuditLogsHashesNotExposed(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	seedAuditLog(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "prev_hash")
	require.NotContains(t, w.Body.String(), `"hash"`)
}

func TestAuditLogsLimit(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	seedAuditLog(t, st)

	logs := listAuditLogs(t, h, sess, "?limit=1")
	require.Len(t, logs, 1)
	require.Equal(t, "node.delete", logs[0]["action"])

	// A limit above the cap is accepted (and capped server-side).
	logs = listAuditLogs(t, h, sess, "?limit=5000")
	require.Len(t, logs, 3)
}

func TestAuditLogsTimeWindow(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	now := seedAuditLog(t, st)

	// An explicit window selects only the middle record.
	query := "?start=" + url.QueryEscape(now.Add(-90*time.Minute).Format(time.RFC3339)) +
		"&end=" + url.QueryEscape(now.Add(-45*time.Minute).Format(time.RFC3339))
	logs := listAuditLogs(t, h, sess, query)
	require.Len(t, logs, 1)
	require.Equal(t, "token.create", logs[0]["action"])

	// Records older than the default 24h window are excluded unless an
	// explicit start reaches back far enough.
	require.NoError(t, audit.Log(context.Background(), st, audit.Entry{
		Timestamp: now.Add(-48 * time.Hour), Actor: "admin", Action: "user.login", Result: "success",
	}))
	logs = listAuditLogs(t, h, sess, "")
	require.Len(t, logs, 3)
	query = "?start=" + url.QueryEscape(now.Add(-72*time.Hour).Format(time.RFC3339))
	logs = listAuditLogs(t, h, sess, query)
	require.Len(t, logs, 4)
	require.Equal(t, "user.login", logs[3]["action"])
}

func TestAuditLogsValidation(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	cases := []struct {
		name  string
		query string
	}{
		{"invalid start", "?start=yesterday"},
		{"invalid end", "?end=yesterday"},
		{"start after end", "?start=2026-01-02T00:00:00Z&end=2026-01-01T00:00:00Z"},
		{"non-numeric limit", "?limit=many"},
		{"zero limit", "?limit=0"},
		{"negative limit", "?limit=-5"},
	}
	for _, tc := range cases {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs"+tc.query, nil), sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s", tc.name)
	}
}
