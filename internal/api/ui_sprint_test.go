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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/store"
)

// --- settings ---

func TestSettingsGetDefaults(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Settings map[string]string `json:"settings"`
		Defaults map[string]string `json:"defaults"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "15d", body.Settings["tsdb_retention"])
	require.Equal(t, "10000", body.Settings["series_limit_per_target"])
	require.Equal(t, body.Defaults["tsdb_retention"], body.Settings["tsdb_retention"])
}

func TestSettingsPutUpdates(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	token := newCSRFToken(t)

	payload := `{"settings":{"tsdb_retention":"7d","series_limit_per_node":"20000"}}`
	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(payload)), sess)
	req = withCSRF(req, token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Settings map[string]string `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "7d", body.Settings["tsdb_retention"])
	require.Equal(t, "20000", body.Settings["series_limit_per_node"])

	// Persisted: a fresh GET reflects the update.
	req2 := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), sess)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	require.Contains(t, w2.Body.String(), `"7d"`)
}

func TestSettingsPutRejectsUnknownKey(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	token := newCSRFToken(t)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings",
		strings.NewReader(`{"settings":{"bogus_key":"1"}}`)), sess)
	req = withCSRF(req, token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestSettingsPutRejectsEmptyValue(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	token := newCSRFToken(t)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings",
		strings.NewReader(`{"settings":{"tsdb_retention":"  "}}`)), sess)
	req = withCSRF(req, token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

// --- audit verify ---

func TestAuditVerifyFreshChain(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	token := newCSRFToken(t)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", nil), sess)
	req = withCSRF(req, token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"valid":true`)
}

// --- node facts ---

func seedNodeWithFacts(t *testing.T, st *store.Store, id string) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: id, Hostname: "web-01", Role: pki.RoleAgent, Group: "prod",
		Status: store.StatusOnline, CreatedAt: time.Now(),
	}))
	facts := &agentv1.Facts{
		Hostname: "web-01", Os: "linux", OsVersion: "Ubuntu 22.04", Kernel: "5.15.0-91",
		Arch: "amd64", CpuCores: 8, MemoryBytes: 16 << 30,
		Disks: []*agentv1.Disk{{Mountpoint: "/data", Device: "/dev/sdb", Fstype: "ext4", TotalBytes: 500 << 30}},
	}
	blob, err := proto.Marshal(facts)
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), id, blob, time.Now())
	require.NoError(t, err)
}

func TestNodeFacts(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	seedNodeWithFacts(t, st, "n1")

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/n1/facts", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var fv factsView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &fv))
	require.Equal(t, "web-01", fv.Hostname)
	require.Equal(t, "5.15.0-91", fv.Kernel)
	require.Len(t, fv.Disks, 1)
	require.Equal(t, "/data", fv.Disks[0].Mountpoint)
}

func TestNodeFactsNotFound(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: "n2", Hostname: "bare", Role: pki.RoleAgent, Status: store.StatusOnline, CreatedAt: time.Now(),
	}))

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/n2/facts", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestNodeFactsHistory(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	seedNodeWithFacts(t, st, "n1")

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/n1/facts-history", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		History []factsHistoryEntry `json:"history"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.History, 1)
	require.Equal(t, "web-01", body.History[0].Facts.Hostname)
}

// --- backup & key escrow ---

func newBackupTestRouter(t *testing.T) (http.Handler, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	keyFile := filepath.Join(dir, "master.key")
	require.NoError(t, os.WriteFile(keyFile, []byte("dummy"), 0o600))
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, DataDir: dir, MasterKeyFile: keyFile})
	return h, st, dir
}

func TestBackupCreateListDownload(t *testing.T) {
	h, st, _ := newBackupTestRouter(t)
	sess := newSession(t, st)
	token := newCSRFToken(t)

	// Create.
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/backup", nil), sess)
	req = withCSRF(req, token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var bv backupView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &bv))
	require.True(t, strings.HasSuffix(bv.Name, ".tar.gz"))
	require.Positive(t, bv.Size)

	// List.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), bv.Name)

	// Download.
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups/"+bv.Name+"/download", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, int64(w.Body.Len()), bv.Size)
}

func TestBackupDownloadRejectsTraversal(t *testing.T) {
	h, st, _ := newBackupTestRouter(t)
	sess := newSession(t, st)
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups/..%2f..%2fmaster.key/download", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestKeyEscrowStatus(t *testing.T) {
	h, st, _ := newBackupTestRouter(t)
	sess := newSession(t, st)
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/key-escrow/status", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"master_key_present":true`)
}

func TestBackupNotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotImplemented, w.Code)
}
