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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func loginAdminCookie(t *testing.T, st *store.Store, h http.Handler) *http.Cookie {
	t.Helper()
	seedAdmin(t, st, "TestPass!123456")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, loginRequest("admin", "TestPass!123456"))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	for _, c := range w.Result().Cookies() {
		if c.Name == "opsx_session" {
			return c
		}
	}
	t.Fatal("missing opsx_session cookie")
	return nil
}

func TestInstanceBackupAPILifecycleAndRestoreApproval(t *testing.T) {
	st := openTestStore(t)
	destDir := t.TempDir()
	instDir := t.TempDir()
	verifyDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(instDir, "marker"), []byte("old-state"), 0o644))

	pkg, err := pkgformat.ParsePackage([]byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata: { name: pg, version: 16.0.0, revision: 1 }\nhooks:\n  backup: { builtin: postgres.dump }\n"))
	require.NoError(t, err)

	sameDiskPath := filepath.Join(destDir, "same-disk")
	svc := instancebackup.New(st, instancebackup.Options{
		Package: func(string) (*pkgformat.Package, error) { return pkg, nil },
		Write: func(dest string) (string, error) {
			data := []byte("snapshot-payload")
			if err := os.WriteFile(dest, data, 0o644); err != nil {
				return "", err
			}
			sum := sha256.Sum256(data)
			return hex.EncodeToString(sum[:]), nil
		},
		SameDisk:    func(p string) bool { return p == sameDiskPath },
		InstanceDir: func(string) string { return instDir },
		VerifyRoot:  verifyDir,
	})
	h := NewRouter(st, RouterOptions{InstanceBackups: svc})
	cookie := loginAdminCookie(t, st, h)

	// Same-disk without ack returns 409 with code.
	body, _ := json.Marshal(map[string]any{
		"id":            "sch-same",
		"deployment":    "pg-main",
		"every_seconds": 3600,
		"keep":          2,
		"dest_kind":     "local",
		"dest_path":     sameDiskPath,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/schedules", bytes.NewReader(body))
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "same_disk_ack_required")

	// Save schedule on separate path.
	body, _ = json.Marshal(map[string]any{
		"id":            "sch-1",
		"deployment":    "pg-main",
		"every_seconds": 3600,
		"keep":          2,
		"dest_kind":     "local",
		"dest_path":     destDir,
		"verify":        true,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/schedules", bytes.NewReader(body))
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	// List schedules.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/instance-backups/schedules", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var listResp struct {
		Schedules []instanceBackupScheduleView `json:"schedules"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	require.Len(t, listResp.Schedules, 1)
	require.Equal(t, "sch-1", listResp.Schedules[0].ID)

	// Run backup immediately.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/schedules/sch-1/run", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var runResp struct {
		Backup instanceBackupView `json:"backup"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &runResp))
	backupID := runResp.Backup.ID
	require.NotEmpty(t, backupID)
	require.Equal(t, "metadata", runResp.Backup.Kind)
	require.Equal(t, "local", runResp.Backup.DestKind)
	require.Equal(t, int64(len("snapshot-payload")), runResp.Backup.SizeBytes)

	// Explicit archive fixture for the approval and marker workflow.
	_, err = st.DB().Exec(`UPDATE instance_backups SET kind='postgres_custom', deployment_id='dep1',
		node_id='node1', package_id='pg16', database_name='app' WHERE id=?`, backupID)
	require.NoError(t, err)

	// List backups.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/instance-backups?schedule_id=sch-1", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var backupsResp struct {
		Backups []instanceBackupView `json:"backups"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &backupsResp))
	require.Len(t, backupsResp.Backups, 1)
	b := backupsResp.Backups[0]
	require.Equal(t, "postgres_custom", b.Kind)
	require.Equal(t, "dep1", b.DeploymentID)
	require.Equal(t, "node1", b.NodeID)
	require.Equal(t, "pg16", b.PackageID)
	require.Equal(t, "app", b.Database)

	// Verify backup.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/"+backupID+"/verify", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Restore without approval returns 202 and opens an approval request.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/"+backupID+"/restore", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	var apprResp struct {
		ApprovalRequired bool   `json:"approval_required"`
		ID               string `json:"id"`
		Operation        string `json:"operation"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &apprResp))
	require.True(t, apprResp.ApprovalRequired)
	require.Equal(t, "instance.restore", apprResp.Operation)

	// Approve by a second user, then retry restore with X-Approval-Id.
	require.NoError(t, st.ApproveApproval(context.Background(), apprResp.ID, "sec-reviewer", time.Now()))
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/"+backupID+"/restore", nil)
	req.AddCookie(cookie)
	req.Header.Set("X-Approval-Id", apprResp.ID)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	gotMarker, err := os.ReadFile(filepath.Join(instDir, "marker"))
	require.NoError(t, err)
	require.Equal(t, "snapshot-payload", string(gotMarker))

	// Delete schedule.
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/instance-backups/schedules/sch-1", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)
}

func TestLicenseImportAndActivationExport(t *testing.T) {
	st := openTestStore(t)
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	h := NewRouter(st, RouterOptions{CA: ca})
	cookie := loginAdminCookie(t, st, h)

	// Export activation request.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/license/activation-request", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var act map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &act))
	require.NotEmpty(t, act["body"])
	require.NotEmpty(t, act["sig"])

	// Import signed standard license.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	licJSON := `{"license_id":"LIC-2026-01","type":"standard","customer":"ACME","not_before":"2026-01-01T00:00:00Z","not_after":"2028-01-01T00:00:00Z","grace_days":15}`
	sig := ed25519.Sign(priv, []byte(licJSON))
	payload, _ := json.Marshal(map[string]string{
		"license_json": licJSON,
		"signature":    base64.StdEncoding.EncodeToString(sig),
		"vendor_pub":   base64.StdEncoding.EncodeToString(pub),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/license/import", bytes.NewReader(payload))
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "LIC-2026-01")
}

func TestSeparationStatusEndpoint(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	cookie := loginAdminCookie(t, st, h)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/separation", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"off"`)

	require.NoError(t, st.PutSetting(context.Background(), store.SeparationSetting, "on"))
	req = httptest.NewRequest(http.MethodGet, "/api/v1/separation", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"on"`)
}

func TestLegacyRestoreAPI(t *testing.T) {
	st := openTestStore(t)
	_, err := st.DB().Exec(`INSERT INTO instance_backups(id, schedule_id, path, sha256, created_at)
		VALUES ('old', 'deleted', 'pg.dump', 'abc', 123)`)
	require.NoError(t, err)
	h := NewRouter(st, RouterOptions{InstanceBackups: instancebackup.New(st, instancebackup.Options{})})
	cookie := loginAdminCookie(t, st, h)
	for _, approval := range []string{"", "previous-approval"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/old/restore", nil)
		req.AddCookie(cookie)
		req.Header.Set("X-Approval-Id", approval)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "metadata_only")
	}
	approvals, err := st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Empty(t, approvals)
}
