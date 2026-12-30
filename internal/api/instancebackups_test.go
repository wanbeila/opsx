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
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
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

func TestBackupStorageView(t *testing.T) {
	st := openTestStore(t)
	plain, stored := strings.Repeat("a", 64), strings.Repeat("b", 64)
	_, err := st.DB().Exec(`INSERT INTO instance_backups
		(id, schedule_id, path, sha256, size_bytes, created_at, kind, storage_format, stored_bytes, stored_sha256, wrapped_keyset)
		VALUES ('new', 'daily', 'new.opsxbk', ?, 1024, 4, 'postgres_custom', 'sealed_v1', 1100, ?, 'private-marker'),
		       ('old', 'daily', 'old.dump', ?, 1024, 3, 'postgres_custom', 'plain_v0', 0, '', ''),
		       ('meta', 'daily', 'meta.json', ?, 12, 2, 'metadata', 'plain_v0', 0, '', ''),
		       ('other', 'daily', 'other.dump', ?, 1024, 1, 'postgres_custom', 'future', 0, '', '')`,
		plain, stored, plain, plain, plain)
	require.NoError(t, err)
	svc := instancebackup.New(st, instancebackup.Options{PauseInstanceBackups: true})
	h := NewRouter(st, RouterOptions{InstanceBackups: svc})
	cookie := loginAdminCookie(t, st, h)
	get := func(suffix string, out any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/instance-backups"+suffix, nil)
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		require.NotContains(t, w.Body.String(), "keyset")
		require.NotContains(t, w.Body.String(), "private-marker")
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), out))
	}
	var res struct{ Backups []map[string]any }
	get("", &res)
	require.Len(t, res.Backups, 4)
	b := res.Backups[0]
	require.Equal(t, "sealed_v1", b["storage_format"])
	require.Equal(t, plain, b["sha256"])
	require.EqualValues(t, 1024, b["size_bytes"])
	require.Equal(t, stored, b["stored_sha256"])
	require.EqualValues(t, 1100, b["stored_bytes"])
	for _, old := range res.Backups[1:3] {
		require.Equal(t, "plain_v0", old["storage_format"])
		require.Equal(t, "", old["stored_sha256"])
		require.EqualValues(t, 0, old["stored_bytes"])
	}
	require.Equal(t, "metadata", res.Backups[2]["kind"])
	require.Equal(t, "future", res.Backups[3]["storage_format"])
	var schedules map[string]any
	get("/schedules", &schedules)
	require.Equal(t, true, schedules["scheduler_paused"])
}

func TestInstanceBackupAPILifecycle(t *testing.T) {
	st := openTestStore(t)
	destDir := t.TempDir()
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
		SameDisk: func(p string) bool { return p == sameDiskPath },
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
		Paused    *bool                        `json:"scheduler_paused"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	require.NotNil(t, listResp.Paused)
	require.False(t, *listResp.Paused)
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
	require.Equal(t, "metadata", b.Kind)

	// Verify backup.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/"+backupID+"/verify", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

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

func TestRestoreApprovalBoundToTarget(t *testing.T) {
	testRestoreApproval(t, "pg16", instancebackup.KindPostgresCustom, "postgres", "app")
}

func TestMySQLRestoreApproval(t *testing.T) {
	testRestoreApproval(t, "mysql-8.0.40-1", instancebackup.KindMySQLSQL, "mysql", "app")
}

func TestRedisRestoreApproval(t *testing.T) {
	testRestoreApproval(t, "redis-7.4.2-1", instancebackup.KindRedisRDB, "invalid_target", "all")
}

func TestAppRestoreApproval(t *testing.T) {
	for _, scope := range []string{"nginx_bind", "nginx_volume"} {
		t.Run(scope, func(t *testing.T) {
			testRestoreApproval(t, "nginx-1.27.3-1", instancebackup.KindAppTar, "invalid_target", scope)
		})
	}
}

func testRestoreApproval(t *testing.T, pkg, kind, system, database string) {
	t.Helper()
	ctx := t.Context()
	st := openTestStore(t)
	createTestNode(t, st, testAPINode("n", store.StatusOnline, "blue"))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "pg", PackageID: pkg}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "d", NodeID: "n"}))
	calls := 0
	field, otherField := "target_database", "target_instance"
	invalid := []string{"", system, "a b", strings.Repeat("a", 65)}
	if kind == instancebackup.KindRedisRDB || kind == instancebackup.KindAppTar {
		field, otherField = otherField, field
		if kind == instancebackup.KindAppTar {
			field = "target_copy"
		}
		invalid = append(invalid, strings.Repeat("a", 33), "A", "-test", "0", "x/y")
	} else {
		invalid = append(invalid, database)
	}
	svc := instancebackup.New(st, instancebackup.Options{
		MasterKey:   &seal.Key{1},
		ArchiveKind: func(string) (string, error) { return kind, nil },
		ArchiveRoot: filepath.Join(t.TempDir(), "instance-backups"),
		Resolve: func(context.Context, string) (instancebackup.Source, error) {
			return instancebackup.Source{DeploymentID: "d", NodeID: "n", PackageID: pkg, Database: database, Identity: "stable"}, nil
		},
		InspectApp: func(_ context.Context, src instancebackup.Source) (instancebackup.Source, error) {
			src.AppFingerprint, src.Identity = "mount", "pinned"
			return src, nil
		},
		Dump: func(_ context.Context, _ instancebackup.Source, w io.Writer) error {
			if kind == instancebackup.KindAppTar {
				var buf bytes.Buffer
				tw := tar.NewWriter(&buf)
				for _, e := range []struct {
					name, body string
					kind       byte
				}{{"opsx.scope", database, tar.TypeReg}, {"config/default.conf", "fixture", tar.TypeReg}, {"html/", "", tar.TypeDir}} {
					require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Size: int64(len(e.body)), Mode: 0755, Typeflag: e.kind, Format: tar.FormatUSTAR}))
					_, err := io.WriteString(tw, e.body)
					require.NoError(t, err)
				}
				require.NoError(t, tw.Close())
				_, err := w.Write(append(buf.Bytes(), make([]byte, 10240-buf.Len())...))
				return err
			}
			if kind == instancebackup.KindRedisRDB {
				_, err := io.WriteString(w, "REDIS0012\xff12345678")
				return err
			}
			if kind == instancebackup.KindMySQLSQL {
				_, err := io.WriteString(w, "-- mysql fixture\n")
				return err
			}
			_, err := io.WriteString(w, "PGDMP\x01\x0f\x00\x04\x08\x01payload")
			return err
		},
		CheckDump: func(_ context.Context, _ instancebackup.Source, r io.Reader) error {
			_, err := io.Copy(io.Discard, r)
			return err
		},
		RestoreApp: func(ctx context.Context, src instancebackup.Source, b instancebackup.Backup, target string, r io.Reader) error {
			calls++
			require.Equal(t, "mount", src.AppFingerprint)
			require.Equal(t, instancebackup.KindAppTar, b.Kind)
			require.Equal(t, "copy1", target)
			return apparchive.Check(ctx, database, r)
		},
		RestoreRedis: func(_ context.Context, _ instancebackup.Source, b instancebackup.Backup, target string, r io.Reader) error {
			calls++
			require.Equal(t, instancebackup.KindRedisRDB, b.Kind)
			require.Equal(t, "copy1", target)
			return instancebackup.CheckRedisRDB(r)
		},
		RestoreNew: func(_ context.Context, _ instancebackup.Source, target string, r io.Reader) error {
			require.NotEqual(t, instancebackup.KindRedisRDB, kind)
			require.NotEqual(t, instancebackup.KindAppTar, kind)
			calls++
			require.Equal(t, "copy1", target)
			_, err := io.Copy(io.Discard, r)
			return err
		},
	})
	require.NoError(t, svc.SaveSchedule(ctx, instancebackup.Schedule{ID: "s", Deployment: "d", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Kind: "local", Path: "instance-backups"}}, true))
	b, err := svc.Run(ctx, "s", time.Now())
	require.NoError(t, err)
	h := NewRouter(st, RouterOptions{InstanceBackups: svc})
	login := func(name, group, role string) *auth.Session {
		require.NoError(t, st.CreateUser(ctx, store.User{Username: name, Role: role, PasswordHash: []byte("test"), Scope: authz.Scope{Groups: []string{group}, Deployments: []string{"d"}, Envs: []string{"default"}}}))
		sess, err := auth.CreateSession(ctx, st, name)
		require.NoError(t, err)
		return sess
	}
	actor, reviewer, other, reader := login("actor", "blue", "ops"), login("reviewer", "blue", "release"), login("other", "red", "ops"), login("reader", "blue", "readonly")
	post := func(raw []byte, id string) *httptest.ResponseRecorder {
		req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/instance-backups/"+b.ID+"/restore", bytes.NewReader(raw)), actor)
		req.Header.Set("X-Approval-Id", id)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	restore := func(target, id string) *httptest.ResponseRecorder {
		raw, err := json.Marshal(map[string]string{field: target})
		require.NoError(t, err)
		return post(raw, id)
	}
	for _, body := range []string{
		`{}`, `{"` + otherField + `":"copy1"}`, `{"` + field + `":"copy1","` + otherField + `":null}`,
		`{"` + field + `":null}`, `{"` + field + `":"copy1","image":"override"}`,
		`{"` + field + `":"copy2","` + field + `":"copy1"}`, `{"` + field + `":"copy1"}{}`,
		`{"target_copy":"copy1","target_instance":"copy1"}`, `{"target_copy":"copy1","directory":"/tmp"}`,
		`{"target_copy":"copy1","volume":"existing"}`, `{"target_copy":"copy1","storage":"bind"}`,
		`{"` + strings.ToUpper(field) + `":"copy1"}`,
	} {
		require.Equal(t, http.StatusBadRequest, post([]byte(body), "").Code, body)
	}
	for _, target := range invalid {
		require.Equal(t, http.StatusBadRequest, restore(target, "").Code)
	}
	pending := restore("copy1", "")
	require.Equal(t, http.StatusAccepted, pending.Code, pending.Body.String())
	var response struct{ ID string }
	require.NoError(t, json.Unmarshal(pending.Body.Bytes(), &response))
	rec, err := st.GetApproval(ctx, response.ID)
	require.NoError(t, err)
	require.Equal(t, instancebackup.RestorePayload(b, "copy1"), rec.Payload)
	require.Contains(t, rec.Payload, "copy1")
	const path = "/api/v1/approvals"
	suffix := fmt.Sprintf(`,"storage_format":"sealed_v1","stored_sha256":"%s","stored_bytes":%d}`, b.StoredSHA256, b.StoredBytes)
	require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, actor, http.MethodPost, path, map[string]string{"operation": "instance.restore", "payload": strings.Replace(rec.Payload, suffix, "}", 1)}).Code)
	if kind == instancebackup.KindAppTar {
		require.Equal(t, `{"kind":"app_tar","backup_id":"`+b.ID+`","sha256":"`+b.SHA256+`","deployment_id":"d","node_id":"n","source_identity":"pinned","scope":"`+database+`","target_copy":"copy1"`+suffix, rec.Payload)
		for _, forged := range []string{
			strings.Replace(rec.Payload, "pinned", "changed", 1),
			strings.Replace(rec.Payload, database, map[string]string{"nginx_bind": "nginx_volume", "nginx_volume": "nginx_bind"}[database], 1),
			strings.Replace(rec.Payload, "target_copy", "target_instance", 1),
			strings.Replace(rec.Payload, "app_tar", "mysql_sql", 1),
			strings.Replace(rec.Payload, b.SHA256, "changed", 1),
		} {
			require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, actor, http.MethodPost, path, map[string]string{"operation": "instance.restore", "payload": forged}).Code)
		}
	} else if kind == instancebackup.KindRedisRDB {
		require.Equal(t, `{"kind":"redis_rdb","backup_id":"`+b.ID+`","sha256":"`+b.SHA256+`","deployment_id":"d","node_id":"n","target_instance":"copy1"`+suffix, rec.Payload)
		for _, forged := range []string{
			strings.Replace(rec.Payload, "redis_rdb", "mysql_sql", 1),
			strings.Replace(rec.Payload, b.SHA256, "changed", 1),
			strings.Replace(rec.Payload, "target_instance", "target_database", 1),
		} {
			require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, actor, http.MethodPost, path, map[string]string{"operation": "instance.restore", "payload": forged}).Code)
		}
	} else {
		require.Equal(t, `{"backup_id":"`+b.ID+`","sha256":"`+b.SHA256+`","deployment_id":"d","node_id":"n","target_database":"copy1"`+suffix, rec.Payload)
	}
	require.NoError(t, st.CreateApproval(ctx, "old", "instance.restore", b.ID, "actor", time.Now()))
	require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, reviewer, http.MethodPost, path+"/old/approve", nil).Code)
	require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, other, http.MethodPost, path, map[string]string{"operation": "instance.restore", "payload": rec.Payload}).Code)
	for _, u := range []*auth.Session{other, reader, actor} {
		require.Equal(t, http.StatusForbidden, doAuthedJSON(t, h, u, http.MethodPost, path+"/"+response.ID+"/approve", nil).Code)
	}
	require.NotContains(t, doAuthedJSON(t, h, other, http.MethodGet, path, nil).Body.String(), response.ID)
	require.Contains(t, doAuthedJSON(t, h, reviewer, http.MethodGet, path, nil).Body.String(), "copy1")
	require.Equal(t, http.StatusOK, doAuthedJSON(t, h, reviewer, http.MethodPost, path+"/"+response.ID+"/approve", nil).Code)
	require.Equal(t, http.StatusConflict, restore("copy2", response.ID).Code)
	require.NoError(t, st.UpdateUserRole(ctx, "reviewer", "readonly", authz.Scope{}))
	require.Equal(t, http.StatusForbidden, restore("copy1", response.ID).Code)
	require.Zero(t, calls)
	require.NoError(t, st.UpdateUserRole(ctx, "reviewer", "release", authz.Scope{}))
	ok := restore("copy1", response.ID)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	if kind == instancebackup.KindAppTar {
		if database == "nginx_volume" {
			require.JSONEq(t, `{"id":"`+b.ID+`","target_copy":"copy1","restored":true,"storage":"volume","directory":"/var/lib/opsx-app-restores/copy1","volume":"opsx-app-restore-copy1"}`, ok.Body.String())
		} else {
			require.JSONEq(t, `{"id":"`+b.ID+`","target_copy":"copy1","restored":true,"storage":"bind","directory":"/var/lib/opsx-app-restores/copy1"}`, ok.Body.String())
		}
	} else if kind == instancebackup.KindRedisRDB {
		require.JSONEq(t, `{"id":"`+b.ID+`","target_instance":"copy1","restored":true,"container":"opsx-redis-restore-copy1"}`, ok.Body.String())
	} else {
		require.JSONEq(t, `{"id":"`+b.ID+`","target_database":"copy1","restored":true}`, ok.Body.String())
	}
	require.Equal(t, http.StatusConflict, restore("copy1", response.ID).Code)
	require.Equal(t, 1, calls)
}
