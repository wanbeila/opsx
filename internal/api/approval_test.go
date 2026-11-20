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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestApprovalCreateApproveReject(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)
	release := sessionFor(t, st, "rel", "release", authz.Scope{})

	w := postApproval(t, h, admin, "deployment.delete", "/api/v1/deployments/dep-1")
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	created := decodeApproval(t, w)
	require.Equal(t, "deployment.delete", created.Operation)
	require.Equal(t, "pending", created.Status)
	require.Len(t, created.ID, 64)
	require.NotContains(t, w.Body.String(), "secret-value")

	again := postApproval(t, h, admin, "deployment.delete", "/api/v1/deployments/dep-1")
	require.Equal(t, http.StatusCreated, again.Code, again.Body.String())
	require.Equal(t, created.ID, decodeApproval(t, again).ID)
	rows, err := st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 1)

	var audits int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = ?`, "approval.request").Scan(&audits))
	require.Equal(t, 2, audits)

	self := httptest.NewRecorder()
	h.ServeHTTP(self, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+created.ID+"/approve", nil), admin))
	require.Equal(t, http.StatusForbidden, self.Code)
	require.JSONEq(t, `{"error":"cannot approve your own request"}`, self.Body.String())
	got, err := st.GetApproval(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)

	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+created.ID+"/approve", nil), reader))
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.JSONEq(t, `{"error":"forbidden"}`, denied.Body.String())

	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+created.ID+"/approve", nil), release))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	require.Equal(t, "approved", decodeApproval(t, ok).Status)
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = ? AND result = 'success'`, "approval.approve").Scan(&audits))
	require.Equal(t, 1, audits)

	visible := listApprovals(t, h, release)
	require.Empty(t, visible, "an approved request is not a pending item release can still approve")
	own := listApprovals(t, h, admin)
	require.Len(t, own, 1)
	require.Equal(t, created.ID, own[0].ID)

	fresh := postApproval(t, h, admin, "deployment.delete", "/api/v1/deployments/dep-2")
	require.Equal(t, http.StatusCreated, fresh.Code, fresh.Body.String())
	second := decodeApproval(t, fresh)
	pending := listApprovals(t, h, release)
	require.Len(t, pending, 1)
	require.Equal(t, second.ID, pending[0].ID)
	require.NotContains(t, fresh.Body.String(), "secret-value")

	hidden := listApprovals(t, h, reader)
	require.Empty(t, hidden)

	rej := httptest.NewRecorder()
	h.ServeHTTP(rej, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+second.ID+"/reject", nil), reader))
	require.Equal(t, http.StatusForbidden, rej.Code)

	cancel := httptest.NewRecorder()
	h.ServeHTTP(cancel, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+second.ID+"/reject", nil), admin))
	require.Equal(t, http.StatusOK, cancel.Code, cancel.Body.String())
	got, err = st.GetApproval(context.Background(), second.ID)
	require.NoError(t, err)
	require.Equal(t, "rejected", got.Status)

	againApprove := httptest.NewRecorder()
	h.ServeHTTP(againApprove, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+second.ID+"/approve", nil), release))
	require.Equal(t, http.StatusConflict, againApprove.Code)
	require.JSONEq(t, `{"error":"approval is not pending"}`, againApprove.Body.String())
}

func TestApprovalUnknownAndMissing(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)

	unknown := postApproval(t, h, admin, "nope", "x")
	require.Equal(t, http.StatusBadRequest, unknown.Code)
	require.JSONEq(t, `{"error":"unknown operation"}`, unknown.Body.String())
	rows, err := st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Empty(t, rows)

	ops := sessionFor(t, st, "ops1", "ops", authz.Scope{})
	denied := postApproval(t, h, ops, "deployment.delete", "/api/v1/deployments/dep-1")
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.JSONEq(t, `{"error":"forbidden"}`, denied.Body.String())

	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/missing/approve", nil), admin))
	require.Equal(t, http.StatusNotFound, missing.Code)
	require.JSONEq(t, `{"error":"approval not found"}`, missing.Body.String())
}

func TestApprovalExpired(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)
	release := sessionFor(t, st, "rel", "release", authz.Scope{})
	created := decodeApproval(t, postApproval(t, h, admin, "deployment.delete", "/api/v1/deployments/dep-1"))
	_, err := st.DB().Exec(`UPDATE approvals SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixMilli(), created.ID)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+created.ID+"/approve", nil), release))
	require.Equal(t, http.StatusConflict, w.Code)
	require.JSONEq(t, `{"error":"approval expired"}`, w.Body.String())
	got, err := st.GetApproval(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)

	code, proceed, body := callGate(t, st, admin, "deployment.delete", "/api/v1/deployments/dep-1", created.ID)
	require.False(t, proceed)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "approval expired", body["error"])
}

func TestRequireReadyApprovalDefaultAndEmpty(t *testing.T) {
	st := openTestStore(t)
	admin := newSession(t, st)
	payload := "/api/v1/deployments/dep-1"

	code, proceed, body := callGate(t, st, admin, "deployment.delete", payload, "")
	require.False(t, proceed)
	require.Equal(t, http.StatusAccepted, code)
	require.Equal(t, true, body["approval_required"])
	require.Equal(t, "deployment.delete", body["operation"])
	id, _ := body["id"].(string)
	require.Len(t, id, 64)

	code, proceed, body = callGate(t, st, admin, "deployment.delete", payload, "")
	require.False(t, proceed)
	require.Equal(t, http.StatusAccepted, code)
	require.Equal(t, id, body["id"])
	rows, err := st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 1)

	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, ""))
	_, proceed, _ = callGate(t, st, admin, "deployment.delete", payload, "")
	require.True(t, proceed)
	rows, err = st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Len(t, rows, 1)
}

func TestApprovalGateConsumesOnce(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)
	release := sessionFor(t, st, "rel", "release", authz.Scope{})
	payload := "/api/v1/deployments/dep-1"
	created := decodeApproval(t, postApproval(t, h, admin, "deployment.delete", payload))
	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+created.ID+"/approve", nil), release))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	_, proceed, body := callGate(t, st, admin, "deployment.delete", "other-payload", created.ID)
	require.False(t, proceed)
	require.Equal(t, "approval does not match this request", body["error"])
	got, err := st.GetApproval(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, "approved", got.Status)

	code, proceed, _ := callGate(t, st, admin, "deployment.delete", payload, created.ID)
	require.True(t, proceed)
	require.Equal(t, http.StatusOK, code)
	got, err = st.GetApproval(context.Background(), created.ID)
	require.NoError(t, err)
	require.Equal(t, "consumed", got.Status)

	code, proceed, body = callGate(t, st, admin, "deployment.delete", payload, created.ID)
	require.False(t, proceed)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "approval is not approved", body["error"])
}

func TestPolicyEmptyIsOff(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)
	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	got := getPolicy(t, h, reader)
	require.Equal(t, approval.DefaultOperations(), got)

	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, withSession(httptest.NewRequest(http.MethodPut, "/api/v1/approvals/policy", strings.NewReader(`{"operations":[]}`)), reader))
	require.Equal(t, http.StatusForbidden, denied.Code)

	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, withSession(httptest.NewRequest(http.MethodPut, "/api/v1/approvals/policy", strings.NewReader(`{"operations":["nope"]}`)), admin))
	require.Equal(t, http.StatusBadRequest, bad.Code)
	require.JSONEq(t, `{"error":"unknown operation"}`, bad.Body.String())
	require.Equal(t, approval.DefaultOperations(), getPolicy(t, h, admin))
	_, err := st.GetSetting(context.Background(), store.ApprovalOperationsSetting)
	require.ErrorIs(t, err, store.ErrNotFound)

	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPut, "/api/v1/approvals/policy", strings.NewReader(`{"operations":[]}`)), admin))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	require.Empty(t, getPolicy(t, h, reader))
	stored, err := st.GetSetting(context.Background(), store.ApprovalOperationsSetting)
	require.NoError(t, err)
	require.Equal(t, "", stored)
	var policyAudits int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = ?`, "approval.policy").Scan(&policyAudits))
	require.GreaterOrEqual(t, policyAudits, 1)
}

func TestSettingsCannotCarryApprovalPolicy(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings",
		strings.NewReader(`{"settings":{"approval_operations":""}}`)), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "unknown setting: approval_operations")
	_, err := st.GetSetting(context.Background(), store.ApprovalOperationsSetting)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestEnrollSessionRejectedFromApprovals(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	_ = newSession(t, st)
	sess, err := auth.CreateEnrollSession(context.Background(), st, "admin")
	require.NoError(t, err)

	w := postApproval(t, h, sess, "deployment.delete", "/api/v1/deployments/dep-1")
	require.Equal(t, http.StatusForbidden, w.Code)
	require.JSONEq(t, `{"error":"totp enrollment required"}`, w.Body.String())
	rows, err := st.ListApprovals(context.Background())
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestRequesterCannotApproveOwnDelete(t *testing.T) {
	st := openTestStore(t)
	h := deploymentRouter(t, st)
	seedDeployment(t, st, "dep-1")
	admin := newSession(t, st)
	other, err := auth.CreateSession(context.Background(), st, "admin")
	require.NoError(t, err)

	w := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID
	requireDeployment(t, st, "dep-1")

	approve := httptest.NewRecorder()
	h.ServeHTTP(approve, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), other))
	require.Equal(t, http.StatusForbidden, approve.Code)
	require.JSONEq(t, `{"error":"cannot approve your own request"}`, approve.Body.String())
	requireDeployment(t, st, "dep-1")
}

func TestReadonlyCannotApproveDelete(t *testing.T) {
	st := openTestStore(t)
	h := deploymentRouter(t, st)
	seedDeployment(t, st, "dep-1")
	admin := newSession(t, st)
	reader := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	w := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID

	approve := httptest.NewRecorder()
	h.ServeHTTP(approve, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), reader))
	require.Equal(t, http.StatusForbidden, approve.Code)
	require.JSONEq(t, `{"error":"forbidden"}`, approve.Body.String())
	requireDeployment(t, st, "dep-1")
}

func TestApprovalConsumedOnce(t *testing.T) {
	st := openTestStore(t)
	h := deploymentRouter(t, st)
	seedDeployment(t, st, "dep-1")
	admin := newSession(t, st)
	release := sessionFor(t, st, "rel", "release", authz.Scope{})

	w := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID
	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), release))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	deleted := deleteDeploymentReq(t, h, admin, "dep-1", id)
	require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())
	_, err := st.GetDeployment(context.Background(), "dep-1")
	require.ErrorIs(t, err, store.ErrNotFound)

	again := deleteDeploymentReq(t, h, admin, "dep-1", id)
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	require.JSONEq(t, `{"error":"approval is not approved"}`, again.Body.String())
	_, err = st.GetDeployment(context.Background(), "dep-1")
	require.ErrorIs(t, err, store.ErrNotFound)
	var successes int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE action = ? AND result = 'success'`, "deployment.delete").Scan(&successes))
	require.Equal(t, 2, successes, "the 202 and the real delete are both 2xx; a second delete would be a third success")
}

func TestExpiredApprovalDoesNotDelete(t *testing.T) {
	st := openTestStore(t)
	h := deploymentRouter(t, st)
	seedDeployment(t, st, "dep-1")
	admin := newSession(t, st)

	w := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID
	_, err := st.DB().Exec(`UPDATE approvals SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).UnixMilli(), id)
	require.NoError(t, err)

	again := deleteDeploymentReq(t, h, admin, "dep-1", id)
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	require.JSONEq(t, `{"error":"approval expired"}`, again.Body.String())
	requireDeployment(t, st, "dep-1")
}

func TestSoleAdminUsesPolicyNotSelfApproval(t *testing.T) {
	st := openTestStore(t)
	h := deploymentRouter(t, st)
	seedDeployment(t, st, "dep-1")
	admin := newSession(t, st)

	w := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID
	approve := httptest.NewRecorder()
	h.ServeHTTP(approve, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), admin))
	require.Equal(t, http.StatusForbidden, approve.Code)
	requireDeployment(t, st, "dep-1")

	kept := make([]string, 0, len(approval.DefaultOperations()))
	for _, name := range approval.DefaultOperations() {
		if name != "deployment.delete" {
			kept = append(kept, name)
		}
	}
	body, err := json.Marshal(map[string]any{"operations": kept})
	require.NoError(t, err)
	put := httptest.NewRecorder()
	h.ServeHTTP(put, withSession(httptest.NewRequest(http.MethodPut, "/api/v1/approvals/policy", strings.NewReader(string(body))), admin))
	require.Equal(t, http.StatusOK, put.Code, put.Body.String())

	deleted := deleteDeploymentReq(t, h, admin, "dep-1", "")
	require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())
	_, err = st.GetDeployment(context.Background(), "dep-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestSecretRotateNeedsApproval(t *testing.T) {
	st := openTestStore(t)
	key, err := seal.LoadOrCreateKey(filepath.Join(t.TempDir(), "master.key"), true)
	require.NoError(t, err)
	secrets := sitesecret.NewService(st, key)
	h := NewRouter(st, RouterOptions{SiteSecrets: secrets})
	admin := newSession(t, st)
	ops := sessionFor(t, st, "ops1", "ops", authz.Scope{})
	ctx := context.Background()
	spec := pkgformat.ParamSpec{Name: "hmac", Type: "string", Secret: true, Scope: "site", SiteKey: "hmac_key", Generate: "random32", Rotate: "dual"}
	_, err = secrets.Ensure(ctx, sitesecret.Scope{SiteKey: "hmac_key"}, spec)
	require.NoError(t, err)
	before, err := secrets.Get(ctx, sitesecret.Scope{SiteKey: "hmac_key"})
	require.NoError(t, err)
	beforeCurrent := before.(map[string]any)["current"]

	w := postWithApproval(t, h, admin, "/api/v1/site-secrets/hmac_key/rotate", "")
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"approval_required":true`)
	id := decodeApproval(t, w).ID
	current, err := secrets.Get(ctx, sitesecret.Scope{SiteKey: "hmac_key"})
	require.NoError(t, err)
	require.Equal(t, beforeCurrent, current.(map[string]any)["current"])

	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), ops))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	rotated := postWithApproval(t, h, admin, "/api/v1/site-secrets/hmac_key/rotate", id)
	require.Equal(t, http.StatusNoContent, rotated.Code, rotated.Body.String())
	after, err := secrets.Get(ctx, sitesecret.Scope{SiteKey: "hmac_key"})
	require.NoError(t, err)
	got, okMap := after.(map[string]any)
	require.True(t, okMap)
	require.NotEqual(t, beforeCurrent, got["current"])
}

func deploymentRouter(t *testing.T, st *store.Store) http.Handler {
	t.Helper()
	return NewRouter(st, RouterOptions{Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil)})
}

func seedDeployment(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, st.CreateDeployment(context.Background(), store.DeploymentRecord{
		ID: id, Name: id, PackageID: "pkg", Runtime: "systemd",
		Targets: `{"group":"prod"}`, Values: `{}`, Bind: `{}`, Rollout: `{"batch":1,"max_failures":0}`,
		Replicas: 1, CreatedAt: now, UpdatedAt: now,
	}))
}

func requireDeployment(t *testing.T, st *store.Store, id string) {
	t.Helper()
	_, err := st.GetDeployment(context.Background(), id)
	require.NoError(t, err)
}

func deleteDeploymentReq(t *testing.T, h http.Handler, sess *auth.Session, id, approvalID string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/deployments/"+id, nil), sess)
	if approvalID != "" {
		req.Header.Set("X-Approval-Id", approvalID)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func postWithApproval(t *testing.T, h http.Handler, sess *auth.Session, path, approvalID string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodPost, path, nil), sess)
	if approvalID != "" {
		req.Header.Set("X-Approval-Id", approvalID)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

type approvalJSON struct {
	ID        string `json:"id"`
	Operation string `json:"operation"`
	Payload   string `json:"payload"`
	Requester string `json:"requester"`
	Status    string `json:"status"`
}

func postApproval(t *testing.T, h http.Handler, sess *auth.Session, operation, payload string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"operation": operation, "payload": payload})
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals", strings.NewReader(string(body))), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decodeApproval(t *testing.T, w *httptest.ResponseRecorder) approvalJSON {
	t.Helper()
	var got approvalJSON
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	return got
}

func listApprovals(t *testing.T, h http.Handler, sess *auth.Session) []approvalJSON {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/approvals", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Approvals []approvalJSON `json:"approvals"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Approvals
}

func getPolicy(t *testing.T, h http.Handler, sess *auth.Session) []string {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/approvals/policy", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Operations []string `json:"operations"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Operations
}

func callGate(t *testing.T, st *store.Store, sess *auth.Session, operation, payload, approvalID string) (int, bool, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/deployments/dep-1", nil)
	req = req.WithContext(context.WithValue(req.Context(), sessionContextKey{}, sess))
	if approvalID != "" {
		req.Header.Set("X-Approval-Id", approvalID)
	}
	w := httptest.NewRecorder()
	proceed := requireReadyApproval(w, req, st, operation, payload)
	var body map[string]any
	if w.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	}
	return w.Code, proceed, body
}

func TestApprovedRetryWithoutHeaderReportsStatus(t *testing.T) {
	st := openTestStore(t)
	admin := newSession(t, st)
	now := time.Now()
	require.NoError(t, st.CreateApproval(context.Background(), "appr-ready", "deployment.delete", "/api/v1/deployments/dep-1", admin.Username, now))
	require.NoError(t, st.ApproveApproval(context.Background(), "appr-ready", "other", now))

	code, proceed, body := callGate(t, st, admin, "deployment.delete", "/api/v1/deployments/dep-1", "")
	require.Equal(t, http.StatusAccepted, code)
	require.False(t, proceed)
	require.Equal(t, true, body["approval_required"])
	require.Equal(t, "approved", body["status"])
	require.Equal(t, "appr-ready", body["id"])
}

func TestScopedReleaseCannotApproveOtherDeployment(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)
	scoped := sessionFor(t, st, "scoped", "release", authz.Scope{Deployments: []string{"dep-other"}})
	envScoped := sessionFor(t, st, "envuser", "release", authz.Scope{Envs: []string{"prod"}})
	open := sessionFor(t, st, "open", "release", authz.Scope{})

	w := postApproval(t, h, admin, "deployment.delete", "/api/v1/deployments/dep-1")
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID

	for _, sess := range []*auth.Session{scoped, envScoped} {
		denied := httptest.NewRecorder()
		h.ServeHTTP(denied, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), sess))
		require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
		require.Empty(t, listApprovals(t, h, sess))
	}

	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, withSession(httptest.NewRequest(http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil), open))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
}
