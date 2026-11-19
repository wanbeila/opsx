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
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/drift"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func newDriftAPI(t *testing.T, st *store.Store, sessions task.SessionLookup) (http.Handler, *deployment.Service, *drift.Service) {
	t.Helper()
	tasks := task.NewService(st, sessions, nil)
	deps := deployment.NewService(st, tasks, sessions, nil, nil, nil, nil)
	deps.PollInterval = 5 * time.Millisecond
	svc := drift.NewService(st, tasks, sessions, deps, nil)
	svc.PollInterval = 5 * time.Millisecond
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: tasks, Deployments: deps, Drift: svc})
	return h, deps, svc
}

func seedDriftDeployment(t *testing.T, st *store.Store, h http.Handler, sess *auth.Session, values map[string]any) string {
	t.Helper()
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	if values != nil {
		if _, ok := values["token"]; ok {
			require.NoError(t, addSecretParam(st, pkgID, "token"))
		}
	}
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")
	body := deploymentCreateBody("myapp", pkgID, map[string]any{"nodes": []string{"node-1"}})
	if values != nil {
		body["values"] = values
	}
	w := postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	return decodeDeploymentView(t, w).ID
}

func addSecretParam(st *store.Store, pkgID, name string) error {
	rec, err := st.GetPackage(context.Background(), pkgID)
	if err != nil {
		return err
	}
	old := []byte("    greeting: { type: string, default: hello }\n")
	extra := []byte("    greeting: { type: string, default: hello }\n    " + name + ": { type: string, secret: true }\n")
	rec.Manifest = bytes.Replace(rec.Manifest, old, extra, 1)
	return st.PutPackage(context.Background(), rec)
}

func insertDrift(t *testing.T, st *store.Store, id, depID, path, content, status string) {
	t.Helper()
	require.NoError(t, st.CreateDriftRecord(context.Background(), store.DriftRecord{
		ID:            id,
		DeploymentID:  depID,
		NodeID:        "node-1",
		Path:          path,
		ExpectedSHA:   "abc",
		ActualSHA:     "def",
		ActualContent: content,
		Status:        status,
		DetectedAt:    time.Now(),
	}))
}

func deleteAuthed(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodDelete, path, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestDriftListAPI(t *testing.T) {
	st := openTestStore(t)
	sess := newSession(t, st)
	bare := NewRouter(st, RouterOptions{CSRFEnabled: true})
	w := getTask(t, bare, sess, "/api/v1/drift")
	require.Equal(t, http.StatusNotImplemented, w.Code, w.Body.String())

	h, _, _ := newDriftAPI(t, st, offlineSessions{})
	depID := seedDriftDeployment(t, st, h, sess, nil)
	conf := "/opt/opsx/apps/myapp/shared/app.conf"
	insertDrift(t, st, "drift-open", depID, conf, "greeting=edited\n", store.DriftStatusOpen)
	insertDrift(t, st, "drift-kept", depID, "/opt/opsx/apps/myapp/shared/other.conf", "kept", store.DriftStatusAccepted)

	w = getTask(t, h, sess, "/api/v1/drift?status=open")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var listed struct {
		Drift []driftView `json:"drift"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
	require.Len(t, listed.Drift, 1)
	require.Equal(t, "drift-open", listed.Drift[0].ID)
	require.Equal(t, "greeting=edited\n", listed.Drift[0].ActualContent)

	w = getTask(t, h, sess, "/api/v1/drift/drift-open")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var one driftView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &one))
	require.Contains(t, one.ExpectedContent, "greeting=")
	require.Empty(t, one.ExpectedHint)

	w = getTask(t, h, sess, "/api/v1/drift/missing")
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestDriftDiffMasksSecrets(t *testing.T) {
	st := openTestStore(t)
	h, _, _ := newDriftAPI(t, st, offlineSessions{})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, map[string]any{"token": "s3cr3t-value"})
	insertDrift(t, st, "drift-secret", depID, "/opt/opsx/apps/myapp/shared/app.conf", "token=s3cr3t-value\n", store.DriftStatusOpen)

	w := getTask(t, h, sess, "/api/v1/drift?status=open")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "s3cr3t-value")
	require.Contains(t, w.Body.String(), "******")

	w = getTask(t, h, sess, "/api/v1/drift/drift-secret")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "s3cr3t-value")
	require.Contains(t, w.Body.String(), "******")
}

func TestDriftAcceptAPI(t *testing.T) {
	st := openTestStore(t)
	h, _, _ := newDriftAPI(t, st, offlineSessions{})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, nil)
	path := "/opt/opsx/apps/myapp/shared/app.conf"
	insertDrift(t, st, "drift-accept", depID, path, "greeting=kept\n", store.DriftStatusOpen)

	w := postTask(t, h, sess, "/api/v1/drift/drift-accept/accept", nil)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	rec, err := st.GetDriftRecord(context.Background(), "drift-accept")
	require.NoError(t, err)
	require.Equal(t, store.DriftStatusAccepted, rec.Status)
	patch, err := st.GetFilePatch(context.Background(), depID, path)
	require.NoError(t, err)
	require.Equal(t, "greeting=kept\n", patch.Content)

	w = postTask(t, h, sess, "/api/v1/drift/drift-accept/accept", nil)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var saw bool
	for _, e := range entries {
		if e.Action == "drift.accept" && e.TargetID == "drift-accept" {
			saw = true
		}
	}
	require.True(t, saw, "missing drift.accept audit entry")
}

func TestDriftOverwriteAPI(t *testing.T) {
	st := openTestStore(t)
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}
	h, _, _ := newDriftAPI(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, nil)

	w := postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	waitDeploymentNode(t, h, sess, depID, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")

	insertDrift(t, st, "drift-over", depID, "/opt/opsx/apps/myapp/shared/app.conf", "manual\n", store.DriftStatusOpen)
	before, err := st.ListTasks(context.Background(), "node-1", "")
	require.NoError(t, err)

	w = postTask(t, h, sess, "/api/v1/drift/drift-over/overwrite", nil)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "overwriting")

	require.Eventually(t, func() bool {
		rec, err := st.GetDriftRecord(context.Background(), "drift-over")
		return err == nil && rec.Status == store.DriftStatusOverwritten
	}, 5*time.Second, 20*time.Millisecond)

	after, err := st.ListTasks(context.Background(), "node-1", "")
	require.NoError(t, err)
	require.Greater(t, len(after), len(before))

	w = postTask(t, h, sess, "/api/v1/drift/missing/overwrite", nil)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestPatchesAPI(t *testing.T) {
	st := openTestStore(t)
	h, _, _ := newDriftAPI(t, st, offlineSessions{})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, map[string]any{"token": "s3cr3t-value"})
	path := "/opt/opsx/apps/myapp/shared/app.conf"
	require.NoError(t, st.UpsertFilePatch(context.Background(), store.FilePatch{
		DeploymentID: depID,
		Path:         path,
		Content:      "token=s3cr3t-value\n",
		AcceptedBy:   "admin",
		CreatedAt:    time.Now(),
	}))

	w := getTask(t, h, sess, "/api/v1/deployments/"+depID+"/patches")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "s3cr3t-value")
	require.Contains(t, w.Body.String(), "******")
	require.Contains(t, w.Body.String(), path)

	w = deleteAuthed(t, h, sess, "/api/v1/deployments/"+depID+"/patches"+path)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	_, err := st.GetFilePatch(context.Background(), depID, path)
	require.ErrorIs(t, err, store.ErrNotFound)

	w = deleteAuthed(t, h, sess, "/api/v1/deployments/"+depID+"/patches"+path)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
}

func TestOverrideAPI(t *testing.T) {
	st := openTestStore(t)
	h, deps, _ := newDriftAPI(t, st, offlineSessions{})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, nil)
	noon := time.Date(2026, 11, 19, 12, 0, 0, 0, time.Local)
	require.NoError(t, st.PutSetting(context.Background(), "change_window",
		`{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`))
	deps.SetChangeGate(func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, noon)
	})

	w := postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy", nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "变更窗口外，需 override")

	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy?override=true", nil)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var overrideOK bool
	for _, e := range entries {
		if e.Action == "change.override" && e.Result == "success" && e.TargetID == depID {
			overrideOK = true
		}
	}
	require.True(t, overrideOK, "missing successful change.override audit")

	require.NoError(t, st.PutSetting(context.Background(), "change_freeze", `{"frozen":true,"reason":"维护冻结"}`))
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID+"/deploy?override=true", nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "维护冻结")
}

func TestCheckNowAPI(t *testing.T) {
	st := openTestStore(t)
	client := &baselineAgentClient{eventsFn: func(taskID string) []*agentv1.TaskEvent {
		now := time.Now().UnixMilli()
		return []*agentv1.TaskEvent{
			{TaskId: taskID, Seq: 1, Type: task.EventTaskStarted, Timestamp: now},
			{TaskId: taskID, Seq: 2, Type: task.EventTaskSucceeded, Timestamp: now},
		}
	}}
	h, _, _ := newDriftAPI(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	require.NoError(t, st.UpsertExpectedFile(context.Background(), store.ExpectedFile{
		DeploymentID: "dep-1",
		NodeID:       "node-1",
		Path:         "/opt/opsx/apps/myapp/shared/app.conf",
		SHA256:       "abc",
		UpdatedAt:    time.Now(),
	}))

	w := postTask(t, h, sess, "/api/v1/drift/check-now", map[string]any{"node_id": "node-1"})
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "checking")

	require.Eventually(t, func() bool {
		tasks, err := st.ListTasks(context.Background(), "node-1", "")
		if err != nil {
			return false
		}
		for _, tk := range tasks {
			if tk.Instance == "drift-node-1" && tk.Status == store.TaskStatusSucceeded {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)
}

func TestSettingsChangeKeys(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	w := getTask(t, h, sess, "/api/v1/settings")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"drift_interval":"300"`)
	require.Contains(t, w.Body.String(), `"change_window"`)
	require.Contains(t, w.Body.String(), `"change_freeze"`)

	w = postSettings(t, h, sess, map[string]string{
		"change_window":  `{"enabled":true,"days":[1,2,3,4,5],"start":"22:00","end":"06:00"}`,
		"change_freeze":  `{"frozen":false,"reason":""}`,
		"drift_interval": "120",
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Settings map[string]string `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "120", body.Settings["drift_interval"])
	require.Contains(t, body.Settings["change_window"], `"enabled":true`)

	w = postSettings(t, h, sess, map[string]string{"drift_interval": "10"})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = postSettings(t, h, sess, map[string]string{"change_window": "not-json"})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = postSettings(t, h, sess, map[string]string{
		"change_window": `{"enabled":true,"days":[1],"start":"25:00","end":"06:00"}`,
	})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = postSettings(t, h, sess, map[string]string{"change_freeze": `{"frozen":"yes"}`})
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
}

func TestOverwriteRespectsFreeze(t *testing.T) {
	st := openTestStore(t)
	h, deps, _ := newDriftAPI(t, st, offlineSessions{})
	sess := newSession(t, st)
	depID := seedDriftDeployment(t, st, h, sess, nil)
	insertDrift(t, st, "drift-freeze", depID, "/opt/opsx/apps/myapp/shared/app.conf", "manual\n", store.DriftStatusOpen)
	require.NoError(t, st.PutSetting(context.Background(), "change_freeze", `{"frozen":true,"reason":"维护冻结"}`))
	deps.SetChangeGate(func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, time.Now())
	})

	w := postTask(t, h, sess, "/api/v1/drift/drift-freeze/overwrite", nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "维护冻结")
	w = postTask(t, h, sess, "/api/v1/drift/drift-freeze/overwrite?override=true", nil)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	rec, err := st.GetDriftRecord(context.Background(), "drift-freeze")
	require.NoError(t, err)
	require.Equal(t, store.DriftStatusOpen, rec.Status)
}

func postSettings(t *testing.T, h http.Handler, sess *auth.Session, settings map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	blob, err := json.Marshal(map[string]any{"settings": settings})
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", bytes.NewReader(blob)), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
