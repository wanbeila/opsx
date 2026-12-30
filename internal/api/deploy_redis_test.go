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
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func approvedPackageDeploy(t *testing.T, h http.Handler, st *store.Store, admin, reviewer *auth.Session, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	ctx := t.Context()
	const route = "/api/v1/packages/deploy"
	pending := doAuthedJSON(t, h, admin, http.MethodPost, route, body)
	require.Equal(t, http.StatusAccepted, pending.Code)
	id := decodeApproval(t, pending).ID
	rec, err := st.GetApproval(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "package.script", rec.Operation)
	require.Regexp(t, "^package:"+regexp.QuoteMeta(body["package_id"].(string))+"[|]sha256:[0-9a-f]{64}$", rec.Payload)
	ok := doAuthedJSON(t, h, reviewer, http.MethodPost, "/api/v1/approvals/"+id+"/approve", nil)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, route, bytes.NewReader(raw)), admin)
	req.Header.Set("X-Approval-Id", id)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestRedisSSHDeployCredential(t *testing.T) {
	ctx, st, key := t.Context(), openTestStore(t), testMasterKey(t)
	require.NoError(t, builtin.Register(ctx, st))
	tasks := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{MasterKey: key, Tasks: tasks})
	admin := newSession(t, st)
	reviewer := sessionFor(t, st, "reviewer", "release", authz.Scope{})
	node := doAuthedJSON(t, h, admin, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id": "ssh-cache", "hostname": "cache", "host": "localhost", "port": 22, "user": "ops", "auth_type": "password",
		"credential_mode": "stored", "password": "synthetic", "deploy_root": "/srv/apps",
	})
	require.Equal(t, http.StatusCreated, node.Code, node.Body.String())

	fake := &fakeSSHDeployClient{}
	orig := sshDeployDialFn
	sshDeployDialFn = func(context.Context, sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return fake, "SHA256:test", nil
	}
	t.Cleanup(func() { sshDeployDialFn = orig })
	deploy := func(password, status string) store.DeploymentRecord {
		t.Helper()
		body := map[string]any{
			"package_id": builtin.RedisPackageID, "node_ids": []string{"ssh-cache"}, "runtime": "compose",
			"instance": "test-cache", "params": map[string]any{"password": password},
		}
		preview := doAuthedJSON(t, h, admin, http.MethodPost, "/api/v1/packages/deploy/preview", map[string]any{
			"package_id": builtin.RedisPackageID, "node_id": "ssh-cache", "runtime": "compose", "params": body["params"],
		})
		require.Equal(t, http.StatusOK, preview.Code)
		require.NotContains(t, preview.Body.String(), "private-marker")
		w := approvedPackageDeploy(t, h, st, admin, reviewer, body)
		require.Equal(t, http.StatusOK, w.Code)
		require.NotContains(t, w.Body.String(), "private-marker")
		results := decodeDeployResults(t, w)
		require.Len(t, results, 1)
		require.Empty(t, results[0].Error)
		taskID := results[0].TaskID
		require.NotEmpty(t, taskID)
		require.Eventually(t, func() bool { return !SSHDeployRunning(taskID) }, 3*time.Second, 10*time.Millisecond)
		got, events, err := tasks.Get(ctx, taskID)
		require.NoError(t, err)
		require.Equal(t, status, got.Status)
		for _, ev := range events {
			require.NotContains(t, ev.Message, "private-marker")
		}
		var steps []struct{ Args []byte }
		require.NoError(t, json.Unmarshal(got.Spec, &steps))
		for _, step := range steps {
			require.NotContains(t, string(step.Args), "private-marker")
		}
		dep, err := st.GetDeploymentByName(ctx, "test-cache")
		require.NoError(t, err)
		require.NotContains(t, dep.Values, "password")
		return dep
	}
	first := "private-marker-$first"
	dep := deploy(first, store.TaskStatusSucceeded)
	secret := sitesecret.NewService(st, key)
	scope := sitesecret.Scope{DeploymentID: dep.ID, Param: "password"}
	assertPassword := func(want string) {
		t.Helper()
		got, err := secret.Get(ctx, scope)
		require.NoError(t, err)
		require.True(t, got == want)
	}
	assertPassword(first)
	blob, err := st.GetSecret(ctx, "dep:"+dep.ID+":password")
	require.NoError(t, err)
	require.NotContains(t, string(blob), "private-marker")

	fake.deployErr = errors.New("private-marker-failed")
	deploy("private-marker-failed", store.TaskStatusFailed)
	assertPassword(first)
	fake.deployErr = nil

	_, err = st.DB().Exec("UPDATE packages SET signer_key_id='other' WHERE id=?", builtin.RedisPackageID)
	require.NoError(t, err)
	deploy("private-marker-other", store.TaskStatusSucceeded)
	assertPassword(first)
	_, err = st.DB().Exec("UPDATE packages SET signer_key_id='builtin' WHERE id=?", builtin.RedisPackageID)
	require.NoError(t, err)
	deploy("private-marker-rotated", store.TaskStatusSucceeded)
	assertPassword("private-marker-rotated")

	_, err = st.DB().Exec("CREATE TRIGGER fail_secret BEFORE INSERT ON secrets BEGIN SELECT RAISE(ABORT, 'injected'); END")
	require.NoError(t, err)
	deploy("private-marker-write", store.TaskStatusFailed)
	assertPassword("private-marker-rotated")
	_, err = st.DB().Exec("DROP TRIGGER fail_secret")
	require.NoError(t, err)
	deploy("", store.TaskStatusSucceeded)
	_, err = secret.Get(ctx, scope)
	require.ErrorIs(t, err, store.ErrNotFound)
}
