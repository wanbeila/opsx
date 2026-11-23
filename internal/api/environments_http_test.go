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

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/store"
)

// TestInstallHonorsEnvironment checks that the install API targets the
// requested environment, so a promotion rule on that environment can reject
// a version that has not succeeded in its source.
func TestInstallHonorsEnvironment(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod", PromoteFrom: "test"}))
	h, _ := newProductTestRouter(t, st, nil)
	sess := newSession(t, st)

	w := postTask(t, h, sess, "/api/v1/products/install", map[string]any{
		"bundle":      "agora",
		"version":     "1.0.0",
		"topology":    "small",
		"environment": "prod",
	})
	require.Contains(t, w.Body.String(), "版本尚未在 test 成功部署")
	deps, err := st.ListDeployments(ctx)
	require.NoError(t, err)
	require.Empty(t, deps)
}

// TestEnvironmentWindowOverridesClosedSite checks that an open environment
// window allows a deployment change while the site window is closed. The
// HTTP gate must see the deployment's environment before it decides.
func TestEnvironmentWindowOverridesClosedSite(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	noon := time.Date(2026, 11, 19, 12, 0, 0, 0, time.Local)
	require.NoError(t, st.PutSetting(ctx, "change_window",
		`{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"00:00","end":"01:00"}`))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{
		Name:       "prod",
		WindowJSON: `{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"00:00","end":"23:59"}`,
	}))
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "dep-1", PackageID: "pkg", Runtime: "systemd",
		Targets: `{"group":"prod"}`, Values: `{}`, Bind: `{}`,
		Rollout: `{"batch":1,"max_failures":0}`, Replicas: 1, Environment: "prod",
		CreatedAt: now, UpdatedAt: now,
	}))
	svc := deployment.NewService(st, nil, nil, nil, nil, nil, nil)
	svc.SetChangeGate(func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, noon)
	})
	h := NewRouter(st, RouterOptions{Deployments: svc})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/deployments/dep-1/deploy", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.NotContains(t, w.Body.String(), "变更窗口外")
	require.NotEqual(t, http.StatusForbidden, w.Code, w.Body.String())
}

// TestCreateEnvironmentDuplicateIsConflict checks that posting an
// environment name that already exists, including the seeded default,
// is a conflict and does not insert a second row.
func TestCreateEnvironmentDuplicateIsConflict(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	again := postTask(t, h, sess, "/api/v1/environments", map[string]any{"name": "default"})
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())

	created := postTask(t, h, sess, "/api/v1/environments", map[string]any{"name": "staging"})
	require.Equal(t, http.StatusCreated, created.Code, created.Body.String())

	dup := postTask(t, h, sess, "/api/v1/environments", map[string]any{"name": "staging"})
	require.Equal(t, http.StatusConflict, dup.Code, dup.Body.String())

	envs, err := st.ListEnvironments(context.Background())
	require.NoError(t, err)
	counts := map[string]int{}
	for _, e := range envs {
		counts[e.Name]++
	}
	require.Equal(t, map[string]int{"default": 1, "staging": 1}, counts)
}

// TestUpgradeApprovalStaysWithStoredProduct checks that a script approval
// opened for agora@test is not consumed by the same upgrade body on
// agora@prod. Bundle lookup still uses the bare name agora.
func TestUpgradeApprovalStaysWithStoredProduct(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "test"}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod", PromoteFrom: "test"}))
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putProductTestPackage(t, st, arts, "server", "1.0.0", productPkgOpts{})
	rec, err := st.GetPackage(ctx, pkgID)
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\nhooks:\n  backup: { builtin: postgres.dump }\n")...)
	require.NoError(t, st.PutPackage(ctx, rec))
	putTestBundle(t, st, "agora", "1.1.0", `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 1.1.0
components:
  server: { package: server, version: 1.0.0 }
stages:
  - name: app
    components: [server]
topologies:
  single:
    nodes: 1
    place:
      server: { count: 1 }
`)
	now := time.Now()
	for _, env := range []string{"test", "prod"} {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: "dep-" + env, Name: "agora-server@" + env, PackageID: pkgID, Runtime: "systemd",
			Targets: `{"nodes":["node-1"]}`, Values: `{}`, Bind: `{}`,
			Rollout: `{"batch":1,"max_failures":0}`, Replicas: 1, Environment: env,
			CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, st.CreateInstalledProduct(ctx, store.InstalledProduct{
			Name: "agora@" + env, BundleVersion: "1.0.0", Topology: "single",
			Status: store.ProductStatusRunning, Values: `{}`, Bindings: `{}`,
			Replacements: `{}`, Placement: `{}`, CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, st.UpsertProductComponent(ctx, store.ProductComponent{
			ProductName: "agora@" + env, Component: "server", DeploymentID: "dep-" + env,
			CurrentVersion: "1.0.0", Status: store.ProductComponentStatusRunning,
		}))
	}
	h, _ := newProductTestRouter(t, st, nil)
	admin := newSession(t, st)
	approver := sessionFor(t, st, "approver", "admin", authz.Scope{})
	body := map[string]any{"version": "1.1.0"}

	opened := postTask(t, h, admin, "/api/v1/products/agora@test/upgrade", body)
	require.Equal(t, http.StatusAccepted, opened.Code, opened.Body.String())
	var pending struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(opened.Body.Bytes(), &pending))
	require.NotEmpty(t, pending.ID)

	approved := postTask(t, h, approver, "/api/v1/approvals/"+pending.ID+"/approve", map[string]any{})
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())

	blob, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/products/agora@prod/upgrade", bytes.NewReader(blob)), admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Approval-Id", pending.ID)
	withCSRF(req, newCSRFToken(t))
	replay := httptest.NewRecorder()
	h.ServeHTTP(replay, req)
	require.Equal(t, http.StatusConflict, replay.Code, replay.Body.String())
	require.Contains(t, replay.Body.String(), "approval does not match this request")

	got, err := st.GetApproval(ctx, pending.ID)
	require.NoError(t, err)
	require.Equal(t, "approved", got.Status)
}
