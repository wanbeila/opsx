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
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/adoption"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestAbortBeforeSwitchDeletesDeployment(t *testing.T) {
	st, h := adoptionRouter(t)
	seedAdoption(t, st, adoption.StateAwaitingSwitch, true)
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	w := postAdoption(t, h, sess, "/api/v1/adoptions/customer-pg/abort")
	require.Equal(t, http.StatusOK, w.Code)
	_, err := st.GetDeployment(context.Background(), "adopt-customer-pg")
	require.ErrorIs(t, err, store.ErrNotFound)
	es, err := st.GetExternalService(context.Background(), "customer-pg")
	require.NoError(t, err)
	require.False(t, es.Retired)
}

func TestAbortAfterSwitchRejected(t *testing.T) {
	st, h := adoptionRouter(t)
	seedAdoption(t, st, adoption.StateAwaitingRetire, true)
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	w := postAdoption(t, h, sess, "/api/v1/adoptions/customer-pg/abort")
	require.Equal(t, http.StatusConflict, w.Code)
	_, err := st.GetDeployment(context.Background(), "adopt-customer-pg")
	require.NoError(t, err)
}

func TestReadonlyCannotAdvanceAdoption(t *testing.T) {
	st, h := adoptionRouter(t)
	seedAdoption(t, st, adoption.StateDraft, false)
	sess := sessionFor(t, st, "reader", "readonly", authz.Scope{})

	w := postAdoption(t, h, sess, "/api/v1/adoptions/customer-pg/advance")
	require.Equal(t, http.StatusForbidden, w.Code)
	got, err := st.GetAdoption(context.Background(), "customer-pg")
	require.NoError(t, err)
	require.Equal(t, adoption.StateDraft, got.State)
}

func TestPreviewHasNoSideEffect(t *testing.T) {
	st, h := adoptionRouter(t)
	seedAdoption(t, st, adoption.StateAwaitingSwitch, false)
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/adoptions/customer-pg/preview", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.JSONEq(t, `{
		"steps":[
			{"name":"deploy","status":"done"},
			{"name":"data","status":"done"},
			{"name":"switch","status":"current"},
			{"name":"retire","status":"pending"}
		]
	}`, w.Body.String())
	got, err := st.GetAdoption(context.Background(), "customer-pg")
	require.NoError(t, err)
	require.Equal(t, adoption.StateAwaitingSwitch, got.State)
}

func adoptionRouter(t *testing.T) (*store.Store, http.Handler) {
	t.Helper()
	st := openTestStore(t)
	dep := deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default())
	h := NewRouter(st, RouterOptions{Adoptions: adoption.NewService(st, dep)})
	return st, h
}

func seedAdoption(t *testing.T, st *store.Store, state string, withDeployment bool) {
	t.Helper()
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, st.CreateExternalService(ctx, store.ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	plan := store.AdoptionPlan{
		ExternalName: "customer-pg",
		PackageID:    "pkg-pg",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
		State:        state,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if withDeployment {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: "adopt-customer-pg", Name: "customer-pg", PackageID: "pkg-pg", Runtime: "systemd",
			Targets: `{"nodes":["n1"]}`, Values: "{}", Bind: "{}", Rollout: `{"batch":1,"max_failures":0}`,
			Replicas: 1, CreatedAt: now, UpdatedAt: now,
		}))
		plan.DeploymentID = "adopt-customer-pg"
	}
	require.NoError(t, st.CreateAdoption(ctx, plan))
}

func TestAdvanceClosedWindowIsForbidden(t *testing.T) {
	st := openTestStore(t)
	dep := deployment.NewService(st, nil, nil, nil, nil, nil, slog.Default())
	dep.SetChangeGate(func(context.Context) error {
		return errors.New("变更窗口外，需 override")
	})
	h := NewRouter(st, RouterOptions{Adoptions: adoption.NewService(st, dep)})
	seedAdoption(t, st, adoption.StateDraft, true)
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	w := postAdoption(t, h, sess, "/api/v1/adoptions/customer-pg/advance")
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "变更窗口外")
	got, err := st.GetAdoption(context.Background(), "customer-pg")
	require.NoError(t, err)
	require.Equal(t, adoption.StateDraft, got.State)
}

func TestAdoptionConflictAndDeployFailureStatuses(t *testing.T) {
	w := httptest.NewRecorder()
	writeAdoptionError(w, store.ErrAdoptionConflict)
	require.Equal(t, http.StatusConflict, w.Code)

	w = httptest.NewRecorder()
	writeAdoptionError(w, errors.New("deployment customer-pg: 1 node(s) failed"))
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "node(s) failed")

	w = httptest.NewRecorder()
	writeAdoptionError(w, errors.New("变更窗口外，需 override"))
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "变更窗口外")
}

func TestRetiredExternalDoesNotSatisfyBind(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, st.CreateExternalService(ctx, store.ExternalServiceRecord{
		Name: "customer-pg", Provides: "postgres", Version: "16.4",
		Outputs: `{"host":"10.0.0.8"}`, Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.SetExternalServiceRetired(ctx, "customer-pg", true))
	ext := external.NewService(st, nil)
	dep := deployment.NewService(st, nil, nil, nil, nil, ext, slog.Default())

	found, err := bindTargetExists(ctx, dep, ext, "customer-pg")
	require.NoError(t, err)
	require.False(t, found, "a retired external service is not a bind target")

	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "adopt-customer-pg", Name: "customer-pg", PackageID: "pkg-pg", Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Values: "{}", Bind: "{}", Rollout: `{"batch":1,"max_failures":0}`,
		Replicas: 1, CreatedAt: now, UpdatedAt: now,
	}))
	found, err = bindTargetExists(ctx, dep, ext, "customer-pg")
	require.NoError(t, err)
	require.True(t, found, "the deployment of the same name is the bind target")
}

func postAdoption(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodPost, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
