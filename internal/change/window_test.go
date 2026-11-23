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

package change_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func TestFreezeBlocksChanges(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.PutSetting(ctx, "change_freeze", `{"frozen":true,"reason":"维护冻结"}`))
	deps, prod := services(t, st)
	gate := func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, time.Now())
	}
	deps.SetChangeGate(gate)
	prod.SetChangeGate(gate)

	for _, call := range []struct {
		name string
		fn   func(context.Context) error
	}{
		{"deploy", func(ctx context.Context) error { return deps.Deploy(ctx, "missing") }},
		{"upgrade", func(ctx context.Context) error { return deps.Upgrade(ctx, "missing", "pkg") }},
		{"rollback", func(ctx context.Context) error { return deps.Rollback(ctx, "missing") }},
		{"install", func(ctx context.Context) error {
			_, err := prod.Install(ctx, "nope", "1.0.0", product.InstallOptions{})
			return err
		}},
	} {
		t.Run(call.name, func(t *testing.T) {
			require.ErrorContains(t, call.fn(ctx), "维护冻结")
			require.ErrorContains(t, call.fn(change.WithOverride(ctx)), "维护冻结")
		})
	}
}

func TestWindowOutsideBlocked(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	putNightWindow(t, st)
	noon := clock(12, 0)
	err := change.CheckOverride(ctx, st, noon)
	require.ErrorContains(t, err, "变更窗口外，需 override")
	d := change.Check(ctx, st, noon)
	require.False(t, d.Allowed)
	require.True(t, d.NeedsOverride)
}

func TestWindowOverrideAllowed(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	putNightWindow(t, st)
	require.NoError(t, change.CheckOverride(change.WithOverride(ctx), st, clock(12, 0)))

	deps, _ := services(t, st)
	deps.SetChangeGate(func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, clock(12, 0))
	})
	err := deps.Deploy(change.WithOverride(ctx), "missing")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "变更窗口外")
}

func TestWindowCrossMidnight(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	putNightWindow(t, st)
	require.True(t, change.Check(ctx, st, clock(23, 0)).Allowed)
	require.True(t, change.Check(ctx, st, clock(2, 0)).Allowed)
	d := change.Check(ctx, st, clock(12, 0))
	require.False(t, d.Allowed)
	require.True(t, d.NeedsOverride)
	require.False(t, change.Check(ctx, st, clock(6, 0)).Allowed, "end minute is exclusive")
}

func TestWindowDisabledAllows(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	require.NoError(t, st.PutSetting(ctx, "change_window", `{"enabled":false,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`))
	require.True(t, change.Check(ctx, st, clock(12, 0)).Allowed)
	require.NoError(t, change.CheckOverride(ctx, st, clock(12, 0)))
}

func TestGateNilNoop(t *testing.T) {
	st := openStore(t)
	deps, prod := services(t, st)
	err := deps.Deploy(context.Background(), "missing")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "变更窗口外")
	require.NotContains(t, err.Error(), "冻结")
	_, err = prod.Install(context.Background(), "nope", "1.0.0", product.InstallOptions{})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "冻结")
}

func TestEnvironmentWindowOverridesSite(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	noon := clock(12, 0)
	require.NoError(t, st.PutSetting(ctx, "change_window",
		`{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"00:00","end":"23:59"}`))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{
		Name:       "prod",
		WindowJSON: `{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"00:00","end":"01:00"}`,
	}))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "open"}))

	err := change.CheckOverride(change.WithEnvironment(ctx, "prod"), st, noon)
	require.EqualError(t, err, "变更窗口外，需 override")
	require.NoError(t, change.CheckOverride(change.WithEnvironment(ctx, "open"), st, noon))

	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{
		Name:       "frozen",
		FreezeJSON: `{"frozen":true,"reason":"环境冻结"}`,
	}))
	err = change.CheckOverride(change.WithEnvironment(ctx, "frozen"), st, noon)
	require.EqualError(t, err, "环境冻结")

	require.NoError(t, st.PutSetting(ctx, "change_freeze", `{"frozen":true,"reason":"站点冻结"}`))
	err = change.CheckOverride(change.WithEnvironment(ctx, "open"), st, noon)
	require.EqualError(t, err, "站点冻结")

	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{
		Name:       "thawed",
		FreezeJSON: `{"frozen":false}`,
	}))
	require.NoError(t, change.CheckOverride(change.WithEnvironment(ctx, "thawed"), st, noon))
}

func putNightWindow(t *testing.T, st *store.Store) {
	t.Helper()
	require.NoError(t, st.PutSetting(context.Background(), "change_window",
		`{"enabled":true,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`))
}

func clock(hour, min int) time.Time {
	return time.Date(2026, 11, 19, hour, min, 0, 0, time.Local)
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func services(t *testing.T, st *store.Store) (*deployment.Service, *product.Service) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tasks := task.NewService(st, nil, logger)
	deps := deployment.NewService(st, tasks, nil, nil, nil, nil, logger)
	return deps, product.NewService(st, deps, logger)
}
