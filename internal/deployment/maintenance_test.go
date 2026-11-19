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

package deployment

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/alert"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

func TestUpgradeMaintenanceSuppresses(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	entered := make(chan struct{})
	hold := make(chan struct{})
	agent := &fakeAgent{failIf: healthFalseSpec, blockOn: 2, entered: entered, hold: hold}
	svc, _, _ := deployTestApp(t, st, arts, agent)
	ctx := context.Background()
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "restore_required", "false")

	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)

	require.NoError(t, st.SeedBuiltinRules(ctx, alert.BuiltinRules()))
	require.NoError(t, st.SetAlertRuleEnabled(ctx, "service_unhealthy", false))
	_, err := st.DB().ExecContext(ctx,
		`INSERT INTO alert_rules (id, name, kind, expr, threshold, for_seconds, enabled, builtin)
		 VALUES ('dep_hot', 'dep hot', 'promql', 'dep_hot > 0', '', 0, 1, 0)`)
	require.NoError(t, err)
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "hook", Kind: "webhook", Name: "hook", Config: `{"url":"` + hook.URL + `"}`,
	}))

	db, err := tsdb.Open(t.TempDir(), tsdb.DefaultRetention, tsdb.DefaultOOOWindow)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ts := time.Now().Truncate(time.Second)
	require.NoError(t, db.Write([]*prompb.TimeSeries{{
		Labels: []prompb.Label{
			{Name: "__name__", Value: "dep_hot"},
			{Name: "deployment", Value: "dep-1"},
		},
		Samples: []prompb.Sample{{Timestamp: ts.UnixMilli(), Value: 1}},
	}}))
	ev := alert.NewEvaluator(st, db, alert.NewNotifier(st), nil)

	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.Upgrade(ctx, "dep-1", v2)
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("upgrade did not reach the agent")
	}

	m, err := st.GetMaintenance(ctx, "deployment", "dep-1")
	require.NoError(t, err)
	require.True(t, m.Until.After(time.Now()))
	require.NoError(t, ev.RunOnce(ctx, ts))
	require.Equal(t, int32(0), hits.Load())

	close(hold)
	require.Error(t, <-errCh)
	_, err = st.GetMaintenance(ctx, "deployment", "dep-1")
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, ev.RunOnce(ctx, ts.Add(time.Minute)))
	require.Equal(t, int32(1), hits.Load())
}

func TestUpgradeKeepsOperatorMaintenance(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putSystemdPackage(t, st, arts, "testapp")
	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	until := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	require.NoError(t, st.UpsertMaintenance(ctx, store.Maintenance{
		TargetType: "deployment", TargetID: "dep-1", Until: until, Reason: "manual",
	}))
	require.Error(t, svc.Upgrade(ctx, "dep-1", v2))
	got, err := st.GetMaintenance(ctx, "deployment", "dep-1")
	require.NoError(t, err)
	require.Equal(t, "manual", got.Reason)
	require.WithinDuration(t, until, got.Until, time.Second)
}
