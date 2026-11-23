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

package alert

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/license"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

type countNotifier struct{ n int }

func (c *countNotifier) Notify(context.Context, store.Alert) error {
	c.n++
	return nil
}

func openAlertStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "alert.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func openAlertTSDB(t *testing.T) *tsdb.DB {
	t.Helper()
	db, err := tsdb.Open(t.TempDir(), tsdb.DefaultRetention, tsdb.DefaultOOOWindow)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func putNode(t *testing.T, st *store.Store, id, status string) {
	t.Helper()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID: id, Hostname: id, Status: status, CertNotAfter: time.Now().Add(365 * 24 * time.Hour),
		CreatedAt: time.Now(),
	}))
}

func writeSeries(t *testing.T, db *tsdb.DB, name string, lbls map[string]string, ts time.Time, value float64) {
	t.Helper()
	labels := []prompb.Label{{Name: "__name__", Value: name}}
	for k, v := range lbls {
		labels = append(labels, prompb.Label{Name: k, Value: v})
	}
	require.NoError(t, db.Write([]*prompb.TimeSeries{{
		Labels:  labels,
		Samples: []prompb.Sample{{Timestamp: ts.UnixMilli(), Value: value}},
	}}))
}

func firing(t *testing.T, st *store.Store, ruleID string) []store.Alert {
	t.Helper()
	rows, err := st.ListAlertsByRule(context.Background(), ruleID, store.AlertFiring)
	require.NoError(t, err)
	return rows
}

func TestSeedBuiltinRules(t *testing.T) {
	st := openAlertStore(t)
	ctx := context.Background()
	require.NoError(t, st.SeedBuiltinRules(ctx, BuiltinRules()))
	rules, err := st.ListAlertRules(ctx)
	require.NoError(t, err)
	require.Len(t, rules, 10)
	require.NoError(t, st.SetAlertRuleEnabled(ctx, "disk_usage", false))
	require.NoError(t, st.SeedBuiltinRules(ctx, BuiltinRules()))
	rules, err = st.ListAlertRules(ctx)
	require.NoError(t, err)
	for _, rule := range rules {
		if rule.ID == "disk_usage" {
			require.False(t, rule.Enabled)
		}
		if rule.ID == "backup_failed" || rule.ID == "license_expiry" {
			require.False(t, rule.Enabled)
		}
	}
}

func TestOfflineFiresAndStoppedDoesNot(t *testing.T) {
	st := openAlertStore(t)
	putNode(t, st, "down", store.StatusOffline)
	putNode(t, st, "halted", store.StatusStopped)
	ev := NewEvaluator(st, nil, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	rows := firing(t, st, "agent_offline")
	require.Len(t, rows, 1)
	require.Contains(t, rows[0].Labels, "down")
	require.NotContains(t, rows[0].Labels, "halted")
}

func TestDiskRuleFires(t *testing.T) {
	st := openAlertStore(t)
	db := openAlertTSDB(t)
	ts := time.Now().Truncate(time.Second)
	lbls := map[string]string{"node_id": "n1", "mountpoint": "/"}
	writeSeries(t, db, "disk_used_bytes", lbls, ts, 90)
	writeSeries(t, db, "disk_total_bytes", lbls, ts, 100)
	ev := NewEvaluator(st, db, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), ts))
	require.NotEmpty(t, firing(t, st, "disk_usage"))
}

func TestSeriesDropRaisesOneAlert(t *testing.T) {
	st := openAlertStore(t)
	ev := NewEvaluator(st, nil, nil, nil)
	ev.NoteSeriesDrop("n1", "app", 40)
	ev.NoteSeriesDrop("n1", "app", 40)
	require.Len(t, firing(t, st, "series_dropped"), 1)
}

func TestPolicyDenialFiresOnce(t *testing.T) {
	st := openAlertStore(t)
	require.NoError(t, audit.Log(context.Background(), st, audit.Entry{
		Timestamp: time.Now(), Actor: "node:n1", Action: "policy.denial", Result: "denied",
	}))
	ev := NewEvaluator(st, nil, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	require.Len(t, firing(t, st, "policy_denial"), 1)
}

func TestUnparseableRuleDoesNotNotify(t *testing.T) {
	st := openAlertStore(t)
	_, err := st.DB().ExecContext(context.Background(),
		`INSERT INTO alert_rules (id, name, kind, expr, threshold, for_seconds, enabled, builtin)
		 VALUES ('bad', 'bad', 'promql', '((', '', 0, 1, 0)`)
	require.NoError(t, err)
	n := &countNotifier{}
	ev := NewEvaluator(st, openAlertTSDB(t), n, nil)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	require.Equal(t, 0, n.n)
}

func TestClockSkewThreshold(t *testing.T) {
	st := openAlertStore(t)
	putNode(t, st, "ok", store.StatusOnline)
	putNode(t, st, "late", store.StatusOnline)
	require.NoError(t, st.SetClockSkew(context.Background(), "ok", time.Second))
	require.NoError(t, st.SetClockSkew(context.Background(), "late", 3*time.Second))
	ev := NewEvaluator(st, nil, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	rows := firing(t, st, "clock_skew")
	require.Len(t, rows, 1)
	require.Contains(t, rows[0].Labels, "late")
	require.NotContains(t, rows[0].Labels, `"node_id":"ok"`)
}

func TestUpZeroHoldsFor(t *testing.T) {
	st := openAlertStore(t)
	db := openAlertTSDB(t)
	ts := time.Now().Truncate(time.Second)
	writeSeries(t, db, "up", map[string]string{"job": "app"}, ts, 0)
	ev := NewEvaluator(st, db, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), ts))
	require.Empty(t, firing(t, st, "service_unhealthy"))
	require.NoError(t, ev.RunOnce(context.Background(), ts.Add(61*time.Second)))
	require.NotEmpty(t, firing(t, st, "service_unhealthy"))
}

func TestUpZeroResolvesAndHoldsAgain(t *testing.T) {
	st := openAlertStore(t)
	db := openAlertTSDB(t)
	ts := time.Now().Truncate(time.Second)
	lbls := map[string]string{"job": "app"}
	writeSeries(t, db, "up", lbls, ts, 0)
	ev := NewEvaluator(st, db, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), ts))
	require.Empty(t, firing(t, st, "service_unhealthy"))
	require.NoError(t, ev.RunOnce(context.Background(), ts.Add(61*time.Second)))
	require.NotEmpty(t, firing(t, st, "service_unhealthy"))
	writeSeries(t, db, "up", lbls, ts.Add(70*time.Second), 1)
	require.NoError(t, ev.RunOnce(context.Background(), ts.Add(70*time.Second)))
	require.Empty(t, firing(t, st, "service_unhealthy"))
	writeSeries(t, db, "up", lbls, ts.Add(80*time.Second), 0)
	require.NoError(t, ev.RunOnce(context.Background(), ts.Add(80*time.Second)))
	require.Empty(t, firing(t, st, "service_unhealthy"))
	require.NoError(t, ev.RunOnce(context.Background(), ts.Add(141*time.Second)))
	require.NotEmpty(t, firing(t, st, "service_unhealthy"))
}

func TestSuppressedResolveDoesNotNotify(t *testing.T) {
	st := openAlertStore(t)
	putNode(t, st, "n1", store.StatusOffline)
	until := time.Now().Add(time.Hour)
	require.NoError(t, st.UpsertMaintenance(context.Background(), store.Maintenance{
		TargetType: "node", TargetID: "n1", Until: until, Reason: "work",
	}))
	n := &countNotifier{}
	ev := NewEvaluator(st, nil, n, nil)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	require.Equal(t, 0, n.n)
	_, err := st.DB().ExecContext(context.Background(), `UPDATE nodes SET status = ? WHERE id = ?`, store.StatusOnline, "n1")
	require.NoError(t, err)
	require.NoError(t, ev.RunOnce(context.Background(), time.Now()))
	require.Equal(t, 0, n.n)
	require.Empty(t, firing(t, st, "agent_offline"))
}

func TestRunOnceRaisesExpiredLicense(t *testing.T) {
	st := openAlertStore(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(map[string]any{
		"license_id": "LIC-EXP",
		"type":       "standard",
		"not_before": now.Add(-48 * time.Hour).Format(time.RFC3339),
		"not_after":  now.Add(-24 * time.Hour).Format(time.RFC3339),
		"grace_days": 15,
	})
	require.NoError(t, err)
	cp := &license.ControlPlane{Store: st}
	require.NoError(t, license.Import(context.Background(), cp, raw, ed25519.Sign(priv, raw), pub))

	ev := NewEvaluator(st, nil, nil, nil)
	require.NoError(t, ev.RunOnce(context.Background(), now))
	rows := firing(t, st, "license_expiry")
	require.NotEmpty(t, rows)
	require.Contains(t, rows[0].Annotations, "到期")
}
