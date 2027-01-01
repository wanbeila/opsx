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
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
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
	require.Len(t, rules, 11)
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

func TestResolvedRetryAfterRestart(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	path := filepath.Join(t.TempDir(), "alert.db")

	var fireA, fireB, resolveA, resolveB, resolveSkip atomic.Int32
	var resolveAFail atomic.Bool
	resolveAFail.Store(true)

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if jsonStatus(body) == store.AlertResolved {
			n := resolveA.Add(1)
			if resolveAFail.Load() && n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		fireA.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if jsonStatus(body) == store.AlertResolved {
			resolveB.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		fireB.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srvB.Close)
	srvSkip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if jsonStatus(body) == store.AlertResolved {
			resolveSkip.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srvSkip.Close)

	st, err := store.Open(ctx, path, "")
	require.NoError(t, err)
	putNode(t, st, "n1", store.StatusOffline)
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "a", Kind: "webhook", Name: "a", Config: `{"url":"` + srvA.URL + `"}`,
	}))
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "b", Kind: "webhook", Name: "b", Config: `{"url":"` + srvB.URL + `"}`,
	}))
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "skip", Kind: "webhook", Name: "skip",
		Config: `{"url":"` + srvSkip.URL + `"}`, MatchLabels: `{"job":"postgres"}`,
	}))

	ev := NewEvaluator(st, nil, NewNotifier(st), nil)
	require.NoError(t, ev.RunOnce(ctx, now))
	require.Equal(t, int32(1), fireA.Load())
	require.Equal(t, int32(1), fireB.Load())
	alert := firingAlert(t, st, "agent_offline")
	require.False(t, alert.NotifiedAt.IsZero())

	_, err = st.DB().ExecContext(ctx, `UPDATE nodes SET status = ? WHERE id = ?`, store.StatusOnline, "n1")
	require.NoError(t, err)
	require.NoError(t, ev.RunOnce(ctx, now.Add(time.Second)))
	require.Equal(t, int32(1), resolveA.Load())
	require.Equal(t, int32(1), resolveB.Load())
	require.Equal(t, int32(0), resolveSkip.Load(), "resolve notifies only channels that received firing")

	require.NoError(t, ev.RunOnce(ctx, now.Add(10*time.Second)))
	require.Equal(t, int32(1), resolveA.Load(), "ordinary evaluation must not bypass resolve retry timing")

	require.NoError(t, st.Close())

	st2, err := store.Open(ctx, path, "")
	require.NoError(t, err)
	t.Cleanup(func() { st2.Close() })
	resolveAFail.Store(false)
	ev2 := NewEvaluator(st2, nil, NewNotifier(st2), nil)
	require.NoError(t, ev2.RunOnce(ctx, now.Add(31*time.Second)))
	require.Equal(t, int32(2), resolveA.Load(), "restart continues unfinished resolve retry")
	require.Equal(t, int32(1), resolveB.Load(), "successful resolve channel is not resent")
	require.Equal(t, int32(0), resolveSkip.Load())
	require.ElementsMatch(t, []int{1, 2}, deliveryAttempts(t, st2, alert.Fingerprint, "resolved"))
}

func jsonStatus(body []byte) string {
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	status, _ := payload["status"].(string)
	return status
}

func scrapeFires(t *testing.T, st *store.Store) int {
	t.Helper()
	return len(firing(t, st, "scrape_failed"))
}

func TestScrapeAlertFreshness(t *testing.T) {
	st := openAlertStore(t)
	putNode(t, st, "n1", store.StatusOnline)
	n := &countNotifier{}
	ev := NewEvaluator(st, nil, n, nil)
	ctx := context.Background()
	t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	observeFail := func(at time.Time) {
		ev.ObserveScrape("n1", "app", at, false)
	}
	observeOK := func(at time.Time) {
		ev.ObserveScrape("n1", "app", at, true)
	}

	observeFail(t0)
	require.NoError(t, ev.RunOnce(ctx, t0))
	require.Equal(t, 0, scrapeFires(t, st))

	for _, step := range []time.Duration{15 * time.Second, 30 * time.Second, 45 * time.Second} {
		observeFail(t0.Add(step))
		require.NoError(t, ev.RunOnce(ctx, t0.Add(step)))
	}
	observeFail(t0.Add(59 * time.Second))
	require.NoError(t, ev.RunOnce(ctx, t0.Add(59*time.Second)))
	require.Equal(t, 0, scrapeFires(t, st), "fires(59s) == 0")

	observeFail(t0.Add(60 * time.Second))
	require.NoError(t, ev.RunOnce(ctx, t0.Add(60*time.Second)))
	require.Equal(t, 1, scrapeFires(t, st), "fires(60s) == 1")
	require.Equal(t, 1, n.n)

	// Stale samples must not recover a firing scrape alert.
	require.NoError(t, ev.RunOnce(ctx, t0.Add(60*time.Second+46*time.Second)))
	require.Equal(t, 1, scrapeFires(t, st))

	observeOK(t0.Add(107 * time.Second))
	require.NoError(t, ev.RunOnce(ctx, t0.Add(107*time.Second)))
	require.Equal(t, 0, scrapeFires(t, st), "fresh success recovers")

	// A gap longer than 45s interrupts the pending fire timer.
	t1 := t0.Add(3 * time.Minute)
	observeFail(t1)
	require.NoError(t, ev.RunOnce(ctx, t1))
	require.Equal(t, 0, scrapeFires(t, st))
	require.NoError(t, ev.RunOnce(ctx, t1.Add(46*time.Second)))
	require.Equal(t, 0, scrapeFires(t, st), "missing samples are unknown, not failure")
	restart := t1.Add(46 * time.Second)
	for _, step := range []time.Duration{0, 15 * time.Second, 30 * time.Second, 45 * time.Second, 59 * time.Second} {
		observeFail(restart.Add(step))
		require.NoError(t, ev.RunOnce(ctx, restart.Add(step)))
	}
	require.Equal(t, 0, scrapeFires(t, st), "interrupted timer must restart")
	observeFail(restart.Add(60 * time.Second))
	require.NoError(t, ev.RunOnce(ctx, restart.Add(60*time.Second)))
	require.Equal(t, 1, scrapeFires(t, st))

	// Offline nodes must not fabricate scrape failure or recovery.
	changed, err := st.SetNodeStatusIf(ctx, "n1", store.StatusOnline, store.StatusOffline)
	require.NoError(t, err)
	require.True(t, changed)
	observeOK(t1.Add(3 * time.Minute))
	require.NoError(t, ev.RunOnce(ctx, t1.Add(3*time.Minute)))
	require.Equal(t, 1, scrapeFires(t, st), "offline must not recover scrape_failed")
	require.NotEmpty(t, firing(t, st, "agent_offline"))

	changed, err = st.SetNodeStatusIf(ctx, "n1", store.StatusOffline, store.StatusOnline)
	require.NoError(t, err)
	require.True(t, changed)
	observeOK(t1.Add(3*time.Minute + time.Second))
	require.NoError(t, ev.RunOnce(ctx, t1.Add(3*time.Minute+time.Second)))
	require.Equal(t, 0, scrapeFires(t, st))

	// Silence / maintenance suppress notification.
	t2 := t1.Add(5 * time.Minute)
	require.NoError(t, st.UpsertSilence(ctx, store.Silence{
		ID: "sil-1", Matchers: `{"node_id":"n1"}`, Comment: "work", CreatedBy: "test",
		StartsAt: t2, EndsAt: t2.Add(time.Hour),
	}, t2))
	before := n.n
	for _, step := range []time.Duration{0, 15 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second} {
		observeFail(t2.Add(step))
		require.NoError(t, ev.RunOnce(ctx, t2.Add(step)))
	}
	require.Equal(t, 0, scrapeFires(t, st))
	suppressed, err := st.ListAlertsByRule(ctx, "scrape_failed", store.AlertSuppressed)
	require.NoError(t, err)
	require.NotEmpty(t, suppressed)
	require.Equal(t, before, n.n)

	t3 := t2.Add(2 * time.Hour)
	require.NoError(t, st.UpsertMaintenance(ctx, store.Maintenance{
		TargetType: "node", TargetID: "n1", Until: t3.Add(time.Hour), Reason: "work",
	}))
	before = n.n
	for _, step := range []time.Duration{0, 15 * time.Second, 30 * time.Second, 45 * time.Second, 60 * time.Second} {
		observeFail(t3.Add(step))
		require.NoError(t, ev.RunOnce(ctx, t3.Add(step)))
	}
	require.Equal(t, 0, scrapeFires(t, st), "maintenance must suppress scrape_failed")
	require.Equal(t, before, n.n)

	rules, err := st.ListAlertRules(ctx)
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, rule := range rules {
		ids[rule.ID] = true
	}
	require.True(t, ids["service_unhealthy"])
	require.True(t, ids["agent_offline"])
	require.True(t, ids["disk_usage"])
	require.True(t, ids["scrape_failed"])
}
