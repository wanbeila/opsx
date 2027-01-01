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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

func TestSilenceRequiresExpiry(t *testing.T) {
	st := openAlertStore(t)
	ctx := context.Background()
	now := time.Now()
	err := st.UpsertSilence(ctx, store.Silence{ID: "s1", Matchers: "{}", EndsAt: time.Time{}}, now)
	require.ErrorIs(t, err, store.ErrSilenceExpiry)
	err = st.UpsertSilence(ctx, store.Silence{ID: "s2", Matchers: "{}", EndsAt: now.Add(-time.Minute)}, now)
	require.ErrorIs(t, err, store.ErrSilenceExpiry)
	var n int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_silences`).Scan(&n))
	require.Zero(t, n)
}

func TestWebhookOnFire(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	st := openAlertStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "c1", Kind: "webhook", Name: "hook",
		Config: `{"url":"` + srv.URL + `"}`,
	}))
	n := NewNotifier(st)
	require.NoError(t, n.Send(ctx, store.Alert{
		State: store.AlertFiring, Labels: `{"job":"app"}`, Annotations: `{"summary":"down"}`,
		StartsAt: time.Now(),
	}))
	require.Contains(t, string(body), `"status":"firing"`)
	require.Contains(t, string(body), `"job":"app"`)
}

func TestLabelRoute(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	st := openAlertStore(t)
	ctx := context.Background()
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "c1", Kind: "webhook", Name: "pg",
		Config:      `{"url":"` + srv.URL + `"}`,
		MatchLabels: `{"job":"postgres"}`,
	}))
	n := NewNotifier(st)
	err := n.Send(ctx, store.Alert{
		State: store.AlertFiring, Labels: `{"job":"nginx"}`, Annotations: `{}`, StartsAt: time.Now(),
	})
	require.ErrorIs(t, err, ErrNoChannel)
	require.Zero(t, hits)
}

func TestWebhookRetryByChannel(t *testing.T) {
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(failSrv.Close)
	failStore := openAlertStore(t)
	putNode(t, failStore, "n2", store.StatusOffline)
	require.NoError(t, failStore.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "fail", Kind: "webhook", Name: "fail",
		Config: `{"url":"` + failSrv.URL + `"}`,
	}))
	failEv := NewEvaluator(failStore, nil, NewNotifier(failStore), nil)
	require.NoError(t, failEv.RunOnce(ctx, now))
	failed := firingAlert(t, failStore, "agent_offline")
	require.True(t, failed.NotifiedAt.IsZero(), "all failed channels must leave NotifiedAt unset")

	var okHits, flakyHits atomic.Int32
	var okBodies, flakyBodies [][]byte
	var bodyMu sync.Mutex
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		okBodies = append(okBodies, body)
		bodyMu.Unlock()
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(okSrv.Close)
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		flakyBodies = append(flakyBodies, body)
		bodyMu.Unlock()
		n := flakyHits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(flakySrv.Close)

	st := openAlertStore(t)
	putNode(t, st, "n1", store.StatusOffline)
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "ok", Kind: "webhook", Name: "ok",
		Config: `{"url":"` + okSrv.URL + `","secret":"channel-secret-ok"}`,
	}))
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "flaky", Kind: "webhook", Name: "flaky",
		Config: `{"url":"` + flakySrv.URL + `","token":"channel-secret-flaky"}`,
	}))

	ev := NewEvaluator(st, nil, NewNotifier(st), nil)
	require.NoError(t, ev.RunOnce(ctx, now))

	alert := firingAlert(t, st, "agent_offline")
	require.False(t, alert.NotifiedAt.IsZero(), "first success must record NotifiedAt")
	require.Equal(t, int32(1), okHits.Load())
	require.Equal(t, int32(1), flakyHits.Load())
	require.ElementsMatch(t, []int{1, 1}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	bodyMu.Lock()
	require.NotEmpty(t, okBodies)
	require.NotEmpty(t, flakyBodies)
	var firstOK, firstFlaky map[string]any
	require.NoError(t, json.Unmarshal(okBodies[0], &firstOK))
	require.NoError(t, json.Unmarshal(flakyBodies[0], &firstFlaky))
	bodyMu.Unlock()
	require.NotEmpty(t, firstOK["event_id"])
	require.Equal(t, firstOK["event_id"], firstFlaky["event_id"])

	require.NoError(t, ev.RunOnce(ctx, now.Add(10*time.Second)))
	require.Equal(t, int32(1), okHits.Load(), "successful channel must not be resent")
	require.Equal(t, int32(1), flakyHits.Load(), "ordinary evaluation must not bypass retry timing")
	require.ElementsMatch(t, []int{1, 1}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	require.NoError(t, ev.RunOnce(ctx, now.Add(30*time.Second)))
	require.Equal(t, int32(1), okHits.Load())
	require.Equal(t, int32(2), flakyHits.Load())
	require.ElementsMatch(t, []int{1, 2}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	bodyMu.Lock()
	require.GreaterOrEqual(t, len(flakyBodies), 2)
	var retryFlaky map[string]any
	require.NoError(t, json.Unmarshal(flakyBodies[1], &retryFlaky))
	bodyMu.Unlock()
	require.Equal(t, firstFlaky["event_id"], retryFlaky["event_id"], "webhook retries reuse a stable event id")

	assertDeliveriesOmitSecrets(t, st)

	require.Equal(t, []int{1}, deliveryAttempts(t, failStore, failed.Fingerprint, "firing"))

	require.NoError(t, failEv.RunOnce(ctx, now.Add(10*time.Second)))
	require.Equal(t, []int{1}, deliveryAttempts(t, failStore, failed.Fingerprint, "firing"))
	require.NoError(t, failEv.RunOnce(ctx, now.Add(30*time.Second)))
	require.Equal(t, []int{2}, deliveryAttempts(t, failStore, failed.Fingerprint, "firing"))
	require.NoError(t, failEv.RunOnce(ctx, now.Add(90*time.Second)))
	require.Equal(t, []int{3}, deliveryAttempts(t, failStore, failed.Fingerprint, "firing"))
	require.NoError(t, failEv.RunOnce(ctx, now.Add(3*time.Minute)))
	require.Equal(t, []int{3}, deliveryAttempts(t, failStore, failed.Fingerprint, "firing"), "stop this round after 3 attempts")
	require.True(t, firingAlert(t, failStore, "agent_offline").NotifiedAt.IsZero())

	none := openAlertStore(t)
	putNode(t, none, "n3", store.StatusOffline)
	require.NoError(t, none.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "pg", Kind: "webhook", Name: "pg",
		Config: `{"url":"` + okSrv.URL + `"}`, MatchLabels: `{"job":"postgres"}`,
	}))
	noneEv := NewEvaluator(none, nil, NewNotifier(none), nil)
	require.NoError(t, noneEv.RunOnce(ctx, now))
	unmatched := firingAlert(t, none, "agent_offline")
	require.True(t, unmatched.NotifiedAt.IsZero(), "no matching channel must not look delivered")
	err := NewNotifier(none).Notify(ctx, unmatched)
	require.ErrorIs(t, err, ErrNoChannel)

	maint := openAlertStore(t)
	putNode(t, maint, "n4", store.StatusOffline)
	require.NoError(t, maint.UpsertMaintenance(ctx, store.Maintenance{
		TargetType: "node", TargetID: "n4", Until: now.Add(time.Hour), Reason: "work",
	}))
	require.NoError(t, maint.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "m1", Kind: "webhook", Name: "m1",
		Config: `{"url":"` + okSrv.URL + `"}`,
	}))
	before := okHits.Load()
	maintEv := NewEvaluator(maint, nil, NewNotifier(maint), nil)
	require.NoError(t, maintEv.RunOnce(ctx, now))
	suppressed, err := maint.ListAlertsByRule(ctx, "agent_offline", store.AlertSuppressed)
	require.NoError(t, err)
	require.NotEmpty(t, suppressed)
	require.True(t, suppressed[0].NotifiedAt.IsZero(), "maintenance must leave NotifiedAt unset")
	require.Equal(t, before, okHits.Load())
}

func firingAlert(t *testing.T, st *store.Store, ruleID string) store.Alert {
	t.Helper()
	rows := firing(t, st, ruleID)
	require.Len(t, rows, 1)
	return rows[0]
}

func maxDeliveryAttempt(t *testing.T, st *store.Store, fingerprint, kind, channelID string) int {
	t.Helper()
	var n int
	err := st.DB().QueryRowContext(context.Background(),
		`SELECT COALESCE(MAX(attempts), 0) FROM alert_deliveries WHERE fingerprint = ? AND kind = ? AND channel_id = ?`,
		fingerprint, kind, channelID).Scan(&n)
	require.NoError(t, err)
	return n
}

func deliveryAttempts(t *testing.T, st *store.Store, fingerprint, kind string) []int {
	t.Helper()
	rows, err := st.DB().QueryContext(context.Background(),
		`SELECT attempts FROM alert_deliveries WHERE fingerprint = ? AND kind = ? ORDER BY channel_id`,
		fingerprint, kind)
	require.NoError(t, err)
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		require.NoError(t, rows.Scan(&n))
		out = append(out, n)
	}
	require.NoError(t, rows.Err())
	return out
}

func assertDeliveriesOmitSecrets(t *testing.T, st *store.Store) {
	t.Helper()
	rows, err := st.DB().QueryContext(context.Background(), `SELECT last_error FROM alert_deliveries`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var last string
		require.NoError(t, rows.Scan(&last))
		require.NotContains(t, last, "channel-secret")
		require.NotContains(t, last, "http://")
	}
	require.NoError(t, rows.Err())
}

func TestFourHourReminderUnfinishedRound(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)

	var okHits, stuckHits atomic.Int32
	var okFail, stuckFail atomic.Bool
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		if okFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(okSrv.Close)
	stuckSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stuckHits.Add(1)
		if stuckFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(stuckSrv.Close)
	stuckFail.Store(true)

	st := openAlertStore(t)
	putNode(t, st, "n1", store.StatusOffline)
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "ok", Kind: "webhook", Name: "ok",
		Config: `{"url":"` + okSrv.URL + `"}`,
	}))
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "stuck", Kind: "webhook", Name: "stuck",
		Config: `{"url":"` + stuckSrv.URL + `"}`,
	}))

	ev := NewEvaluator(st, nil, NewNotifier(st), nil)
	require.NoError(t, ev.RunOnce(ctx, t0))
	alert := firingAlert(t, st, "agent_offline")
	require.False(t, alert.NotifiedAt.IsZero())
	require.Equal(t, t0.UnixMilli(), alert.NotifiedAt.UnixMilli())
	require.Equal(t, int32(1), okHits.Load())
	require.Equal(t, int32(1), stuckHits.Load())
	require.ElementsMatch(t, []int{1, 1}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	require.NoError(t, ev.RunOnce(ctx, t0.Add(time.Hour)))
	require.Equal(t, int32(1), okHits.Load(), "successful channel must wait for the 4-hour reminder")
	require.Equal(t, t0.UnixMilli(), firingAlert(t, st, "agent_offline").NotifiedAt.UnixMilli())
	stuckBeforeReminder := stuckHits.Load()
	require.Less(t, maxDeliveryAttempt(t, st, alert.Fingerprint, "firing", "stuck"), 3,
		"stuck channel must still be unfinished before the reminder")

	okFail.Store(true)
	stuckFail.Store(true)
	reminderAt := t0.Add(4 * time.Hour)
	require.NoError(t, ev.RunOnce(ctx, reminderAt))
	require.Equal(t, int32(2), okHits.Load(), "unfinished previous round must not skip the 4-hour reminder")
	require.Equal(t, stuckBeforeReminder+1, stuckHits.Load(), "reminder round must send unfinished channels again")
	require.Equal(t, t0.UnixMilli(), firingAlert(t, st, "agent_offline").NotifiedAt.UnixMilli(),
		"NotifiedAt must stay put when the reminder round did not succeed")

	okFail.Store(false)
	stuckFail.Store(false)
	retryAt := reminderAt.Add(30 * time.Second)
	require.NoError(t, ev.RunOnce(ctx, retryAt))
	require.GreaterOrEqual(t, okHits.Load(), int32(3), "failed reminder must retry and actually send")
	got := firingAlert(t, st, "agent_offline")
	require.Equal(t, retryAt.UnixMilli(), got.NotifiedAt.UnixMilli(),
		"NotifiedAt moves only after the reminder round actually sends")
}

func TestMaintenanceDuringRetry(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)

	var okHits, flakyHits atomic.Int32
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(okSrv.Close)
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := flakyHits.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(flakySrv.Close)

	st := openAlertStore(t)
	putNode(t, st, "n1", store.StatusOffline)
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "ok", Kind: "webhook", Name: "ok",
		Config: `{"url":"` + okSrv.URL + `"}`,
	}))
	require.NoError(t, st.CreateAlertChannel(ctx, store.AlertChannel{
		ID: "flaky", Kind: "webhook", Name: "flaky",
		Config: `{"url":"` + flakySrv.URL + `"}`,
	}))

	ev := NewEvaluator(st, nil, NewNotifier(st), nil)
	require.NoError(t, ev.RunOnce(ctx, t0))
	alert := firingAlert(t, st, "agent_offline")
	require.False(t, alert.NotifiedAt.IsZero())
	require.Equal(t, int32(1), okHits.Load())
	require.Equal(t, int32(1), flakyHits.Load())
	require.ElementsMatch(t, []int{1, 1}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	require.NoError(t, st.UpsertMaintenance(ctx, store.Maintenance{
		TargetType: "node", TargetID: "n1", Until: t0.Add(time.Hour), Reason: "work",
	}))
	require.NoError(t, ev.RunOnce(ctx, t0.Add(10*time.Second)))
	suppressed, err := st.ListAlertsByRule(ctx, "agent_offline", store.AlertSuppressed)
	require.NoError(t, err)
	require.NotEmpty(t, suppressed)
	require.Equal(t, int32(1), flakyHits.Load(), "maintenance before retry is due must not send")
	require.ElementsMatch(t, []int{1, 1}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))

	require.NoError(t, ev.RunOnce(ctx, t0.Add(30*time.Second)))
	require.Equal(t, int32(1), okHits.Load(), "successful channel must not be resent during maintenance")
	require.Equal(t, int32(1), flakyHits.Load(), "due retry must wait out the maintenance window")
	require.Equal(t, 1, maxDeliveryAttempt(t, st, alert.Fingerprint, "firing", "flaky"),
		"maintenance must leave the unfinished receipt pending")

	require.NoError(t, st.ClearMaintenance(ctx, "node", "n1"))
	require.NoError(t, ev.RunOnce(ctx, t0.Add(40*time.Second)))
	require.Equal(t, int32(1), okHits.Load(), "successful channel must not be resent after maintenance")
	require.Equal(t, int32(2), flakyHits.Load(), "unfinished channel must retry after maintenance")
	require.ElementsMatch(t, []int{1, 2}, deliveryAttempts(t, st, alert.Fingerprint, "firing"))
}

func TestEmailRespectsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := sendEmail(ctx, map[string]any{
		"host": "192.0.2.1", "port": "2525", "from": "a@example", "to": "b@example",
	}, store.Alert{State: store.AlertFiring, Labels: `{}`, Annotations: `{}`})
	require.Error(t, err)
	require.Less(t, time.Since(start), time.Second)
}
