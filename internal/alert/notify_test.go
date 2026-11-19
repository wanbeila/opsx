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
	"io"
	"net/http"
	"net/http/httptest"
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
	require.NoError(t, n.Send(ctx, store.Alert{
		State: store.AlertFiring, Labels: `{"job":"nginx"}`, Annotations: `{}`, StartsAt: time.Now(),
	}))
	require.Zero(t, hits)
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
