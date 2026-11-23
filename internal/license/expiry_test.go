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

package license_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/license"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

type nopSessions struct{}

func (nopSessions) Session(string) (task.AgentSession, bool) { return nil, false }

func TestExpiryDoesNotBlockDeploy(t *testing.T) {
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "license.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st := &license.ControlPlane{Store: db}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ctx := context.Background()
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	raw, err := json.Marshal(map[string]any{
		"license_id": "LIC-EXP",
		"type":       "standard",
		"not_before": now.Add(-48 * time.Hour).Format(time.RFC3339),
		"not_after":  now.Add(-24 * time.Hour).Format(time.RFC3339),
		"grace_days": 15,
	})
	require.NoError(t, err)
	require.NoError(t, license.Import(ctx, st, raw, ed25519.Sign(priv, raw), pub))
	require.NoError(t, license.Evaluate(ctx, st, now))

	alerts, err := db.ListAlerts(ctx, store.AlertFiring)
	require.NoError(t, err)
	var expiry []store.Alert
	for _, row := range alerts {
		if row.RuleID == "license_expiry" {
			expiry = append(expiry, row)
		}
	}
	require.NotEmpty(t, expiry)
	var ann map[string]string
	require.NoError(t, json.Unmarshal([]byte(expiry[0].Annotations), &ann))
	require.Contains(t, ann["summary"], "到期")
	require.Equal(t, "15", ann["grace_days"])

	cur, err := license.Current(ctx, st)
	require.NoError(t, err)
	require.Equal(t, "LIC-EXP", cur.LicenseID)
	require.Equal(t, 15, cur.GraceDays)

	require.NoError(t, db.CreateUser(ctx, store.User{
		Username: "admin", PasswordHash: []byte("x"), Role: "admin", CreatedAt: now,
	}))
	sess, err := auth.CreateSession(ctx, db, "admin")
	require.NoError(t, err)
	deps := deployment.NewService(db, task.NewService(db, nopSessions{}, nil), nopSessions{}, nil, nil, nil, nil)
	h := api.NewRouter(db, api.RouterOptions{CSRFEnabled: true, Deployments: deps})
	token, err := auth.GenerateCSRFToken()
	require.NoError(t, err)

	payload := `{"name":"still-here","package_id":"pkg-1","runtime":"systemd","targets":{"nodes":["n1"]}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/deployments", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	req.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: token})
	req.Header.Set(auth.CSRFHeaderName, token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var created struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.Equal(t, "still-here", created.Name)
	require.NotEmpty(t, created.ID)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/deployments/"+created.ID, nil)
	getReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code, getRec.Body.String())
	var got struct {
		Name      string `json:"name"`
		PackageID string `json:"package_id"`
	}
	require.NoError(t, json.Unmarshal(getRec.Body.Bytes(), &got))
	require.Equal(t, "still-here", got.Name)
	require.Equal(t, "pkg-1", got.PackageID)

	kept, err := license.Get(ctx, st, "LIC-EXP")
	require.NoError(t, err)
	require.Equal(t, "LIC-EXP", kept.LicenseID)
	require.Equal(t, 15, kept.GraceDays)
}
