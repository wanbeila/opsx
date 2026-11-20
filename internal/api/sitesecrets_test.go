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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// siteSecretMetaShape mirrors the Meta JSON of GET /api/v1/site-secrets:
// metadata only, never a value.
type siteSecretMetaShape struct {
	Name        string     `json:"name"`
	Generate    string     `json:"generate"`
	Immutable   bool       `json:"immutable"`
	Dual        bool       `json:"dual"`
	HasPrevious bool       `json:"has_previous"`
	CreatedAt   time.Time  `json:"created_at"`
	RotatedAt   *time.Time `json:"rotated_at"`
}

func TestSiteSecretAPI(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, st.PutSetting(context.Background(), store.ApprovalOperationsSetting, ""))
	h, _, _, secrets, _ := newSecretsTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)
	ctx := context.Background()

	// Seed three site secrets through the service: a rotatable dual
	// secret, an immutable certificate and a non-dual generated secret.
	dualSpec := pkgformat.ParamSpec{Name: "hmac", Type: "string", Secret: true, Scope: "site", SiteKey: "hmac_key", Generate: "random32", Rotate: "dual"}
	dualValue, err := secrets.Ensure(ctx, sitesecret.Scope{SiteKey: "hmac_key"}, dualSpec)
	require.NoError(t, err)
	certSpec := pkgformat.ParamSpec{Name: "cert", Type: "string", Secret: true, Scope: "site", SiteKey: "tls_cert", Generate: "tls-cert", Immutable: true}
	_, err = secrets.Ensure(ctx, sitesecret.Scope{SiteKey: "tls_cert"}, certSpec)
	require.NoError(t, err)
	plainSpec := pkgformat.ParamSpec{Name: "plain", Type: "string", Secret: true, Scope: "site", SiteKey: "plain_key", Generate: "random32"}
	_, err = secrets.Ensure(ctx, sitesecret.Scope{SiteKey: "plain_key"}, plainSpec)
	require.NoError(t, err)

	// List: metadata only, never a value.
	w := getTask(t, h, sess, "/api/v1/site-secrets")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), dualValue.(string), "list must never expose a secret value")
	var list struct {
		Secrets []siteSecretMetaShape `json:"secrets"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Secrets, 3)
	byName := make(map[string]siteSecretMetaShape, len(list.Secrets))
	for _, m := range list.Secrets {
		byName[m.Name] = m
	}
	hmac := byName["site:hmac_key"]
	require.Equal(t, "random32", hmac.Generate)
	require.True(t, hmac.Dual)
	require.False(t, hmac.Immutable)
	require.False(t, hmac.HasPrevious)
	require.False(t, hmac.CreatedAt.IsZero())
	require.Nil(t, hmac.RotatedAt, "never rotated → null")
	cert := byName["site:tls_cert"]
	require.True(t, cert.Immutable)
	require.Equal(t, "tls-cert", cert.Generate)
	require.False(t, byName["site:plain_key"].Dual)

	// Rotate the dual secret: 204, previous retained, value changed.
	w = postTask(t, h, sess, "/api/v1/site-secrets/hmac_key/rotate", nil)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/site-secrets")
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	for _, m := range list.Secrets {
		if m.Name == "site:hmac_key" {
			hmac = m
		}
	}
	require.True(t, hmac.HasPrevious, "rotate:dual keeps the previous value")
	require.NotNil(t, hmac.RotatedAt)
	rotated, err := secrets.Get(ctx, sitesecret.Scope{SiteKey: "hmac_key"})
	require.NoError(t, err)
	dualMap, ok := rotated.(map[string]any)
	require.True(t, ok, "dual secrets resolve to {current, previous}")
	require.NotEqual(t, dualValue, dualMap["current"], "rotation must generate a fresh value")
	require.Equal(t, dualValue, dualMap["previous"])
	require.NotContains(t, w.Body.String(), dualMap["current"].(string))

	// Clear previous: 204, idempotent, previous dropped.
	w = postTask(t, h, sess, "/api/v1/site-secrets/hmac_key/clear-previous", nil)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/site-secrets")
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	for _, m := range list.Secrets {
		if m.Name == "site:hmac_key" {
			require.False(t, m.HasPrevious, "clear-previous must drop the previous value")
		}
	}
	w = postTask(t, h, sess, "/api/v1/site-secrets/hmac_key/clear-previous", nil)
	require.Equal(t, http.StatusNoContent, w.Code, "clear-previous is idempotent")

	// Immutable and non-dual secrets reject rotation: 400. Unknown keys:
	// 404 on both actions.
	w = postTask(t, h, sess, "/api/v1/site-secrets/tls_cert/rotate", nil)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	w = postTask(t, h, sess, "/api/v1/site-secrets/plain_key/rotate", nil)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	w = postTask(t, h, sess, "/api/v1/site-secrets/no_such_key/rotate", nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = postTask(t, h, sess, "/api/v1/site-secrets/no_such_key/clear-previous", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// Audit: rotate and clear_previous with the site key as target.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	byAction := make(map[string]audit.StoredEntry, len(entries))
	for _, e := range entries {
		byAction[e.Action] = e
	}
	for _, action := range []string{"sitesecret.rotate", "sitesecret.clear_previous"} {
		e, ok := byAction[action]
		require.True(t, ok, "missing audit action %s (have %v)", action, byAction)
		require.Equal(t, "sitesecret", e.TargetType)
		require.Equal(t, "hmac_key", e.TargetID)
		require.Equal(t, "admin", e.Actor)
		require.Equal(t, "success", e.Result)
	}
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestSiteSecretAPINotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/site-secrets"},
		{http.MethodPost, "/api/v1/site-secrets/k1/rotate"},
		{http.MethodPost, "/api/v1/site-secrets/k1/clear-previous"},
	} {
		var req *http.Request
		if rt.method == http.MethodPost {
			req = httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{}`)))
			req.Header.Set("Content-Type", "application/json")
			withCSRF(req, newCSRFToken(t))
		} else {
			req = httptest.NewRequest(rt.method, rt.path, nil)
		}
		withSession(req, sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotImplemented, w.Code, "%s %s", rt.method, rt.path)
	}
}
