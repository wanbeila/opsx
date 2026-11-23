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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
)

func TestExternalMethodsHiddenWhenUnset(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	req := httptest.NewRequest(http.MethodGet, externalAuthPath, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `{"ldap":false,"oidc":false}`, w.Body.String())

	req = httptest.NewRequest(http.MethodGet, oidcStartPath, nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "OIDC 未启用")
}

func TestOIDCClientSecretNotReturned(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: testMasterKey(t)})
	sess := newSession(t, st)
	token := newCSRFToken(t)
	const secret = "super-secret-value"
	payload := `{"settings":{"oidc_issuer":"https://idp.example","oidc_client_id":"cid","oidc_client_secret":"` + secret + `","oidc_redirect_url":"https://opsx.example/cb"}}`

	req := withCSRF(withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(payload)), sess), token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), secret)

	var body struct {
		Settings map[string]string `json:"settings"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Empty(t, body.Settings["oidc_client_secret"])
	require.Equal(t, "true", body.Settings["oidc_client_secret_set"])

	stored, err := st.GetSetting(context.Background(), auth.SettingOIDCClientSecret)
	require.NoError(t, err)
	require.NotContains(t, stored, secret)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), secret)

	entries, err := audit.ListAction(context.Background(), st, "settings.update", time.Unix(0, 0))
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	require.NotContains(t, entries[0].Params, secret)
}
