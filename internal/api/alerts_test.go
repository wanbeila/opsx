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

	"github.com/stretchr/testify/require"
)

func TestChannelSecretMasked(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	csrf := newCSRFToken(t)

	body := []byte(`{"kind":"feishu","name":"ops","config":{"url":"https://bot:hookpass@open.feishu.cn/open-apis/bot/v2/hook/aaaaaaaaaaaaaaaaaaaa?token=super-secret","password":"s3cret","secret":"sign-key"}}`)
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels", bytes.NewReader(body)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code)

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/alert-channels", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "super-secret")
	require.NotContains(t, w.Body.String(), "s3cret")
	require.NotContains(t, w.Body.String(), "hookpass")
	require.NotContains(t, w.Body.String(), "sign-key")
	require.NotContains(t, w.Body.String(), "aaaaaaaaaaaaaaaaaaaa")
	require.Contains(t, w.Body.String(), "******")
}

func TestChannelUpdateKeepsPassword(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	csrf := newCSRFToken(t)
	ctx := context.Background()

	body := []byte(`{"kind":"email","name":"mail","config":{"host":"smtp.example","password":"s3cret","from":"a@example"}}`)
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels", bytes.NewReader(body)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code)
	var created struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotEmpty(t, created.ID)

	update := []byte(`{"kind":"email","name":"mail","config":{"host":"smtp.example","password":"","from":"b@example"}}`)
	req = withCSRF(withSession(httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/"+created.ID, bytes.NewReader(update)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var stored string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT config FROM alert_channels WHERE id = ?`, created.ID).Scan(&stored))
	require.Contains(t, stored, "s3cret")

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/alert-channels", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "s3cret")
	require.Contains(t, w.Body.String(), "******")
}

func TestChannelUpdateKeepsMatchLabels(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	csrf := newCSRFToken(t)
	body := []byte(`{"kind":"webhook","name":"ops","config":{"url":"https://hooks.example/h"},"match_labels":{"job":"postgres"}}`)
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels", bytes.NewReader(body)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))

	update := []byte(`{"kind":"webhook","name":"ops-2","config":{"url":"https://hooks.example/h","password":""}}`)
	req = withCSRF(withSession(httptest.NewRequest(http.MethodPut, "/api/v1/alert-channels/"+created.ID, bytes.NewReader(update)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "postgres")

	var stored string
	require.NoError(t, st.DB().QueryRowContext(context.Background(), `SELECT match_labels FROM alert_channels WHERE id = ?`, created.ID).Scan(&stored))
	require.Contains(t, stored, "postgres")
}

func TestChannelURLNotInAudit(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	csrf := newCSRFToken(t)
	body := []byte(`{"kind":"webhook","name":"ops","config":{"url":"https://hooks.example/h?token=querytok","password":"s3cret"}}`)
	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/alert-channels", bytes.NewReader(body)), sess), csrf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/audit/logs", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "querytok")
	require.NotContains(t, w.Body.String(), "s3cret")
}
