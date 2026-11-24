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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPasswordPolicyRejectsShortLength(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	token := newCSRFToken(t)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(
		`{"settings":{"password_policy":"{\"min_length\":3,\"upper\":true,\"lower\":true,\"digit\":true,\"special\":true}"}}`)), sess)
	req = withCSRF(req, token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "8 到 128")
}

func TestPasswordPolicyLetsAdministratorRelaxNewPasswords(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	admin := newSession(t, st)
	token := newCSRFToken(t)

	body := `{"settings":{"password_policy":"{\"min_length\":8,\"upper\":true,\"lower\":true,\"digit\":true,\"special\":false}"}}`
	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body)), admin)
	req = withCSRF(req, token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	short := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(
		`{"username":"ops","password":"Abcdef1","role":"ops","scope":{}}`)), admin)
	short = withCSRF(short, token)
	short.Header.Set("Content-Type", "application/json")
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, short)
	require.Equal(t, http.StatusBadRequest, denied.Code, denied.Body.String())
	require.Contains(t, denied.Body.String(), "至少 8 位")

	okReq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(
		`{"username":"ops","password":"Abcdefg1","role":"ops","scope":{}}`)), admin)
	okReq = withCSRF(okReq, token)
	okReq.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	h.ServeHTTP(created, okReq)
	require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
}
