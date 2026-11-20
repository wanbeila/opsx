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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

func TestAuditRetentionFloor(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)

	put := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body)), admin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	ok := put(`{"settings":{"audit_retention":"180d"}}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	denied := put(`{"settings":{"audit_retention":"90d"}}`)
	require.Equal(t, http.StatusBadRequest, denied.Code, denied.Body.String())
	require.Contains(t, denied.Body.String(), "audit retention below 180d")
	stored, err := st.GetSetting(context.Background(), "audit_retention")
	require.NoError(t, err)
	require.Equal(t, "180d", stored)

	raised := put(`{"settings":{"audit_retention":"365d"}}`)
	require.Equal(t, http.StatusOK, raised.Code, raised.Body.String())
	stored, err = st.GetSetting(context.Background(), "audit_retention")
	require.NoError(t, err)
	require.Equal(t, "365d", stored)
}

func TestSettingsCannotCarrySyslogCursor(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings",
		strings.NewReader(`{"settings":{"audit_syslog_cursor":"9"}}`)), admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "unknown setting: audit_syslog_cursor")
	_, err := st.GetSetting(context.Background(), "audit_syslog_cursor")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestAuditAnchorSettingsRoundTrip(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	admin := newSession(t, st)

	put := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(body)), admin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	ok := put(`{"settings":{"audit_anchor_file":"C:/audit/head.txt","audit_syslog":"udp://127.0.0.1:514"}}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())

	cleared := put(`{"settings":{"audit_anchor_file":"","audit_syslog":""}}`)
	require.Equal(t, http.StatusOK, cleared.Code, cleared.Body.String())
	anchor, err := st.GetSetting(context.Background(), "audit_anchor_file")
	require.NoError(t, err)
	require.Equal(t, "", anchor)
	syslog, err := st.GetSetting(context.Background(), "audit_syslog")
	require.NoError(t, err)
	require.Equal(t, "", syslog)

	denied := put(`{"settings":{"audit_syslog":"http://127.0.0.1:514"}}`)
	require.Equal(t, http.StatusBadRequest, denied.Code, denied.Body.String())
	require.Contains(t, denied.Body.String(), "audit syslog address")
	syslog, err = st.GetSetting(context.Background(), "audit_syslog")
	require.NoError(t, err)
	require.Equal(t, "", syslog)
}
