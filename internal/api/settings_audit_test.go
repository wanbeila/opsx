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
