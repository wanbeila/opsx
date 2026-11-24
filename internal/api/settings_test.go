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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAllowUnsignedPackagesSetting(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Settings map[string]string `json:"settings"`
		Defaults map[string]string `json:"defaults"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, "false", body.Defaults[SettingAllowUnsignedPackages])
	require.Equal(t, "false", body.Settings[SettingAllowUnsignedPackages])

	put := func(val string) *httptest.ResponseRecorder {
		t.Helper()
		token := newCSRFToken(t)
		payload := fmt.Sprintf(`{"settings":{"%s":"%s"}}`, SettingAllowUnsignedPackages, val)
		req := withCSRF(withSession(httptest.NewRequest(http.MethodPut, "/api/v1/settings", strings.NewReader(payload)), sess), token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	okTrue := put("true")
	require.Equal(t, http.StatusOK, okTrue.Code, okTrue.Body.String())
	require.NoError(t, json.Unmarshal(okTrue.Body.Bytes(), &body))
	require.Equal(t, "true", body.Settings[SettingAllowUnsignedPackages])

	okFalse := put("false")
	require.Equal(t, http.StatusOK, okFalse.Code, okFalse.Body.String())
	require.NoError(t, json.Unmarshal(okFalse.Body.Bytes(), &body))
	require.Equal(t, "false", body.Settings[SettingAllowUnsignedPackages])

	bad := put("yes")
	require.Equal(t, http.StatusBadRequest, bad.Code, bad.Body.String())
	require.NotContains(t, bad.Body.String(), "unknown setting")
}
