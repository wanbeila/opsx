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
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

func TestContainerRegistriesCRUDAndTestProbe(t *testing.T) {
	st := openTestStore(t)
	var mk seal.Key
	_, err := rand.Read(mk[:])
	require.NoError(t, err)

	h := NewRouter(st, RouterOptions{MasterKey: mk})
	sess := newSession(t, st)

	// Mock OCI v2 registry with Bearer challenge (mirrors Huawei Cloud SWR flow).
	var tokenSrv *httptest.Server
	tokenSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "cn-north-4@ak" || p != "super-secret-swr-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": "tok-abc"})
	}))
	defer tokenSrv.Close()

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") == "Bearer tok-abc" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+tokenSrv.URL+`",service="swr"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer regSrv.Close()

	origScheme := registrySchemeForTest
	registrySchemeForTest = "http"
	t.Cleanup(func() { registrySchemeForTest = origScheme })

	hostAddr := strings.TrimPrefix(regSrv.URL, "http://")

	// 1. Create registry.
	createBody, _ := json.Marshal(map[string]any{
		"name":        "huawei-swr",
		"server":      hostAddr,
		"prefix":      hostAddr + "/myteam",
		"username":    "cn-north-4@ak",
		"password":    "super-secret-swr-key",
		"description": "华为云 SWR",
	})
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/registries", bytes.NewReader(createBody)), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.NotContains(t, w.Body.String(), "super-secret-swr-key")

	var created struct {
		Registry containerRegistryView `json:"registry"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.True(t, created.Registry.HasSecret)
	require.Equal(t, hostAddr+"/myteam", created.Registry.Prefix)

	// 2. Test connectivity + Bearer auth.
	testReq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/registries/"+created.Registry.ID+"/test", nil), sess)
	tw := httptest.NewRecorder()
	h.ServeHTTP(tw, testReq)
	require.Equal(t, http.StatusOK, tw.Code, tw.Body.String())
	var testRes struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(tw.Body.Bytes(), &testRes))
	require.True(t, testRes.OK, testRes.Message)

	// 3. List registries (never leaks password).
	listReq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/registries", nil), sess)
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, listReq)
	require.Equal(t, http.StatusOK, lw.Code)
	require.NotContains(t, lw.Body.String(), "super-secret-swr-key")

	// 4. Delete registry.
	delReq := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/registries/"+created.Registry.ID, nil), sess)
	dw := httptest.NewRecorder()
	h.ServeHTTP(dw, delReq)
	require.Equal(t, http.StatusNoContent, dw.Code)
}
