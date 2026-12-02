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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestCatalogListsImportedPackage(t *testing.T) {
	st := openTestStore(t)
	manifest := []byte("metadata:\n  name: postgres\n  version: 16.2.0\n  revision: 1\nruntimes:\n  systemd: {}\n  compose: {}\n")
	require.NoError(t, st.PutPackage(t.Context(), store.PackageRecord{
		ID: "postgres-16.2.0-1", Name: "postgres", Version: "16.2.0", Revision: 1,
		Manifest: manifest, Lock: []byte("artifacts: []\n"), Trust: "unsigned", CreatedAt: time.Now(),
	}))
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=loong64", nil), sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var body struct {
		Catalog []catalogItem `json:"catalog"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Catalog, 1)
	require.Equal(t, "systemd", body.Catalog[0].Recommended)
	require.Equal(t, "postgres", body.Catalog[0].Name)

	emptyStore := openTestStore(t)
	emptyH := NewRouter(emptyStore, RouterOptions{})
	empty := httptest.NewRecorder()
	emptyH.ServeHTTP(empty, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog", nil), newSession(t, emptyStore)))
	require.Contains(t, empty.Body.String(), `"catalog":[]`)
}

func TestCatalogBuiltinsReadinessAndCustomDockerApp(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(t.Context(), st))
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	// 1. Built-ins on amd64: docker-engine, nginx, postgres, redis, mysql (baseline skipped).
	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Catalog []catalogItem `json:"catalog"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Catalog, 5)

	byName := map[string]catalogItem{}
	for _, it := range body.Catalog {
		byName[it.Name] = it
	}
	require.True(t, byName["docker-engine"].RuntimeStatus["systemd"].Ready)
	require.Equal(t, "online", byName["docker-engine"].RuntimeStatus["systemd"].Mode)
	require.True(t, byName["nginx"].RuntimeStatus["compose"].Ready)
	require.Equal(t, "online", byName["nginx"].RuntimeStatus["compose"].Mode)
	require.True(t, byName["redis"].RuntimeStatus["compose"].Ready)
	require.False(t, byName["redis"].RuntimeStatus["systemd"].Ready) // offline tgz absent
	require.NotEmpty(t, byName["postgres"].Params)

	// 2. Arch filtering: loong64 only returns docker-engine (the only built-in declaring linux/loong64).
	lreq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=loong64", nil), sess)
	lw := httptest.NewRecorder()
	h.ServeHTTP(lw, lreq)
	require.Equal(t, http.StatusOK, lw.Code)
	var lbody struct {
		Catalog []catalogItem `json:"catalog"`
	}
	require.NoError(t, json.Unmarshal(lw.Body.Bytes(), &lbody))
	require.Len(t, lbody.Catalog, 1)
	require.Equal(t, "docker-engine", lbody.Catalog[0].Name)

	// 3. Create a custom Docker Compose app pointing to Huawei SWR.
	payload, _ := json.Marshal(map[string]any{
		"name":           "demo-api",
		"version":        "1.0.0",
		"image":          "swr.cn-north-4.myhuaweicloud.com/team/demo-api:1.0.0",
		"category":       "app",
		"host_port":      18080,
		"container_port": 8080,
		"data_dir":       "/data/demo-api",
		"container_data": "/app/data",
		"env":            map[string]string{"APP_ENV": "prod"},
	})
	creq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps", bytes.NewReader(payload)), sess)
	withCSRF(creq, newCSRFToken(t))
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, creq)
	require.Equal(t, http.StatusCreated, cw.Code, cw.Body.String())

	// Newly created app appears in catalog as ready online compose app.
	req2 := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), sess)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	require.Equal(t, http.StatusOK, w2.Code)
	require.Contains(t, w2.Body.String(), `"package_id":"demo-api-1.0.0-1"`)
}
