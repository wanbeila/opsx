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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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
