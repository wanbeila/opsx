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

	"github.com/suaniao-tech/opsx/internal/audit"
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

func TestCatalogAppGetAndUpdate(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(t.Context(), st))
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	// 1. GET built-in docker-engine detail includes preflight & embedded templates.
	greq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog/apps/"+builtin.DockerPackageID, nil), sess)
	gw := httptest.NewRecorder()
	h.ServeHTTP(gw, greq)
	require.Equal(t, http.StatusOK, gw.Code, gw.Body.String())
	var detail catalogAppDetail
	require.NoError(t, json.Unmarshal(gw.Body.Bytes(), &detail))
	require.Equal(t, builtin.DockerPackageID, detail.PackageID)
	require.Equal(t, builtin.TrustBuiltin, detail.Trust)
	require.NotEmpty(t, detail.Templates["templates/daemon.json.tmpl"])
	require.NotEmpty(t, detail.Preflight)

	// 2. PUT structured preflight change (disk_free 5Gi -> 2Gi) + metadata update.
	updatedPreflight := make([]editablePreflightItem, len(detail.Preflight))
	copy(updatedPreflight, detail.Preflight)
	for i := range updatedPreflight {
		if updatedPreflight[i].Type == "disk_free" {
			updatedPreflight[i].Min = "2Gi"
		}
	}
	putBody, _ := json.Marshal(map[string]any{
		"title":           "Docker 引擎（定制）",
		"description":     "已下调磁盘门槛",
		"apply_preflight": true,
		"preflight":       updatedPreflight,
	})
	preq := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/catalog/apps/"+builtin.DockerPackageID, bytes.NewReader(putBody)), sess)
	withCSRF(preq, newCSRFToken(t))
	pw := httptest.NewRecorder()
	h.ServeHTTP(pw, preq)
	require.Equal(t, http.StatusOK, pw.Code, pw.Body.String())

	var updated catalogAppDetail
	require.NoError(t, json.Unmarshal(pw.Body.Bytes(), &updated))
	require.Equal(t, "Docker 引擎（定制）", updated.Title)
	require.Equal(t, "已下调磁盘门槛", updated.Description)
	require.Equal(t, "local-edit", updated.SignerKeyID)
	require.Contains(t, updated.ManifestYAML, "2Gi")

	// 3. Re-running builtin.Register on startup must NOT overwrite local admin edits.
	require.NoError(t, builtin.Register(t.Context(), st))
	recAfterRestart, err := st.GetPackage(t.Context(), builtin.DockerPackageID)
	require.NoError(t, err)
	require.Contains(t, string(recAfterRestart.Manifest), "2Gi")
	require.Equal(t, "local-edit", recAfterRestart.SignerKeyID)

	// 4. GET /api/v1/catalog reflects the updated title & description immediately.
	creq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), sess)
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, creq)
	require.Equal(t, http.StatusOK, cw.Code)
	require.Contains(t, cw.Body.String(), "Docker 引擎（定制）")

	// 5. Audit log recorded catalog.app_update.
	logs, err := audit.List(t.Context(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 20)
	require.NoError(t, err)
	foundAudit := false
	for _, entry := range logs {
		if entry.Action == "catalog.app_update" && entry.TargetID == builtin.DockerPackageID {
			foundAudit = true
			break
		}
	}
	require.True(t, foundAudit, "expected catalog.app_update audit entry")

	// 6. Modifying a signed package's manifest downgrades trust to unsigned (honest signature semantics).
	signedManifest := []byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\nmetadata:\n  name: signed-app\n  version: 1.0.0\n  revision: 1\nplatforms: [linux/amd64]\nscope: instance\nparams:\n  type: object\n  properties:\n    image:\n      type: string\n      default: nginx:alpine\nruntimes:\n  compose:\n    images:\n      - ref: \"{{ .Params.image }}\"\n    files:\n      - template: templates/docker-compose.yml.tmpl\n        dest: docker-compose.yml\nhealth:\n  readiness:\n    exec:\n      command: [\"true\"]\n    period: 3s\n    failures: 3\n")
	tmplsJSON, _ := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  app:\n    image: {{ .Params.image }}\n",
	})
	require.NoError(t, st.PutPackage(t.Context(), store.PackageRecord{
		ID: "signed-app-1.0.0-1", Name: "signed-app", Version: "1.0.0", Revision: 1,
		Manifest: signedManifest, Lock: []byte("artifacts: {}\n"), Templates: tmplsJSON,
		Trust: "signed", SignerKeyID: "key-abc", CreatedAt: time.Now(),
	}))

	// 6a. Metadata-only edit preserves signed trust.
	metaOnly, _ := json.Marshal(map[string]any{"title": "已签名应用"})
	mreq := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/catalog/apps/signed-app-1.0.0-1", bytes.NewReader(metaOnly)), sess)
	withCSRF(mreq, newCSRFToken(t))
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, mreq)
	require.Equal(t, http.StatusOK, mw.Code, mw.Body.String())
	var afterMeta catalogAppDetail
	require.NoError(t, json.Unmarshal(mw.Body.Bytes(), &afterMeta))
	require.Equal(t, "signed", afterMeta.Trust)
	require.Equal(t, "key-abc", afterMeta.SignerKeyID)

	// 6b. Changing preflight mutates manifest -> downgrades trust to unsigned.
	prefEdit, _ := json.Marshal(map[string]any{
		"apply_preflight": true,
		"preflight": []editablePreflightItem{
			{Type: "disk_free", Path: "/data", Min: "1Gi"},
		},
	})
	sreq := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/catalog/apps/signed-app-1.0.0-1", bytes.NewReader(prefEdit)), sess)
	withCSRF(sreq, newCSRFToken(t))
	sw := httptest.NewRecorder()
	h.ServeHTTP(sw, sreq)
	require.Equal(t, http.StatusOK, sw.Code, sw.Body.String())
	var afterSignedEdit catalogAppDetail
	require.NoError(t, json.Unmarshal(sw.Body.Bytes(), &afterSignedEdit))
	require.Equal(t, "unsigned", afterSignedEdit.Trust)
	require.Equal(t, "local-edit", afterSignedEdit.SignerKeyID)

	// 7. Rejects attempts to change package ID via manifest edit.
	badIDBody, _ := json.Marshal(map[string]any{
		"manifest_yaml": string(bytes.ReplaceAll(signedManifest, []byte("version: 1.0.0"), []byte("version: 2.0.0"))),
	})
	breq := withSession(httptest.NewRequest(http.MethodPut, "/api/v1/catalog/apps/signed-app-1.0.0-1", bytes.NewReader(badIDBody)), sess)
	withCSRF(breq, newCSRFToken(t))
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, breq)
	require.Equal(t, http.StatusBadRequest, bw.Code)
}

func TestCatalogInstalledAppsLedgerAndNodeEndpoint(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(t.Context(), st))
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))

	// Create two versions of the same custom app in catalog.
	for _, ver := range []string{"1.0.0", "1.1.0"} {
		payload, _ := json.Marshal(map[string]any{
			"name":           "billing-api",
			"version":        ver,
			"image":          "swr.cn-north-4.myhuaweicloud.com/team/billing-api:" + ver,
			"category":       "app",
			"host_port":      18090,
			"container_port": 8080,
		})
		req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps", bytes.NewReader(payload)), sess)
		withCSRF(req, newCSRFToken(t))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}

	// Simulate initial install v1.0.0 then upgrade to v1.1.0 via recordInstalledApp.
	dp1, _, err := loadDeployPackage(t.Context(), st, "billing-api-1.0.0-1")
	require.NoError(t, err)
	recordInstalledApp(t.Context(), st, "billing-prod", dp1, "node-1", "compose", "/opt/apps/billing-prod", store.DeploymentNodeStatusRunning, map[string]any{
		"port":     8081,
		"password": "super-secret-password",
	})

	dp2, _, err := loadDeployPackage(t.Context(), st, "billing-api-1.1.0-1")
	require.NoError(t, err)
	recordInstalledApp(t.Context(), st, "billing-prod", dp2, "node-1", "compose", "/opt/apps/billing-prod", store.DeploymentNodeStatusRunning, map[string]any{
		"port":     8082,
		"password": "super-secret-password",
	})

	// 1. GET /api/v1/nodes/node-1/installed-apps reports current v1.1.0 and previous v1.0.0.
	nreq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes/node-1/installed-apps", nil), sess)
	nw := httptest.NewRecorder()
	h.ServeHTTP(nw, nreq)
	require.Equal(t, http.StatusOK, nw.Code, nw.Body.String())
	var nbody struct {
		Apps []nodeInstalledAppView `json:"apps"`
	}
	require.NoError(t, json.Unmarshal(nw.Body.Bytes(), &nbody))
	require.Len(t, nbody.Apps, 1)
	require.Equal(t, "billing-prod", nbody.Apps[0].Instance)
	require.Equal(t, "billing-api", nbody.Apps[0].AppName)
	require.Equal(t, "1.1.0", nbody.Apps[0].CurrentVersion)
	require.Equal(t, "1.0.0", nbody.Apps[0].PreviousVersion)
	require.Equal(t, store.DeploymentNodeStatusRunning, nbody.Apps[0].Status)
	require.Equal(t, float64(8082), nbody.Apps[0].Params["port"])
	require.NotContains(t, nbody.Apps[0].Params, "password")

	// 2. GET /api/v1/catalog includes installed_nodes on billing-api items with sanitized params.
	creq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), sess)
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, creq)
	require.Equal(t, http.StatusOK, cw.Code)
	var cbody struct {
		Catalog []catalogItem `json:"catalog"`
	}
	require.NoError(t, json.Unmarshal(cw.Body.Bytes(), &cbody))
	found := 0
	for _, it := range cbody.Catalog {
		if it.Name == "billing-api" {
			found++
			require.Len(t, it.InstalledNodes, 1)
			require.Equal(t, "1.1.0", it.InstalledNodes[0].Version)
			require.Equal(t, float64(8082), it.InstalledNodes[0].Params["port"])
			require.NotContains(t, it.InstalledNodes[0].Params, "password")
		}
	}
	require.Equal(t, 2, found)
}
