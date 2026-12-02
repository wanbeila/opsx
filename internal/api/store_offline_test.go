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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
)

func TestStoreOfflineExportAndPrivateImportHTTP(t *testing.T) {
	ctx := context.Background()

	// Spin up a tiny mock OCI registry serving linux/amd64 image layers.
	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("hello-private-cloud\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "app/hello.txt", Mode: 0o644, Size: int64(len(payload))}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	layerBytes := layerBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDigest := "sha256:" + hex.EncodeToString(layerSum[:])

	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.docker.distribution.manifest.v2+json",
		"config":        map[string]any{"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(cfgBytes), "digest": cfgDigest},
		"layers":        []map[string]any{{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layerBytes), "digest": layerDigest}},
	})
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/team/crm/manifests/1.0.0":
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write(manifest)
		case "/v2/team/crm/blobs/" + cfgDigest:
			_, _ = w.Write(cfgBytes)
		case "/v2/team/crm/blobs/" + layerDigest:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ociSrv.Close()
	imageRef := strings.TrimPrefix(ociSrv.URL, "http://") + "/team/crm:1.0.0"

	// Cloud control plane
	cloudSt := openTestStore(t)
	cloudArt := artifact.NewService(filepath.Join(t.TempDir(), "cloud-artifacts"), cloudSt)
	var mk seal.Key
	_, err = rand.Read(mk[:])
	require.NoError(t, err)

	cloudRouter := NewRouter(cloudSt, RouterOptions{
		CSRFEnabled:       true,
		Artifacts:         cloudArt,
		MasterKey:         mk,
		StoreBundlePuller: &storebundle.OCIPuller{Client: ociSrv.Client(), Scheme: "http"},
	})
	cloudSess := newSession(t, cloudSt)

	// Seed an approved team app on cloud
	pkgManifest := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: crm, version: "1.0.0", revision: 1 }
platforms: [linux/amd64]
scope: instance
provides: [crm]
params:
  type: object
  properties:
    image: { type: string, default: %q }
    port:  { type: integer, default: 8080 }
runtimes:
  compose:
    images:
      - ref: "{{ .Params.image }}"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
health:
  readiness:
    exec:
      command: ["docker", "compose", "-p", "{{ .Instance.Name }}", "ps"]
    period: 3s
    failures: 10
upgrade:
  rollback: switch
`, imageRef)
	tmpls, _ := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  crm:\n    image: {{ .Params.image }}\n",
	})
	require.NoError(t, cloudSt.PutPackage(ctx, store.PackageRecord{
		ID: "crm-1.0.0-1", Name: "crm", Version: "1.0.0", Revision: 1,
		Manifest: []byte(pkgManifest), Lock: []byte("artifacts: {}\n"), Templates: tmpls,
		Trust: "signed", SignerKeyID: "store-review", CreatedAt: time.Now(),
	}))
	require.NoError(t, cloudSt.PutStoreSubmission(ctx, store.StoreSubmission{
		ID: "sub_crm_1", PackageID: "crm-1.0.0-1", Name: "crm", Version: "1.0.0",
		Title: "客户关系系统 CRM", Category: "app", Description: "企业私有化 CRM",
		Readme: "# CRM\n离线开箱即用", Manifest: []byte(pkgManifest), Lock: []byte("artifacts: {}\n"), Templates: tmpls,
		Status: store.SubmissionStatusApproved, SubmittedBy: "ci", Source: "mcp",
		ReviewedBy: "admin", ReviewedAt: time.Now(), CreatedAt: time.Now(),
	}))

	// 1. POST /api/v1/store/offline/export on Cloud
	exportBody, _ := json.Marshal(map[string]any{
		"package_ids":    []string{"crm-1.0.0-1"},
		"arch":           "amd64",
		"include_images": true,
	})
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/store/offline/export", bytes.NewReader(exportBody)), cloudSess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	cloudRouter.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Header().Get("Content-Disposition"), ".opsx-store.tar.gz")
	require.Equal(t, "1", w.Header().Get("X-Opsx-Bundle-Packages"))
	require.Equal(t, "1", w.Header().Get("X-Opsx-Bundle-Artifacts"))
	bundleBytes := append([]byte(nil), w.Body.Bytes()...)

	// 2. Private air-gapped site: POST /api/v1/store/offline/import (multipart/form-data)
	privSt := openTestStore(t)
	privArt := artifact.NewService(filepath.Join(t.TempDir(), "priv-artifacts"), privSt)
	privRouter := NewRouter(privSt, RouterOptions{
		CSRFEnabled: true,
		Artifacts:   privArt,
		MasterKey:   mk,
	})
	privSess := newSession(t, privSt)

	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	part, err := mw.CreateFormFile("file", "opsx-store-amd64.opsx-store.tar.gz")
	require.NoError(t, err)
	_, err = part.Write(bundleBytes)
	require.NoError(t, err)
	require.NoError(t, mw.Close())

	impReq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/store/offline/import", &mp), privSess)
	impReq.Header.Set("Content-Type", mw.FormDataContentType())
	withCSRF(impReq, newCSRFToken(t))
	impW := httptest.NewRecorder()
	privRouter.ServeHTTP(impW, impReq)
	require.Equal(t, http.StatusOK, impW.Code, impW.Body.String())

	var impRes storebundle.ImportResult
	require.NoError(t, json.Unmarshal(impW.Body.Bytes(), &impRes))
	require.Equal(t, []string{"crm-1.0.0-1"}, impRes.ImportedPackages)
	require.Equal(t, 1, impRes.ImportedArtifacts)

	// 3. Verify GET /api/v1/catalog?arch=amd64 on private site shows CRM as Docker · 离线就绪!
	catReq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), privSess)
	catW := httptest.NewRecorder()
	privRouter.ServeHTTP(catW, catReq)
	require.Equal(t, http.StatusOK, catW.Code, catW.Body.String())

	var catRes struct {
		Catalog []catalogItem `json:"catalog"`
	}
	require.NoError(t, json.Unmarshal(catW.Body.Bytes(), &catRes))
	require.Len(t, catRes.Catalog, 1)
	require.Equal(t, "客户关系系统 CRM", catRes.Catalog[0].Title)
	require.Equal(t, "# CRM\n离线开箱即用", catRes.Catalog[0].Readme)
	require.Equal(t, "offline", catRes.Catalog[0].RuntimeStatus["compose"].Mode)
	require.True(t, catRes.Catalog[0].RuntimeStatus["compose"].Ready)
}
