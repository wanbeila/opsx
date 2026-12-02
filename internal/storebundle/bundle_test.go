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

package storebundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func openTestEnv(t *testing.T) (*store.Store, *artifact.Service, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	art := artifact.NewService(filepath.Join(dir, "artifacts"), st)
	return st, art, dir
}

func startMockOCI(t *testing.T, repo, tag string) (*httptest.Server, string) {
	t.Helper()
	cfgBytes := []byte(`{"architecture":"arm64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("billing-service-binary\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "app/server", Mode: 0o755, Size: int64(len(payload))}))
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
		"config": map[string]any{
			"mediaType": "application/vnd.docker.container.image.v1+json",
			"size":      len(cfgBytes),
			"digest":    cfgDigest,
		},
		"layers": []map[string]any{
			{
				"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
				"size":      len(layerBytes),
				"digest":    layerDigest,
			},
		},
	})
	manifestSum := sha256.Sum256(manifest)
	manifestDigest := "sha256:" + hex.EncodeToString(manifestSum[:])

	index, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []map[string]any{
			{
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"size":      len(manifest),
				"digest":    manifestDigest,
				"platform":  map[string]any{"os": "linux", "architecture": "arm64"},
			},
			{
				"mediaType": "application/vnd.docker.distribution.manifest.v2+json",
				"size":      len(manifest),
				"digest":    manifestDigest,
				"platform":  map[string]any{"os": "linux", "architecture": "amd64"},
			},
		},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/" + repo + "/manifests/" + tag:
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write(index)
		case "/v2/" + repo + "/manifests/" + manifestDigest:
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write(manifest)
		case "/v2/" + repo + "/blobs/" + cfgDigest:
			_, _ = w.Write(cfgBytes)
		case "/v2/" + repo + "/blobs/" + layerDigest:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	return srv, fmt.Sprintf("%s/%s:%s", host, repo, tag)
}

func TestCloudExportToAirGappedPrivateImportRoundTrip(t *testing.T) {
	ctx := context.Background()
	cloudStore, cloudArt, _ := openTestEnv(t)
	privateStore, privateArt, privateDir := openTestEnv(t)

	srv, imageRef := startMockOCI(t, "team/billing", "2.1.0")

	manifest := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: billing
  version: "2.1.0"
  revision: 1
platforms:
  - linux/amd64
  - linux/arm64
scope: instance
provides:
  - billing
params:
  type: object
  properties:
    image:
      type: string
      default: %q
    host_port:
      type: integer
      default: 8080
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

	templatesJSON, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  app:\n    image: {{ .Params.image }}\n    ports:\n      - \"{{ .Params.host_port }}:8080\"\n",
	})
	require.NoError(t, err)

	pkgID := "billing-2.1.0-1"
	require.NoError(t, cloudStore.PutPackage(ctx, store.PackageRecord{
		ID:          pkgID,
		Name:        "billing",
		Version:     "2.1.0",
		Revision:    1,
		Manifest:    []byte(manifest),
		Lock:        []byte("artifacts: {}\n"),
		Templates:   templatesJSON,
		Trust:       "signed",
		SignerKeyID: "store-review",
		CreatedAt:   time.Now(),
	}))
	require.NoError(t, cloudStore.PutStoreSubmission(ctx, store.StoreSubmission{
		ID:          "sub_billing_001",
		PackageID:   pkgID,
		Name:        "billing",
		Version:     "2.1.0",
		Title:       "计费服务",
		Category:    "app",
		Description: "团队内部计费中心",
		Readme:      "# 计费服务\n支持私有化纯离线部署。",
		Manifest:    []byte(manifest),
		Lock:        []byte("artifacts: {}\n"),
		Templates:   templatesJSON,
		Status:      store.SubmissionStatusApproved,
		SubmittedBy: "mcp-ci",
		Source:      "mcp",
		ReviewedBy:  "admin",
		ReviewedAt:  time.Now(),
		CreatedAt:   time.Now(),
	}))

	// 1. Export on Cloud with IncludeImages = true for arm64
	var bundleBuf bytes.Buffer
	meta, err := ExportToWriter(ctx, ExportOptions{
		Store:         cloudStore,
		Artifacts:     cloudArt,
		Puller:        &OCIPuller{Client: srv.Client(), Scheme: "http"},
		PackageIDs:    []string{pkgID},
		Arch:          "arm64",
		IncludeImages: true,
		ExportedBy:    "admin",
		OpsxVersion:   "0.1.0-test",
	}, &bundleBuf)
	require.NoError(t, err)
	require.Equal(t, "arm64", meta.Arch)
	require.Len(t, meta.Packages, 1)
	require.Equal(t, "计费服务", meta.Packages[0].Title)
	require.Len(t, meta.Artifacts, 1)

	rawBundle := bundleBuf.Bytes()

	// 2. Tamper detection: corrupting one byte in bundle-meta.json inside archive must fail checksum check.
	tampered := tamperArchiveFile(t, rawBundle, "bundle-meta.json")
	_, err = ImportFromReader(ctx, privateStore, privateArt, bytes.NewReader(tampered), "site-admin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "完整性校验失败")

	// 3. Clean import into air-gapped private opsx site.
	res, err := ImportFromReader(ctx, privateStore, privateArt, bytes.NewReader(rawBundle), "site-admin")
	require.NoError(t, err)
	require.Equal(t, []string{pkgID}, res.ImportedPackages)
	require.Equal(t, 1, res.ImportedArtifacts)
	require.Equal(t, 0, res.SkippedArtifacts)

	// 4. Re-import is idempotent and deduplicates artifacts.
	res2, err := ImportFromReader(ctx, privateStore, privateArt, bytes.NewReader(rawBundle), "site-admin")
	require.NoError(t, err)
	require.Equal(t, 0, res2.ImportedArtifacts)
	require.Equal(t, 1, res2.SkippedArtifacts)

	// 5. Verify imported package deploys 100% offline (AllowOnlinePull: false) with artifact.fetch + docker.load!
	rec, err := privateStore.GetPackage(ctx, pkgID)
	require.NoError(t, err)
	parsedPkg, err := pkgformat.ParsePackage(rec.Manifest)
	require.NoError(t, err)
	parsedLock, err := pkgformat.ParseLock(rec.Lock)
	require.NoError(t, err)
	var tmpls map[string]string
	require.NoError(t, json.Unmarshal(rec.Templates, &tmpls))

	steps, _, err := deploy.BuildComposeSteps(parsedPkg, parsedLock, tmpls, deploy.BuildOptions{
		Instance:        "billing-prod",
		Arch:            "arm64",
		AllowOnlinePull: false,
	})
	require.NoError(t, err)
	var actions []string
	for _, s := range steps {
		actions = append(actions, s.Module)
	}
	require.Contains(t, actions, "artifact.fetch")
	require.Contains(t, actions, "docker.load")
	require.NotContains(t, actions, "docker.pull")

	// 6. Verify approved metadata carried over to private store.
	subs, err := privateStore.ListStoreSubmissions(ctx, store.SubmissionStatusApproved)
	require.NoError(t, err)
	require.Len(t, subs, 1)
	require.Equal(t, "计费服务", subs[0].Title)
	require.Equal(t, "offline_import", subs[0].Source)

	// 7. Verify ImportPreloadDir imports once and skips on restart.
	preloadStore, preloadArt, _ := openTestEnv(t)
	preloadDir := filepath.Join(privateDir, "preload")
	require.NoError(t, os.MkdirAll(preloadDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(preloadDir, "billing-arm64.opsx-store.tar.gz"), rawBundle, 0o644))

	n1, err := ImportPreloadDir(ctx, preloadStore, preloadArt, preloadDir, nil)
	require.NoError(t, err)
	require.Equal(t, 1, n1)
	_, err = preloadStore.GetPackage(ctx, pkgID)
	require.NoError(t, err)

	n2, err := ImportPreloadDir(ctx, preloadStore, preloadArt, preloadDir, nil)
	require.NoError(t, err)
	require.Equal(t, 0, n2)
}

func TestExportWithOpsxBinariesAndUploadRejection(t *testing.T) {
	ctx := context.Background()
	st, art, dir := openTestEnv(t)

	binDir := filepath.Join(dir, "bin")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "opsx-linux-amd64"), []byte("#!/bin/sh\necho opsx\n"), 0o755))

	manifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: demo
  version: "1.0.0"
  revision: 1
platforms:
  - linux/amd64
scope: instance
runtimes:
  compose:
    images:
      - ref: "example.com/demo:1.0.0"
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
`
	tmpls, _ := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  demo:\n    image: example.com/demo:1.0.0\n",
	})
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: "demo-1.0.0-1", Name: "demo", Version: "1.0.0", Revision: 1,
		Manifest: []byte(manifest), Lock: []byte("artifacts: {}\n"), Templates: tmpls,
		Trust: "signed", CreatedAt: time.Now(),
	}))

	var out bytes.Buffer
	_, err := ExportToWriter(ctx, ExportOptions{
		Store:               st,
		Artifacts:           art,
		PackageIDs:          []string{"demo-1.0.0-1"},
		Arch:                "amd64",
		IncludeImages:       false,
		IncludeOpsxBinaries: true,
		BinDir:              binDir,
	}, &out)
	require.NoError(t, err)

	entries := listTarGzEntries(t, out.Bytes())
	require.Contains(t, entries, "opsx-offline-amd64/opsx")
	require.Contains(t, entries, "opsx-offline-amd64/install-offline.sh")
	require.Contains(t, entries, "opsx-offline-amd64/README-OFFLINE.txt")
	require.Contains(t, entries, "opsx-offline-amd64/preload/store-amd64.opsx-store.tar.gz")

	// Uploading the outer installer archive to ImportFromReader should give a clear hint.
	_, err = ImportFromReader(ctx, st, art, bytes.NewReader(out.Bytes()), "admin")
	require.Error(t, err)
	require.Contains(t, err.Error(), "preload/")
}

func listTarGzEntries(t *testing.T, raw []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	defer gz.Close()
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		names = append(names, h.Name)
	}
	return names
}

func tamperArchiveFile(t *testing.T, raw []byte, target string) []byte {
	t.Helper()
	gzIn, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	defer gzIn.Close()
	tr := tar.NewReader(gzIn)

	var out bytes.Buffer
	gzOut := gzip.NewWriter(&out)
	tw := tar.NewWriter(gzOut)

	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		if h.Name == target && len(data) > 0 {
			data = append(data, ' ')
			h.Size = int64(len(data))
		}
		require.NoError(t, tw.WriteHeader(h))
		_, err = tw.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gzOut.Close())
	return out.Bytes()
}
