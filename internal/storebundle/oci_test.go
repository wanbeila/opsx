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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/deploy"
)

func TestParseImageRef(t *testing.T) {
	r, err := ParseImageRef("nginx:1.27-alpine")
	require.NoError(t, err)
	require.Equal(t, "registry-1.docker.io", r.Host)
	require.Equal(t, "library/nginx", r.Repo)
	require.Equal(t, "1.27-alpine", r.Reference)

	r2, err := ParseImageRef("swr.cn-north-4.myhuaweicloud.com/myorg/order-api:1.2.0")
	require.NoError(t, err)
	require.Equal(t, "swr.cn-north-4.myhuaweicloud.com", r2.Host)
	require.Equal(t, "myorg/order-api", r2.Repo)
	require.Equal(t, "1.2.0", r2.Reference)
}

func TestOCIPullerCrossArchToDockerTar(t *testing.T) {
	cfgBlob := []byte(`{"architecture":"arm64","os":"linux"}`)
	cfgSum := sha256.Sum256(cfgBlob)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	layerBlob := []byte("fake-tar-layer-bytes-arm64")
	layerSum := sha256.Sum256(layerBlob)
	layerDigest := "sha256:" + hex.EncodeToString(layerSum[:])

	arm64Manifest, _ := json.Marshal(map[string]any{
		"mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config":    map[string]any{"digest": cfgDigest, "size": len(cfgBlob)},
		"layers":    []map[string]any{{"digest": layerDigest, "size": len(layerBlob)}},
	})
	arm64ManifestSum := sha256.Sum256(arm64Manifest)
	arm64ManifestDigest := "sha256:" + hex.EncodeToString(arm64ManifestSum[:])

	indexManifest, _ := json.Marshal(map[string]any{
		"manifests": []map[string]any{
			{"digest": "sha256:0000", "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"digest": arm64ManifestDigest, "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
		},
	})

	var tokenSrv *httptest.Server
	tokenSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "swr-user" || p != "swr-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"token":"valid-tok"}`))
	}))
	defer tokenSrv.Close()

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer valid-tok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+tokenSrv.URL+`",service="swr"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/team/app/manifests/1.0.0":
			_, _ = w.Write(indexManifest)
		case "/v2/team/app/manifests/" + arm64ManifestDigest:
			_, _ = w.Write(arm64Manifest)
		case "/v2/team/app/blobs/" + cfgDigest:
			_, _ = w.Write(cfgBlob)
		case "/v2/team/app/blobs/" + layerDigest:
			_, _ = w.Write(layerBlob)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer regSrv.Close()

	host := strings.TrimPrefix(regSrv.URL, "http://")
	imageRef := host + "/team/app:1.0.0"

	puller := &OCIPuller{Client: regSrv.Client(), Scheme: "http"}
	dest := filepath.Join(t.TempDir(), "app-arm64.tar")
	shaHex, size, err := puller.PullToDockerTar(context.Background(), imageRef, "arm64", []deploy.RegistryCredential{
		{Server: host, Prefix: host + "/team", Username: "swr-user", Password: "swr-secret"},
	}, dest)
	require.NoError(t, err)
	require.Len(t, shaHex, 64)
	require.Greater(t, size, int64(0))

	// Inspect the generated docker load tarball.
	f, err := os.Open(dest)
	require.NoError(t, err)
	defer f.Close()
	tr := tar.NewReader(f)
	entries := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		b, err := io.ReadAll(tr)
		require.NoError(t, err)
		entries[hdr.Name] = b
	}
	require.Contains(t, entries, "manifest.json")
	require.Contains(t, string(entries["manifest.json"]), imageRef)
	require.Contains(t, entries, trimDigestPrefix(cfgDigest)+".json")
	require.Equal(t, layerBlob, entries[trimDigestPrefix(layerDigest)+"/layer.tar"])
}
