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

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/store"
)

// pkgTarGz builds a small tar.gz archive from a file map, for exercising
// the importer's unsigned-package policy without a full valid package.
func pkgTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range names {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// adminClient builds an HTTPS client trusting the server's site CA that
// never follows redirects, so a stray 301 is observable in tests.
func adminClient(t *testing.T, srv *Server) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool(t, srv),
				MinVersion: tls.VersionTLS13,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// TestArtifactsListRouteSession checks the exact "/api/v1/artifacts"
// path is served by the session-authenticated admin list handler on the
// root mux: with a session it returns 200 JSON (NOT the 301 redirect to
// the mTLS download subtree ServeMux would otherwise issue), without a
// session 401. The download subtree keeps requiring a client certificate.
func TestArtifactsListRouteSession(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ctx := context.Background()

	content := []byte("artifact bytes for the list route test")
	meta, err := srv.Artifacts().Put(ctx, "demo.bin", bytes.NewReader(content))
	require.NoError(t, err)

	require.NoError(t, srv.store.CreateUser(ctx, store.User{
		Username:     "admin",
		PasswordHash: []byte("test-hash"),
		Role:         "admin",
		CreatedAt:    time.Now(),
	}))
	sess, err := auth.CreateSession(ctx, srv.store, "admin")
	require.NoError(t, err)
	client := adminClient(t, srv)
	url := "https://" + srv.Addr() + "/api/v1/artifacts"

	// Without a session: 401, and crucially not a 301 redirect.
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body: %s", body)

	// With a session: 200 with the JSON metadata list.
	req, err = http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	resp, err = client.Do(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	var list struct {
		Artifacts []struct {
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
			Name   string `json:"name"`
		} `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(body, &list), "body: %s", body)
	require.Len(t, list.Artifacts, 1)
	require.Equal(t, meta.SHA256, list.Artifacts[0].SHA256)
	require.EqualValues(t, len(content), list.Artifacts[0].Size)
	require.Equal(t, "demo.bin", list.Artifacts[0].Name)

	// The mTLS download subtree is unaffected: without a client
	// certificate the download endpoint still answers 401.
	req, err = http.NewRequest(http.MethodGet, url+"/"+meta.SHA256, nil)
	require.NoError(t, err)
	resp, err = client.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

// TestImporterUnsignedPolicy checks New wires the importer with
// Options.AllowUnsignedPackages: the default rejects unsigned packages,
// while enabling the option lets the unsigned path run (a scripts/
// entry is then rejected on its own merit, proving the flag took effect).
func TestImporterUnsignedPolicy(t *testing.T) {
	ctx := context.Background()
	archive := pkgTarGz(t, map[string][]byte{"package.yaml": []byte("apiVersion: opsx.suaniao.tech/v1alpha1\n")})

	srv := startTestServer(t, testOptions(t))
	require.NotNil(t, srv.Importer())
	_, err := srv.Importer().ImportPackage(ctx, archive, nil)
	require.ErrorIs(t, err, pkgimport.ErrUnsignedRejected)

	o := testOptions(t)
	o.AllowUnsignedPackages = true
	relaxed := startTestServer(t, o)
	scriptsArchive := pkgTarGz(t, map[string][]byte{
		"package.yaml":        []byte("apiVersion: opsx.suaniao.tech/v1alpha1\n"),
		"scripts/postinst.sh": []byte("#!/bin/sh\n"),
	})
	_, err = relaxed.Importer().ImportPackage(ctx, scriptsArchive, nil)
	require.ErrorIs(t, err, pkgimport.ErrUnsignedScripts)
}
