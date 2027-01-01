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
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/backup"
)

func backupFileDigest(t *testing.T, path string) string {
	t.Helper()
	digest, err := hashBackupFile(path)
	require.NoError(t, err)
	return digest
}

func hashBackupFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func listBackupViews(t *testing.T, h http.Handler, sessCookieReq func(*http.Request) *http.Request) []backupView {
	t.Helper()
	req := sessCookieReq(httptest.NewRequest(http.MethodGet, "/api/v1/backups", nil))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Backups []backupView `json:"backups"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body.Backups
}

func TestBackupListDuringWrite(t *testing.T) {
	h, st, dir := newBackupTestRouter(t)
	sess := newSession(t, st)
	withSess := func(req *http.Request) *http.Request { return withSession(req, sess) }
	token := newCSRFToken(t)

	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/backup", nil), sess), token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created backupView
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	priorPath := filepath.Join(dir, "backups", created.Name)
	before := backupFileDigest(t, priorPath)
	prior := listBackupViews(t, h, withSess)
	require.Len(t, prior, 1)
	priorNames := []string{prior[0].Name}

	assertPriorIntact := func(t *testing.T) {
		t.Helper()
		listed := listBackupViews(t, h, withSess)
		names := make([]string, 0, len(listed))
		for _, b := range listed {
			names = append(names, b.Name)
		}
		visibleNewArchives := 0
		seen := map[string]struct{}{priorNames[0]: {}}
		for _, name := range names {
			if _, ok := seen[name]; !ok {
				visibleNewArchives++
			}
		}
		priorDigest := backupFileDigest(t, priorPath)
		require.Equal(t, 0, visibleNewArchives)
		require.Equal(t, before, priorDigest)
	}

	content := []byte("api-missing-blob")
	sum := sha256.Sum256(content)
	sha := hex.EncodeToString(sum[:])
	_, err := st.DB().Exec("INSERT INTO artifacts(sha256, size, created_at) VALUES(?,?,0)", sha, len(content))
	require.NoError(t, err)
	req = withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/backup", nil), sess), token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assertPriorIntact(t)
	_, err = st.DB().Exec("DELETE FROM artifacts WHERE sha256 = ?", sha)
	require.NoError(t, err)

	bulk := make([]byte, 8<<20)
	_, err = rand.Read(bulk)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tsdb", "wal"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tsdb", "wal", "bulk"), bulk, 0o644))

	var sawIncomplete atomic.Bool
	var createDone atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if createDone.Load() {
				return
			}
			req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups", nil), sess)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				continue
			}
			var body struct {
				Backups []backupView `json:"backups"`
			}
			if json.Unmarshal(w.Body.Bytes(), &body) != nil {
				continue
			}
			if createDone.Load() {
				return
			}
			visibleNewArchives := 0
			for _, b := range body.Backups {
				if b.Name == created.Name {
					continue
				}
				visibleNewArchives++
				if !archiveLooksComplete(filepath.Join(dir, "backups", b.Name)) {
					sawIncomplete.Store(true)
					return
				}
			}
			priorDigest, digestErr := hashBackupFile(priorPath)
			if digestErr != nil || (visibleNewArchives > 0 && priorDigest != before) {
				sawIncomplete.Store(true)
				return
			}
		}
	}()

	done := make(chan error, 1)
	go func() {
		_, err := backup.Create(backup.BackupOptions{DataDir: dir, OutputDir: filepath.Join(dir, "backups")})
		createDone.Store(true)
		done <- err
	}()
	err = <-done
	close(stop)
	wg.Wait()
	require.NoError(t, err)
	require.False(t, sawIncomplete.Load(), "list must not show an incomplete archive or alter the prior digest")

	listed := listBackupViews(t, h, withSess)
	require.Len(t, listed, 2)
	priorDigest := backupFileDigest(t, priorPath)
	require.Equal(t, before, priorDigest)

	var newest backupView
	for _, b := range listed {
		if b.Name != created.Name {
			newest = b
		}
	}
	require.NotEmpty(t, newest.Name)
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/backups/"+newest.Name+"/download", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, int64(w.Body.Len()), newest.Size)
}

func archiveLooksComplete(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	sawManifest := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		if hdr.Name == "manifest.json" {
			sawManifest = true
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return false
		}
	}
	return sawManifest
}
