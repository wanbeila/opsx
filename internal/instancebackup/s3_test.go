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

package instancebackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestS3PutAndGet(t *testing.T) {
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			body, ok := objects[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(body)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	c := NewS3(srv.URL, "key", "secret")
	require.NoError(t, c.Put(context.Background(), "bucket/obj", []byte("hello")))
	got, err := c.Get(context.Background(), "bucket/obj")
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), got)
}

func TestRunUploadsToS3(t *testing.T) {
	objects := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPut {
			objects[r.URL.Path] = append([]byte(nil), body...)
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write(objects[r.URL.Path])
		}
	}))
	t.Cleanup(srv.Close)
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	svc := New(st, Options{
		Package: func(string) (*pkgformat.Package, error) { return pkgWithHook(), nil },
		Write: func(dest string) (string, error) {
			body := []byte("offsite")
			if err := os.WriteFile(dest, body, 0o644); err != nil {
				return "", err
			}
			sum := sha256.Sum256(body)
			return hex.EncodeToString(sum[:]), nil
		},
		S3Key:    "key",
		S3Secret: "secret",
	})
	require.NoError(t, svc.SaveSchedule(context.Background(), Schedule{
		ID: "s1", Deployment: "dep", Every: time.Hour, Keep: 1,
		Dest: Dest{Kind: "s3", Path: "bucket/obj", Endpoint: srv.URL},
	}, false))
	b, err := svc.Run(context.Background(), "s1", time.Unix(1_700_000_000, 0))
	require.NoError(t, err)
	c := NewS3(srv.URL, "key", "secret")
	got, err := c.Get(context.Background(), strings.TrimPrefix(b.Path, "/"))
	require.NoError(t, err)
	require.Equal(t, []byte("offsite"), got)
	_, statErr := os.Stat("bucket")
	require.True(t, os.IsNotExist(statErr))
}
