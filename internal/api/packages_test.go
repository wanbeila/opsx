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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newPkgTestEnv builds a fresh store plus artifact service and importer
// for the package API tests.
func newPkgTestEnv(t *testing.T, allowUnsigned bool) (*store.Store, *artifact.Service, *pkgimport.Importer) {
	t.Helper()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	return st, arts, pkgimport.NewImporter(st, arts, allowUnsigned)
}

// pkgManifest returns a structurally valid package.yaml (same shape as
// the pkgimport test reference): one static runtime, readiness health
// and a defaulted param usable by templates.
func pkgManifest(name, version string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
  version: %s
  revision: 1
platforms:
  - linux/amd64
runtimes:
  static:
    command: ["bin/app"]
health:
  readiness:
    type: tcp
    port: 8080
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`, name, version))
}

// buildPkgArchive writes files into a .opsx tar.gz archive, sorted by
// name for determinism.
func buildPkgArchive(t *testing.T, files map[string][]byte) []byte {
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

// pkgSumHex returns the lowercase hex SHA-256 of b.
func pkgSumHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// seedSignedPackage stores an artifact, builds a minimal package whose
// lock references it, signs the archive with a fresh trusted key and
// returns the archive, signature and package id.
func seedSignedPackage(t *testing.T, st *store.Store, arts *artifact.Service, name, version string) (archive, sig []byte, id string) {
	t.Helper()
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, st.AddTrustedKey(ctx, "test-publisher", pub))

	content := []byte("artifact bytes for " + name)
	meta, err := arts.Put(ctx, name+".bin", bytes.NewReader(content))
	require.NoError(t, err)

	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		name + ".bin": {SHA256: meta.SHA256, Size: meta.Size, Arch: "amd64"},
	}})
	require.NoError(t, err)

	archive = buildPkgArchive(t, map[string][]byte{
		"package.yaml":            pkgManifest(name, version),
		"artifacts.lock":          lockBytes,
		"templates/app.conf.tmpl": []byte("log_level={{ .Params.log_level }}\nversion={{ .Version }}\n"),
	})
	sig, err = pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	return archive, sig, fmt.Sprintf("%s-%s-1", name, version)
}

// importPkgRequest builds an authenticated, CSRF-protected multipart
// import request. A nil sig omits the signature part.
func importPkgRequest(t *testing.T, sess *auth.Session, archive, sig []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("archive", "pkg.opsx")
	require.NoError(t, err)
	_, err = fw.Write(archive)
	require.NoError(t, err)
	if sig != nil {
		sw, err := mw.CreateFormFile("sig", "pkg.opsx.sig")
		require.NoError(t, err)
		_, err = sw.Write(sig)
		require.NoError(t, err)
	}
	require.NoError(t, mw.Close())

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/import", &buf), sess)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	withCSRF(req, newCSRFToken(t))
	return req
}

// postPkgJSON sends an authenticated, CSRF-protected JSON POST.
func postPkgJSON(t *testing.T, h http.Handler, sess *auth.Session, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	blob, err := json.Marshal(body)
	require.NoError(t, err)
	req := withSession(httptest.NewRequest(http.MethodPost, path, bytes.NewReader(blob)), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// getPkg sends an authenticated GET.
func getPkg(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodGet, path, nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// pubKeyPEM encodes an ed25519 public key as PKIX PEM.
func pubKeyPEM(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestPackageAPIListGet(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)

	// Empty list before any import.
	w := getPkg(t, h, sess, "/api/v1/packages")
	require.Equal(t, http.StatusOK, w.Code)
	var empty struct {
		Packages []packageSummaryView `json:"packages"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &empty))
	require.Empty(t, empty.Packages)

	// Seed one signed package through the importer directly.
	archive, sig, id := seedSignedPackage(t, st, arts, "demo", "1.0.0")
	_, err := im.ImportPackage(context.Background(), archive, sig)
	require.NoError(t, err)

	w = getPkg(t, h, sess, "/api/v1/packages")
	require.Equal(t, http.StatusOK, w.Code)
	var list struct {
		Packages []packageSummaryView `json:"packages"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Packages, 1)
	require.Equal(t, id, list.Packages[0].ID)
	require.Equal(t, "demo", list.Packages[0].Name)
	require.Equal(t, "1.0.0", list.Packages[0].Version)
	require.Equal(t, "signed", list.Packages[0].Trust)
	require.NotEmpty(t, list.Packages[0].SignerKeyID)

	// Detail returns the original manifest and lock YAML text.
	w = getPkg(t, h, sess, "/api/v1/packages/"+id)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var detail struct {
		Package  packageSummaryView `json:"package"`
		Manifest string             `json:"manifest"`
		Lock     string             `json:"lock"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	require.Equal(t, id, detail.Package.ID)
	require.Contains(t, detail.Manifest, "apiVersion: opsx.suaniao.tech/v1alpha1")
	require.Contains(t, detail.Manifest, "name: demo")
	require.Contains(t, detail.Lock, "sha256:")

	// Unknown ids yield 404.
	w = getPkg(t, h, sess, "/api/v1/packages/no-such-package")
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestPackageAPIImport(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)

	archive, sig, id := seedSignedPackage(t, st, arts, "demo", "1.0.0")

	// Signed multipart import succeeds and returns the stored package.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, archive, sig))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var imported struct {
		Package packageSummaryView `json:"package"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
	require.Equal(t, id, imported.Package.ID)
	require.Equal(t, "signed", imported.Package.Trust)

	// The package is now listed.
	w = getPkg(t, h, sess, "/api/v1/packages")
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), id)

	// Unsigned import is rejected by default (400 with the reason).
	w = httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, archive, nil))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "unsigned")

	// A signature from an untrusted key is rejected.
	_, untrustedPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	untrustedSig, err := pkgsign.Sign(archive, untrustedPriv)
	require.NoError(t, err)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, archive, untrustedSig))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "not trusted")

	// A tampered archive fails signature verification.
	tampered := append([]byte(nil), archive...)
	tampered[len(tampered)-1] ^= 0xff
	w = httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, tampered, sig))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Missing archive field is a 400.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	sw, err := mw.CreateFormFile("sig", "pkg.opsx.sig")
	require.NoError(t, err)
	_, err = sw.Write(sig)
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/import", &buf), sess)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "archive")

	// The import was audited as package.import with success.
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	var found bool
	for _, e := range entries {
		if e.Action == "package.import" && e.Result == "success" {
			found = true
			require.Equal(t, "admin", e.Actor)
		}
	}
	require.True(t, found, "package.import audit entry missing: %+v", entries)

	// Without an importer configured the endpoint reports 501.
	bare := NewRouter(st, RouterOptions{CSRFEnabled: true})
	w = httptest.NewRecorder()
	bare.ServeHTTP(w, importPkgRequest(t, sess, archive, sig))
	require.Equal(t, http.StatusNotImplemented, w.Code)
}

func TestPackageAPIImportUnsignedAllowed(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, true)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)

	// Unsigned package without scripts imports when allowed.
	archive, _, _ := seedSignedPackage(t, st, arts, "demo", "1.0.0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, archive, nil))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), `"trust":"unsigned"`)

	// Unsigned packages with scripts are rejected regardless.
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}})
	require.NoError(t, err)
	withScripts := buildPkgArchive(t, map[string][]byte{
		"package.yaml":        pkgManifest("scripts-demo", "1.0.0"),
		"artifacts.lock":      lockBytes,
		"scripts/postinst.sh": []byte("#!/bin/sh\necho hi\n"),
	})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, withScripts, nil))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "scripts")
}

func TestTrustedKeysAPI(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyID := pkgsign.KeyID(pub)
	pemStr := pubKeyPEM(t, pub)

	// Add: 201 with the derived key id.
	w := postPkgJSON(t, h, sess, "/api/v1/trusted-keys", map[string]string{
		"name": "publisher", "pubkey_pem": pemStr,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var added struct {
		Key struct {
			KeyID string `json:"key_id"`
			Name  string `json:"name"`
		} `json:"key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &added))
	require.Equal(t, keyID, added.Key.KeyID)
	require.Equal(t, "publisher", added.Key.Name)

	// List shows the key with its base64 public key.
	w = getPkg(t, h, sess, "/api/v1/trusted-keys")
	require.Equal(t, http.StatusOK, w.Code)
	var list struct {
		Keys []trustedKeyView `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Keys, 1)
	require.Equal(t, keyID, list.Keys[0].KeyID)
	require.Equal(t, "publisher", list.Keys[0].Name)
	require.Equal(t, base64.StdEncoding.EncodeToString(pub), list.Keys[0].PubKey)

	// Adding the same key again is a 409.
	w = postPkgJSON(t, h, sess, "/api/v1/trusted-keys", map[string]string{
		"name": "again", "pubkey_pem": pemStr,
	})
	require.Equal(t, http.StatusConflict, w.Code)

	// Invalid input: empty name, bad PEM, non-ed25519 key.
	w = postPkgJSON(t, h, sess, "/api/v1/trusted-keys", map[string]string{
		"name": "", "pubkey_pem": pemStr,
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = postPkgJSON(t, h, sess, "/api/v1/trusted-keys", map[string]string{
		"name": "bad", "pubkey_pem": "not a pem",
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))
	w = postPkgJSON(t, h, sess, "/api/v1/trusted-keys", map[string]string{
		"name": "ecdsa", "pubkey_pem": ecPEM,
	})
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "ed25519")

	// Remove: 204, then 404 on repeat; the list is empty afterwards.
	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/trusted-keys/"+keyID, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)

	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/trusted-keys/"+keyID, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	w = getPkg(t, h, sess, "/api/v1/trusted-keys")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Empty(t, list.Keys)

	// Both mutations were audited.
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	actions := make(map[string]bool)
	for _, e := range entries {
		actions[e.Action] = true
	}
	require.True(t, actions["trustedkey.add"], "trustedkey.add audit entry missing")
	require.True(t, actions["trustedkey.remove"], "trustedkey.remove audit entry missing")
}

func TestArtifactsAPIList(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)

	// Empty list.
	w := getPkg(t, h, sess, "/api/v1/artifacts")
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Header().Get("Content-Type"), "application/json")
	var list struct {
		Artifacts []artifactView `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Empty(t, list.Artifacts)

	// After a Put the metadata shows up.
	content := []byte("artifact content")
	meta, err := arts.Put(context.Background(), "demo.bin", bytes.NewReader(content))
	require.NoError(t, err)
	w = getPkg(t, h, sess, "/api/v1/artifacts")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Artifacts, 1)
	require.Equal(t, meta.SHA256, list.Artifacts[0].SHA256)
	require.Equal(t, pkgSumHex(content), list.Artifacts[0].SHA256)
	require.EqualValues(t, len(content), list.Artifacts[0].Size)
	require.Equal(t, "demo.bin", list.Artifacts[0].Name)

	// Without an artifact service configured the endpoint reports 501.
	bare := NewRouter(st, RouterOptions{})
	w = getPkg(t, bare, sess, "/api/v1/artifacts")
	require.Equal(t, http.StatusNotImplemented, w.Code)

	// The exact path must not redirect to the download subtree: the chi
	// router answers it directly (the root-mux override is covered by
	// the server-level test).
	require.NotEqual(t, http.StatusMovedPermanently, w.Code)
	require.False(t, strings.HasPrefix(w.Header().Get("Location"), "/api/v1/artifacts/"))
}
