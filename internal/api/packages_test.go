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
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/suaniao-tech/opsx/internal/server/builtin"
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

// deletePkg sends an authenticated, CSRF-protected DELETE.
func deletePkg(t *testing.T, h http.Handler, sess *auth.Session, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodDelete, path, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// multipartPkgRequest builds an authenticated, CSRF-protected multipart
// request. parts are written in order; a nil body omits that part's bytes.
func multipartPkgRequest(t *testing.T, sess *auth.Session, method, path string, parts []pkgFormPart) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, part := range parts {
		if part.field == "name" && part.filename == "" {
			require.NoError(t, mw.WriteField(part.field, string(part.body)))
			continue
		}
		fw, err := mw.CreateFormFile(part.field, part.filename)
		require.NoError(t, err)
		_, err = fw.Write(part.body)
		require.NoError(t, err)
	}
	require.NoError(t, mw.Close())
	req := withSession(httptest.NewRequest(method, path, &buf), sess)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	withCSRF(req, newCSRFToken(t))
	return req
}

// pkgFormPart is one multipart field for the package API tests.
type pkgFormPart struct {
	field    string
	filename string
	body     []byte
}

// bundleManifestYAML is a kind: Bundle product manifest whose single
// component requires pkg@version.
func bundleManifestYAML(bundleName, bundleVersion, pkg, version string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: %s
  version: %q
components:
  %s:
    package: %s
    version: %q
stages:
  - name: all
    components: [%s]
topologies:
  single:
    nodes: 1
    place:
      %s:
        count: 1
`, bundleName, bundleVersion, pkg, pkg, version, pkg, pkg))
}

// signedOfflineBundle builds a signed offline bundle tar containing one
// package and its artifact. When tamper is set the artifact bytes no
// longer match SHA256SUMS.
func signedOfflineBundle(t *testing.T, st *store.Store, tamper bool) (tarBytes []byte, pkgID string) {
	t.Helper()
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, st.AddTrustedKey(ctx, "bundle-publisher", pub))

	const name, version = "alpha", "1.0.0"
	content := []byte("bundle artifact bytes")
	sha := pkgSumHex(content)
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"alpha.bin": {SHA256: sha, Size: int64(len(content)), Arch: "amd64"},
	}})
	require.NoError(t, err)
	archive := buildPkgArchive(t, map[string][]byte{
		"package.yaml":            pkgManifest(name, version),
		"artifacts.lock":          lockBytes,
		"templates/app.conf.tmpl": []byte("log_level={{ .Params.log_level }}\nversion={{ .Version }}\n"),
	})
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)

	artifactBody := append([]byte(nil), content...)
	if tamper {
		artifactBody[0] ^= 0xff
	}
	files := map[string][]byte{
		"bundle.yaml":             bundleManifestYAML("demo-product", "2026.11", name, version),
		"packages/alpha.opsx":     archive,
		"packages/alpha.opsx.sig": sig,
		"artifacts/" + sha:        content,
	}
	var sums strings.Builder
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&sums, "%s  %s\n", pkgSumHex(files[n]), n)
	}
	sumsSig, err := pkgsign.Sign([]byte(sums.String()), priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = []byte(sums.String())
	files["SHA256SUMS.sig"] = sumsSig
	files["artifacts/"+sha] = artifactBody

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tarNames := make([]string, 0, len(files))
	for n := range files {
		tarNames = append(tarNames, n)
	}
	sort.Strings(tarNames)
	for _, n := range tarNames {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[n])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes(), name + "-" + version + "-1"
}

func TestPackageDetailIncludesTemplatesAndUsage(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)
	ctx := context.Background()

	archive, sig, id := seedSignedPackage(t, st, arts, "demo", "1.0.0")
	_, err := im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)

	now := time.Now()
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "dep-demo", Name: "app-web", PackageID: id, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Values: `{}`, Bind: `{}`,
		Rollout: `{"batch":1,"max_failures":0}`, Replicas: 1,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateExternalService(ctx, store.ExternalServiceRecord{
		Name: "customer-app", Provides: "demo", Version: "1.0.0",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateAdoption(ctx, store.AdoptionPlan{
		ExternalName: "customer-app", PackageID: id, Runtime: "systemd",
		NodeIDs: []string{"n1"}, State: "draft", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.PutProductBundle(ctx, store.ProductBundleRecord{
		Name: "suite", Version: "1.0.0",
		Manifest:  string(bundleManifestYAML("suite", "1.0.0", "demo", "1.0.0")),
		CreatedAt: now,
	}))

	w := getPkg(t, h, sess, "/api/v1/packages/"+id)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var detail struct {
		Package   packageSummaryView `json:"package"`
		Manifest  string             `json:"manifest"`
		Lock      string             `json:"lock"`
		Templates map[string]string  `json:"templates"`
		UsedBy    struct {
			Deployments []string `json:"deployments"`
			Adoptions   []string `json:"adoptions"`
			Bundles     []string `json:"bundles"`
		} `json:"used_by"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &detail))
	require.Equal(t, id, detail.Package.ID)
	require.Equal(t, map[string]string{
		"templates/app.conf.tmpl": "log_level={{ .Params.log_level }}\nversion={{ .Version }}\n",
	}, detail.Templates)
	require.Equal(t, []string{"app-web"}, detail.UsedBy.Deployments)
	require.Equal(t, []string{"customer-app"}, detail.UsedBy.Adoptions)
	require.Equal(t, []string{"suite@1.0.0"}, detail.UsedBy.Bundles)

	// A package stored with no templates still returns an empty map and
	// empty usage lists, never JSON null.
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: "bare-1.0.0-1", Name: "bare", Version: "1.0.0", Revision: 1,
		Manifest: []byte("kind: Package\n"), Lock: []byte("artifacts: {}\n"),
		Trust: "unsigned", CreatedAt: now,
	}))
	w = getPkg(t, h, sess, "/api/v1/packages/bare-1.0.0-1")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), `"templates":{}`)
	require.Contains(t, w.Body.String(), `"deployments":[]`)
	require.Contains(t, w.Body.String(), `"adoptions":[]`)
	require.Contains(t, w.Body.String(), `"bundles":[]`)
}

func TestDeletePackageAndOverwriteConflict(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)
	ctx := context.Background()
	now := time.Now()

	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: "builtin-pkg-1.0.0-1", Name: "builtin-pkg", Version: "1.0.0", Revision: 1,
		Manifest: pkgManifest("builtin-pkg", "1.0.0"), Lock: []byte("artifacts: {}\n"),
		Trust: "builtin", CreatedAt: now,
	}))
	w := deletePkg(t, h, sess, "/api/v1/packages/builtin-pkg-1.0.0-1")
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "builtin")
	_, err := st.GetPackage(ctx, "builtin-pkg-1.0.0-1")
	require.NoError(t, err)

	archive, sig, id := seedSignedPackage(t, st, arts, "demo", "1.0.0")
	_, err = im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "dep-demo", Name: "app-web", PackageID: id, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`, Values: `{}`, Bind: `{}`,
		Rollout: `{"batch":1,"max_failures":0}`, Replicas: 1,
		CreatedAt: now, UpdatedAt: now,
	}))

	w = deletePkg(t, h, sess, "/api/v1/packages/"+id)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "app-web")
	_, err = st.GetPackage(ctx, id)
	require.NoError(t, err)

	w = httptest.NewRecorder()
	h.ServeHTTP(w, importPkgRequest(t, sess, archive, sig))
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "app-web")

	freeArchive, freeSig, freeID := seedSignedPackage(t, st, arts, "free", "1.0.0")
	_, err = im.ImportPackage(ctx, freeArchive, freeSig)
	require.NoError(t, err)
	w = deletePkg(t, h, sess, "/api/v1/packages/"+freeID)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getPkg(t, h, sess, "/api/v1/packages")
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), freeID)
	_, err = st.GetPackage(ctx, freeID)
	require.ErrorIs(t, err, store.ErrNotFound)

	w = deletePkg(t, h, sess, "/api/v1/packages/missing-package")
	require.Equal(t, http.StatusNotFound, w.Code)

	entries, err := audit.List(ctx, st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	var deleted bool
	for _, e := range entries {
		if e.Action == "package.delete" && e.Result == "success" && e.TargetID == freeID {
			deleted = true
		}
	}
	require.True(t, deleted, "package.delete audit entry missing: %+v", entries)
}

func TestUploadAndDeleteArtifactStreaming(t *testing.T) {
	st := openTestStore(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	arts := artifact.NewService(dir, st)
	im := pkgimport.NewImporter(st, arts, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)
	ctx := context.Background()

	content := []byte("artifact-bytes")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/artifacts", []pkgFormPart{
		{field: "name", body: []byte("from-field.bin")},
		{field: "file", filename: "from-part.bin", body: content},
	}))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var uploaded struct {
		Artifact     artifactView `json:"artifact"`
		Deduplicated bool         `json:"deduplicated"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &uploaded))
	require.False(t, uploaded.Deduplicated)
	require.Equal(t, "from-field.bin", uploaded.Artifact.Name)
	require.Equal(t, pkgSumHex(content), uploaded.Artifact.SHA256)
	require.EqualValues(t, len(content), uploaded.Artifact.Size)
	_, err := os.Stat(filepath.Join(dir, uploaded.Artifact.SHA256))
	require.NoError(t, err)

	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/artifacts", []pkgFormPart{
		{field: "name", body: []byte("renamed.bin")},
		{field: "file", filename: "renamed.bin", body: content},
	}))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &uploaded))
	require.True(t, uploaded.Deduplicated)
	require.Equal(t, "from-field.bin", uploaded.Artifact.Name)
	require.Equal(t, pkgSumHex(content), uploaded.Artifact.SHA256)

	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/artifacts", []pkgFormPart{
		{field: "file", filename: "empty.bin", body: nil},
	}))
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "empty")

	prevLimit := maxLargeUploadBytes
	maxLargeUploadBytes = 8
	t.Cleanup(func() { maxLargeUploadBytes = prevLimit })
	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/artifacts", []pkgFormPart{
		{field: "file", filename: "too-big.bin", body: bytes.Repeat([]byte("x"), 9)},
	}))
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code, "body: %s", w.Body.String())
	maxLargeUploadBytes = prevLimit

	archive, sig, pkgID := seedSignedPackage(t, st, arts, "demo", "1.0.0")
	_, err = im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)
	refSHA := pkgSumHex([]byte("artifact bytes for demo"))
	w = deletePkg(t, h, sess, "/api/v1/artifacts/"+refSHA)
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), pkgID)
	_, err = os.Stat(filepath.Join(dir, refSHA))
	require.NoError(t, err)

	w = deletePkg(t, h, sess, "/api/v1/artifacts/not-a-sha")
	require.Equal(t, http.StatusNotFound, w.Code)
	w = deletePkg(t, h, sess, "/api/v1/artifacts/"+strings.Repeat("a", 64))
	require.Equal(t, http.StatusNotFound, w.Code)

	orphan := []byte("orphan-artifact")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/artifacts", []pkgFormPart{
		{field: "file", filename: "orphan.bin", body: orphan},
	}))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &uploaded))
	require.False(t, uploaded.Deduplicated)
	require.Equal(t, "orphan.bin", uploaded.Artifact.Name)
	orphanSHA := uploaded.Artifact.SHA256
	_, err = os.Stat(filepath.Join(dir, orphanSHA))
	require.NoError(t, err)

	w = deletePkg(t, h, sess, "/api/v1/artifacts/"+orphanSHA)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	_, err = os.Stat(filepath.Join(dir, orphanSHA))
	require.True(t, os.IsNotExist(err))
	w = getPkg(t, h, sess, "/api/v1/artifacts")
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), orphanSHA)

	entries, err := audit.List(ctx, st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	var uploadedAudit, deletedAudit bool
	for _, e := range entries {
		if e.Action == "artifact.upload" && e.Result == "success" {
			uploadedAudit = true
		}
		if e.Action == "artifact.delete" && e.Result == "success" && e.TargetID == orphanSHA {
			deletedAudit = true
		}
	}
	require.True(t, uploadedAudit, "artifact.upload audit entry missing: %+v", entries)
	require.True(t, deletedAudit, "artifact.delete audit entry missing: %+v", entries)
}

func TestImportBundleHTTP(t *testing.T) {
	st, arts, im := newPkgTestEnv(t, false)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, Artifacts: arts})
	sess := newSession(t, st)
	ctx := context.Background()

	good, pkgID := signedOfflineBundle(t, st, false)
	prevLimit := maxLargeUploadBytes
	maxLargeUploadBytes = 32
	t.Cleanup(func() { maxLargeUploadBytes = prevLimit })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/bundles/import", []pkgFormPart{
		{field: "bundle", filename: "bundle.tar", body: good},
	}))
	require.Equal(t, http.StatusRequestEntityTooLarge, w.Code, "body: %s", w.Body.String())
	_, err := st.GetProductBundle(ctx, "demo-product", "2026.11")
	require.ErrorIs(t, err, store.ErrNotFound)
	maxLargeUploadBytes = prevLimit

	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/bundles/import", []pkgFormPart{
		{field: "bundle", filename: "bundle.tar", body: good},
	}))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var imported struct {
		Bundle struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"bundle"`
		Packages []packageSummaryView `json:"packages"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
	require.Equal(t, "demo-product", imported.Bundle.Name)
	require.Equal(t, "2026.11", imported.Bundle.Version)
	require.Len(t, imported.Packages, 1)
	require.Equal(t, pkgID, imported.Packages[0].ID)
	require.Equal(t, "alpha", imported.Packages[0].Name)
	require.Equal(t, "1.0.0", imported.Packages[0].Version)

	rec, err := st.GetProductBundle(ctx, "demo-product", "2026.11")
	require.NoError(t, err)
	require.Contains(t, rec.Manifest, "kind: Bundle")
	stored, err := st.GetPackage(ctx, pkgID)
	require.NoError(t, err)
	require.Equal(t, "signed", stored.Trust)

	tampered, _ := signedOfflineBundle(t, st, true)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, multipartPkgRequest(t, sess, http.MethodPost, "/api/v1/bundles/import", []pkgFormPart{
		{field: "bundle", filename: "tampered.tar", body: tampered},
	}))
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())

	entries, err := audit.List(ctx, st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	var found bool
	for _, e := range entries {
		if e.Action == "bundle.import" && e.Result == "success" {
			found = true
		}
	}
	require.True(t, found, "bundle.import audit entry missing: %+v", entries)
}

// countingReadCloser counts bytes pulled from the request body. Close is
// a no-op so the handler can abandon the remainder without the counter
// losing the total already read.
type countingReadCloser struct {
	r io.Reader
	n int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReadCloser) Close() error { return nil }

// multipartPeekSlack is mime/multipart's peek buffer (peekBufferSize).
// MultipartReader fills that buffer while scanning the first part, so a
// stopped read may include one peek past the bytes the handler copied.
// It is not a budget for the rest of the part.
const multipartPeekSlack int64 = 4096

// oversizedMultipart builds a single-part form whose file body is payload.
// framing is the preamble and headers before that payload.
func oversizedMultipart(t *testing.T, field, filename string, payload []byte) (body []byte, contentType string, framing int64) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(field, filename)
	require.NoError(t, err)
	_, err = fw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	raw := buf.Bytes()
	idx := bytes.Index(raw, payload[:64])
	require.GreaterOrEqual(t, idx, 0)
	return raw, mw.FormDataContentType(), int64(idx)
}

// TestOversizedUploadStopsReading proves a 413 is returned without
// draining the oversized part. The handler is invoked directly so the
// count is the body it reads, not AuditLog's separate 64 KiB prefix.
func TestOversizedUploadStopsReading(t *testing.T) {
	prev := maxLargeUploadBytes
	maxLargeUploadBytes = 32
	t.Cleanup(func() { maxLargeUploadBytes = prev })

	// Far larger than the limit and larger than one multipart peek, so a
	// Part.Close drain of the part fails the budget below.
	payload := bytes.Repeat([]byte("x"), 1<<20)
	st, arts, im := newPkgTestEnv(t, false)

	assertStopped := func(t *testing.T, h http.Handler, path, field, filename string) {
		t.Helper()
		body, ctype, framing := oversizedMultipart(t, field, filename, payload)
		counted := &countingReadCloser{r: bytes.NewReader(body)}
		req := httptest.NewRequest(http.MethodPost, path, counted)
		req.Header.Set("Content-Type", ctype)
		req.ContentLength = int64(len(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusRequestEntityTooLarge, w.Code, "body: %s", w.Body.String())
		// framing covers the first part's preamble and headers only.
		// multipartPeekSlack covers the one bufio fill MultipartReader
		// performs while parsing that part. Anything past that means the
		// handler kept reading the oversized part or a later part.
		allowed := framing + maxLargeUploadBytes + 1 + multipartPeekSlack
		require.LessOrEqual(t, counted.n, allowed, "read %d bytes, allowed %d (framing %d)", counted.n, allowed, framing)
	}

	t.Run("artifact", func(t *testing.T) {
		assertStopped(t, uploadArtifactHandler(arts), "/api/v1/artifacts", "file", "big.bin")
	})
	t.Run("bundle", func(t *testing.T) {
		assertStopped(t, importBundleHandler(im, st), "/api/v1/bundles/import", "bundle", "big.tar")
	})

	t.Run("extra file part", func(t *testing.T) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", "small.bin")
		require.NoError(t, err)
		_, err = fw.Write([]byte("tiny-file"))
		require.NoError(t, err)
		fw, err = mw.CreateFormFile("file", "huge.bin")
		require.NoError(t, err)
		_, err = fw.Write(payload)
		require.NoError(t, err)
		require.NoError(t, mw.Close())
		raw := buf.Bytes()
		idx := bytes.Index(raw, payload[:64])
		require.GreaterOrEqual(t, idx, 0)

		counted := &countingReadCloser{r: bytes.NewReader(raw)}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts", counted)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.ContentLength = int64(len(raw))
		w := httptest.NewRecorder()
		uploadArtifactHandler(arts).ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
		// The second file starts at idx. One peek into it is the slack;
		// copying that part would read the rest of the 1 MiB payload.
		allowed := int64(idx) + multipartPeekSlack
		require.LessOrEqual(t, counted.n, allowed, "read %d bytes of a second file part, allowed %d", counted.n, allowed)
	})
}

func TestBuiltinPackageDetailIncludesEmbeddedTemplates(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, builtin.Register(context.Background(), st))
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)

	w := getPkg(t, h, sess, "/api/v1/packages/"+builtin.DockerPackageID)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var body struct {
		Templates map[string]string `json:"templates"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	content, ok := body.Templates["templates/daemon.json.tmpl"]
	require.True(t, ok, "templates: %#v", body.Templates)
	require.NotEmpty(t, content)
}
