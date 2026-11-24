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
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgbuild"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestValidatePackageEndpoint(t *testing.T) {
	st, _, _ := newPkgTestEnv(t, true)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	ctx := context.Background()

	presentBody := []byte("present-artifact")
	present := sha256Hex(presentBody)
	missing := sha256Hex([]byte("missing-artifact"))
	require.NoError(t, st.PutArtifactMeta(ctx, store.ArtifactMeta{
		SHA256: present, Size: int64(len(presentBody)), Name: "bin/app",
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}))
	lock, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"bin/app":     {SHA256: present, Size: int64(len(presentBody)), Arch: "amd64"},
		"bin/missing": {SHA256: missing, Size: 4, Arch: "amd64"},
	}})
	require.NoError(t, err)

	source := map[string]any{
		"manifest": string(pkgManifest("demo", "1.0.0")),
		"lock":     string(lock),
		"templates": map[string]string{
			"templates/app.conf.tmpl": "log_level={{ .Params.log_level }}\nversion={{ .Version }}\narch={{ .Arch }}\n",
		},
		"scripts": map[string]string{
			"scripts/hook.sh": "#!/bin/sh\necho hook\n",
		},
	}
	w := postPkgJSON(t, h, sess, "/api/v1/packages/validate", source)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var preview struct {
		Valid             bool              `json:"valid"`
		TargetID          string            `json:"target_id"`
		Errors            []string          `json:"errors"`
		MissingArtifacts  []string          `json:"missing_artifacts"`
		RenderedTemplates map[string]string `json:"rendered_templates"`
		HasScripts        bool              `json:"has_scripts"`
		ExistingStatus    string            `json:"existing_status"`
		UsedBy            struct {
			Deployments []string `json:"deployments"`
			Adoptions   []string `json:"adoptions"`
			Bundles     []string `json:"bundles"`
		} `json:"used_by"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &preview))
	require.True(t, preview.Valid)
	require.Equal(t, "demo-1.0.0-1", preview.TargetID)
	require.Equal(t, []string{}, preview.Errors)
	require.Equal(t, []string{missing}, preview.MissingArtifacts)
	require.Equal(t, map[string]string{
		"templates/app.conf.tmpl": "log_level=info\nversion=1.0.0\narch=amd64\n",
	}, preview.RenderedTemplates)
	require.True(t, preview.HasScripts)
	require.Equal(t, "none", preview.ExistingStatus)
	require.Equal(t, []string{}, preview.UsedBy.Deployments)
	require.Equal(t, []string{}, preview.UsedBy.Adoptions)
	require.Equal(t, []string{}, preview.UsedBy.Bundles)
	require.NotContains(t, w.Body.String(), `"missing_artifacts":null`)
	require.NotContains(t, w.Body.String(), `"deployments":null`)

	now := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, st.PutPackage(ctx, store.PackageRecord{
		ID: "demo-1.0.0-1", Name: "demo", Version: "1.0.0", Revision: 1,
		Manifest: []byte("kind: Package\n"), Lock: []byte("artifacts: {}\n"),
		Trust: "unsigned", CreatedAt: now,
	}))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID: "dep-web", Name: "web", PackageID: "demo-1.0.0-1", Runtime: "systemd",
		Targets: "{}", Values: "{}", Bind: "{}", Rollout: "{}", Replicas: 1,
		CreatedAt: now, UpdatedAt: now,
	}))
	w = postPkgJSON(t, h, sess, "/api/v1/packages/validate", source)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &preview))
	require.True(t, preview.Valid)
	require.Equal(t, []string{missing}, preview.MissingArtifacts)
	require.Equal(t, "in_use", preview.ExistingStatus)
	require.Equal(t, []string{"web"}, preview.UsedBy.Deployments)

	traversal := map[string]any{
		"manifest": string(pkgManifest("demo", "1.0.0")),
		"lock":     "artifacts: {}\n",
		"templates": map[string]string{
			"templates/../scripts/evil.sh": "echo pwned\n",
		},
	}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/validate", traversal)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), `path.Clean is "scripts/evil.sh"`)
}

func TestBuildPackageDownloadUnsignedAndSigned(t *testing.T) {
	st, _, _ := newPkgTestEnv(t, true)
	key := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: key})
	sess := newSession(t, st)
	raw := confirmUserTotp(t, st, key, "admin")
	code := totpCodesAhead(t, raw, 1)[0]
	invalid := "000000"
	if invalid == code {
		invalid = "111111"
	}
	pub, keyID := putTestSigningKey(t, st, key, "publisher")

	source := packageBuildSource("demo", "1.0.0", nil)
	source["mode"] = "download"
	w := postPkgJSON(t, h, sess, "/api/v1/packages/build", source)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Equal(t, "application/gzip", w.Header().Get("Content-Type"))
	require.Equal(t, `attachment; filename="demo-1.0.0-1.opsx"; filename*=UTF-8''demo-1.0.0-1.opsx`, w.Header().Get("Content-Disposition"))
	wantArchive, err := pkgbuild.BuildArchive(packageBuildInput("demo", "1.0.0", nil))
	require.NoError(t, err)
	require.Equal(t, wantArchive, w.Body.Bytes())
	require.Equal(t, 1, countAuditAction(t, st, "package.build", "success"))

	source = packageBuildSource("demo", "1.0.0", nil)
	source["mode"] = "import"
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", source)
	require.Equal(t, http.StatusNotImplemented, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), "package import service not configured")

	w = postRawJSON(t, h, sess, "/api/v1/packages/build", "{")
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())

	unknown := packageBuildSource("demo", "1.0.0", nil)
	unknown["mode"] = "export"
	unknown["sign"] = map[string]string{"key_id": keyID, "totp_code": code}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", unknown)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), "mode")

	emptyKey := packageBuildSource("demo", "1.0.0", nil)
	emptyKey["mode"] = "download"
	emptyKey["sign"] = map[string]string{"key_id": "", "totp_code": code}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", emptyKey)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), "key_id")

	invalidManifest := packageBuildSource("demo", "1.0.0", nil)
	invalidManifest["manifest"] = "[\n"
	invalidManifest["mode"] = "download"
	invalidManifest["sign"] = map[string]string{"key_id": keyID, "totp_code": code}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", invalidManifest)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())

	missingKey := packageBuildSource("demo", "1.0.0", nil)
	missingKey["mode"] = "download"
	missingKey["sign"] = map[string]string{"key_id": "does-not-exist", "totp_code": code}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", missingKey)
	require.Equal(t, http.StatusNotFound, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), "signing key not found")

	badCode := packageBuildSource("demo", "1.0.0", nil)
	badCode["mode"] = "download"
	badCode["sign"] = map[string]string{"key_id": keyID, "totp_code": invalid}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", badCode)
	require.Equal(t, http.StatusUnauthorized, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), stepUpRejectMessage)

	signed := packageBuildSource("demo", "1.0.0", nil)
	signed["mode"] = "download"
	signed["sign"] = map[string]string{"key_id": keyID, "totp_code": code}
	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", signed)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Equal(t, "application/zip", w.Header().Get("Content-Type"))
	require.Equal(t, `attachment; filename="demo-1.0.0-1-signed.zip"; filename*=UTF-8''demo-1.0.0-1-signed.zip`, w.Header().Get("Content-Disposition"))
	require.NotContains(t, w.Body.String(), "PRIVATE KEY")
	stored, err := st.GetSigningKey(context.Background(), keyID)
	require.NoError(t, err)
	require.NotContains(t, w.Body.String(), string(stored.PrivKeySealed))
	archive, sig := readSignedZip(t, w.Body.Bytes(), "demo-1.0.0-1")
	require.Equal(t, wantArchive, archive)
	require.NoError(t, pkgsign.Verify(archive, sig, pub))

	w = postPkgJSON(t, h, sess, "/api/v1/packages/build", signed)
	require.Equal(t, http.StatusUnauthorized, w.Code, "body: %s", w.Body.String())
	require.Contains(t, apiErrorText(t, w), stepUpRejectMessage)

	entries := listRecentAudit(t, st)
	var sawMasked bool
	for _, e := range entries {
		if e.Action != "package.build" {
			continue
		}
		require.NotContains(t, e.Params, code)
		if strings.Contains(e.Params, `"totp_code":"***"`) {
			sawMasked = true
		}
	}
	require.True(t, sawMasked, "package.build audit params did not mask totp_code")
	require.Equal(t, 2, countAuditAction(t, st, "package.build", "success"))
}

func TestBuildPackageImportGuards(t *testing.T) {
	t.Run("unsigned scripts rejected when unsigned packages are allowed", func(t *testing.T) {
		st, _, im := newPkgTestEnv(t, true)
		h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, MasterKey: testMasterKey(t)})
		sess := newSession(t, st)

		body := packageBuildSource("hooked", "1.0.0", map[string]string{
			"scripts/hook.sh": "#!/bin/sh\necho hook\n",
		})
		body["mode"] = "import"
		w := postPkgJSON(t, h, sess, "/api/v1/packages/build", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		require.Contains(t, apiErrorText(t, w), "unsigned package contains scripts")
		require.Contains(t, apiErrorText(t, w), "scripts/hook.sh")
		_, err := st.GetPackage(context.Background(), "hooked-1.0.0-1")
		require.ErrorIs(t, err, store.ErrNotFound)
	})

	t.Run("overwrite in use", func(t *testing.T) {
		st, _, im := newPkgTestEnv(t, true)
		h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, MasterKey: testMasterKey(t)})
		sess := newSession(t, st)
		ctx := context.Background()

		body := packageBuildSource("demo", "1.0.0", nil)
		body["mode"] = "import"
		w := postPkgJSON(t, h, sess, "/api/v1/packages/build", body)
		require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
		var imported struct {
			Package struct {
				ID    string `json:"id"`
				Trust string `json:"trust"`
			} `json:"package"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
		require.Equal(t, "demo-1.0.0-1", imported.Package.ID)
		require.Equal(t, "unsigned", imported.Package.Trust)
		require.Equal(t, 1, countAuditAction(t, st, "package.build", "success"))

		now := time.Now()
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: "dep-demo", Name: "app-web", PackageID: "demo-1.0.0-1", Runtime: "systemd",
			Targets: `{"nodes":["n1"]}`, Values: `{}`, Bind: `{}`,
			Rollout: `{"batch":1,"max_failures":0}`, Replicas: 1,
			CreatedAt: now, UpdatedAt: now,
		}))
		w = postPkgJSON(t, h, sess, "/api/v1/packages/build", body)
		require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())
		require.Contains(t, apiErrorText(t, w), "app-web")
		require.Equal(t, 1, countAuditAction(t, st, "package.build", "success"))
	})

	t.Run("signed scripts import when unsigned packages are disabled", func(t *testing.T) {
		st, _, im := newPkgTestEnv(t, false)
		key := testMasterKey(t)
		h := NewRouter(st, RouterOptions{CSRFEnabled: true, Packages: im, MasterKey: key})
		sess := newSession(t, st)
		raw := confirmUserTotp(t, st, key, "admin")
		// One code: the untrusted rejection must leave it unused so the
		// same code can sign the import after the key is trusted.
		codes := totpCodesAhead(t, raw, 1)
		pub, keyID := putTestSigningKey(t, st, key, "publisher")

		body := packageBuildSource("hooked", "1.0.0", map[string]string{
			"scripts/hook.sh": "#!/bin/sh\necho hook\n",
		})
		body["mode"] = "import"
		body["sign"] = map[string]string{"key_id": keyID, "totp_code": codes[0]}
		w := postPkgJSON(t, h, sess, "/api/v1/packages/build", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
		require.Contains(t, apiErrorText(t, w), "signature key not trusted")
		_, err := st.GetPackage(context.Background(), "hooked-1.0.0-1")
		require.ErrorIs(t, err, store.ErrNotFound)

		require.NoError(t, st.AddTrustedKey(context.Background(), "publisher", pub))
		body["sign"] = map[string]string{"key_id": keyID, "totp_code": codes[0]}
		w = postPkgJSON(t, h, sess, "/api/v1/packages/build", body)
		require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
		require.NotContains(t, w.Body.String(), "PRIVATE KEY")
		var imported struct {
			Package struct {
				ID          string `json:"id"`
				Trust       string `json:"trust"`
				SignerKeyID string `json:"signer_key_id"`
			} `json:"package"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
		require.Equal(t, "hooked-1.0.0-1", imported.Package.ID)
		require.Equal(t, "signed", imported.Package.Trust)
		require.Equal(t, keyID, imported.Package.SignerKeyID)

		stored, err := st.GetSigningKey(context.Background(), keyID)
		require.NoError(t, err)
		require.NotContains(t, w.Body.String(), string(stored.PrivKeySealed))
		entries := listRecentAudit(t, st)
		var success int
		var sawMasked bool
		for _, e := range entries {
			if e.Action != "package.build" {
				continue
			}
			require.NotContains(t, e.Params, codes[0])
			if e.Result == "success" {
				success++
			}
			if strings.Contains(e.Params, `"totp_code":"***"`) {
				sawMasked = true
			}
		}
		require.Equal(t, 1, success)
		require.True(t, sawMasked, "package.build audit params did not mask totp_code")
	})
}

func packageBuildSource(name, version string, scripts map[string]string) map[string]any {
	return map[string]any{
		"manifest": string(pkgManifest(name, version)),
		"lock":     "artifacts: {}\n",
		"templates": map[string]string{
			"templates/app.conf.tmpl": "log_level={{ .Params.log_level }}\nversion={{ .Version }}\n",
		},
		"scripts": scripts,
	}
}

func packageBuildInput(name, version string, scripts map[string]string) pkgbuild.Input {
	source := packageBuildSource(name, version, scripts)
	templates := source["templates"].(map[string]string)
	return pkgbuild.Input{
		Manifest:  source["manifest"].(string),
		Lock:      source["lock"].(string),
		Templates: templates,
		Scripts:   scripts,
	}
}

func putTestSigningKey(t *testing.T, st *store.Store, master seal.Key, name string) (ed25519.PublicKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyID := pkgsign.KeyID(pub)
	sealed, err := pkgsign.SealPrivateKey(master, keyID, priv)
	require.NoError(t, err)
	require.NoError(t, st.PutSigningKey(context.Background(), store.SigningKey{
		KeyID: keyID, Name: name, PubKey: pub, PrivKeySealed: sealed,
		CreatedAt: time.Now().UTC().Truncate(time.Millisecond),
	}))
	return pub, keyID
}

func postRawJSON(t *testing.T, h http.Handler, sess *auth.Session, path, raw string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodPost, path, strings.NewReader(raw)), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func apiErrorText(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), "body: %s", w.Body.String())
	return body.Error
}

func readSignedZip(t *testing.T, packed []byte, pkgID string) (archive, sig []byte) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	require.NoError(t, err)
	require.Len(t, zr.File, 2)
	got := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		got[f.Name] = b
	}
	archive, ok := got[pkgID+".opsx"]
	require.True(t, ok, "zip names: %v", keysOf(got))
	sig, ok = got[pkgID+".opsx.sig"]
	require.True(t, ok, "zip names: %v", keysOf(got))
	return archive, sig
}

func keysOf(m map[string][]byte) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

func countAuditAction(t *testing.T, st *store.Store, action, result string) int {
	t.Helper()
	n := 0
	for _, e := range listRecentAudit(t, st) {
		if e.Action == action && e.Result == result {
			n++
		}
	}
	return n
}

func listRecentAudit(t *testing.T, st *store.Store) []audit.StoredEntry {
	t.Helper()
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	return entries
}
