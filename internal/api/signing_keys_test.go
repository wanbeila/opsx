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
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	stepUpEnrollMessage = "请先在「个人安全」开启两步验证（TOTP）后再执行签名操作"
	stepUpRejectMessage = "验证码无效或已使用，请等待下一个动态码"
)

// totpCodesAhead returns n successive codes starting at the previous
// 30-second step. Callers must use them oldest-first so AdvanceTotpStep
// accepts each one. It waits out a window that is about to roll over.
func totpCodesAhead(t *testing.T, raw []byte, n int) []string {
	t.Helper()
	now := time.Now()
	if rem := 30 - (now.Unix() % 30); rem < 5 {
		time.Sleep(time.Duration(rem+1) * time.Second)
		now = time.Now()
	}
	step := now.Unix() / 30
	codes := make([]string, n)
	for i := 0; i < n; i++ {
		codes[i] = auth.Code(raw, step-1+int64(i), 6)
	}
	return codes
}

func signPkgRequest(t *testing.T, sess *auth.Session, filename string, archive []byte, keyID, code string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("archive", filename)
	require.NoError(t, err)
	_, err = fw.Write(archive)
	require.NoError(t, err)
	require.NoError(t, mw.WriteField("key_id", keyID))
	require.NoError(t, mw.WriteField("totp_code", code))
	require.NoError(t, mw.Close())

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/packages/sign", &buf), sess)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	withCSRF(req, newCSRFToken(t))
	return req
}

func TestSigningKeysStepUpTOTPGuards(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: key})
	sess := newSession(t, st)

	// An admin who has not enrolled TOTP cannot create a signing key.
	w := postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":      "release",
		"totp_code": "123456",
	})
	require.Equal(t, http.StatusForbidden, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), stepUpEnrollMessage)

	raw := confirmUserTotp(t, st, key, "admin")
	codes := totpCodesAhead(t, raw, 3)
	invalid := "000000"
	for _, c := range codes {
		if c == invalid {
			invalid = "111111"
		}
	}
	w = postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":       "release",
		"totp_code":  invalid,
		"auto_trust": true,
	})
	require.Equal(t, http.StatusUnauthorized, w.Code, "body: %s", w.Body.String())

	w = postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":       "release",
		"totp_code":  codes[0],
		"auto_trust": true,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "PRIVATE KEY")
	require.NotContains(t, w.Body.String(), "private_key")
	var created struct {
		Key struct {
			KeyID     string `json:"key_id"`
			Name      string `json:"name"`
			PubKeyPEM string `json:"pubkey_pem"`
			Trusted   bool   `json:"trusted"`
		} `json:"key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.NotEmpty(t, created.Key.KeyID)
	require.Equal(t, "release", created.Key.Name)
	require.Contains(t, created.Key.PubKeyPEM, "BEGIN PUBLIC KEY")
	require.True(t, created.Key.Trusted)
	pub, err := parseEd25519PubPEM([]byte(created.Key.PubKeyPEM))
	require.NoError(t, err)
	require.Equal(t, created.Key.KeyID, pkgsign.KeyID(pub))

	stored, err := st.GetSigningKey(context.Background(), created.Key.KeyID)
	require.NoError(t, err)
	require.NotEmpty(t, stored.PrivKeySealed)
	require.NotContains(t, w.Body.String(), string(stored.PrivKeySealed))
	require.NotContains(t, w.Body.String(), base64.StdEncoding.EncodeToString(stored.PrivKeySealed))
	opened, err := pkgsign.OpenPrivateKey(key, created.Key.KeyID, stored.PrivKeySealed)
	require.NoError(t, err)
	require.NotContains(t, w.Body.String(), string(opened))
	require.NotContains(t, w.Body.String(), base64.StdEncoding.EncodeToString(opened))

	w = getPkg(t, h, sess, "/api/v1/signing-keys")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var signingList struct {
		Keys []struct {
			KeyID     string `json:"key_id"`
			PubKeyPEM string `json:"pubkey_pem"`
			Trusted   bool   `json:"trusted"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &signingList))
	require.Len(t, signingList.Keys, 1)
	require.Equal(t, created.Key.KeyID, signingList.Keys[0].KeyID)
	require.Equal(t, created.Key.PubKeyPEM, signingList.Keys[0].PubKeyPEM)
	require.True(t, signingList.Keys[0].Trusted)

	w = getPkg(t, h, sess, "/api/v1/trusted-keys")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var trustedList struct {
		Keys []struct {
			KeyID string `json:"key_id"`
			Name  string `json:"name"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &trustedList))
	require.Len(t, trustedList.Keys, 1)
	require.Equal(t, created.Key.KeyID, trustedList.Keys[0].KeyID)
	require.Equal(t, "release", trustedList.Keys[0].Name)

	// The same 6-digit code cannot be replayed inside the window.
	w = postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":       "release-replay",
		"totp_code":  codes[0],
		"auto_trust": true,
	})
	require.Equal(t, http.StatusUnauthorized, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), stepUpRejectMessage)
	w = getPkg(t, h, sess, "/api/v1/signing-keys")
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &signingList))
	require.Len(t, signingList.Keys, 1)

	// A caller-supplied PKCS#8 key is stored sealed and is not echoed.
	pub2, priv2, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	privPEM, err := pkgsign.EncodePrivatePEM(priv2)
	require.NoError(t, err)
	w = postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":            "imported",
		"totp_code":       codes[1],
		"private_key_pem": string(privPEM),
		"auto_trust":      false,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "PRIVATE KEY")
	require.NotContains(t, w.Body.String(), string(priv2))
	var imported struct {
		Key struct {
			KeyID     string `json:"key_id"`
			PubKeyPEM string `json:"pubkey_pem"`
			Trusted   bool   `json:"trusted"`
		} `json:"key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
	require.Equal(t, pkgsign.KeyID(pub2), imported.Key.KeyID)
	require.False(t, imported.Key.Trusted)
	wantPub, err := pkgsign.EncodePublicPEM(pub2)
	require.NoError(t, err)
	require.Equal(t, string(wantPub), imported.Key.PubKeyPEM)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	var sawCreate bool
	for _, e := range entries {
		if e.Action == "signingkey.create" && e.Result == "success" {
			sawCreate = true
			require.NotContains(t, e.Params, string(privPEM))
			require.NotContains(t, e.Params, codes[1])
		}
	}
	require.True(t, sawCreate, "signingkey.create audit entry missing")
}

func TestSignPackageDetachedAndVerifyImport(t *testing.T) {
	st, _, im := newPkgTestEnv(t, false)
	key := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: key, Packages: im})
	sess := newSession(t, st)
	raw := confirmUserTotp(t, st, key, "admin")
	codes := totpCodesAhead(t, raw, 3)

	w := postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":       "publisher",
		"totp_code":  codes[0],
		"auto_trust": true,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var created struct {
		Key struct {
			KeyID     string `json:"key_id"`
			PubKeyPEM string `json:"pubkey_pem"`
			Trusted   bool   `json:"trusted"`
		} `json:"key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.True(t, created.Key.Trusted)
	pub, err := parseEd25519PubPEM([]byte(created.Key.PubKeyPEM))
	require.NoError(t, err)

	archive := buildPkgArchive(t, map[string][]byte{
		"package.yaml":    pkgManifest("hooked", "1.0.0"),
		"artifacts.lock":  []byte("artifacts: {}\n"),
		"scripts/post.sh": []byte("#!/bin/sh\necho post\n"),
	})
	req := signPkgRequest(t, sess, "hooked.opsx", archive, created.Key.KeyID, codes[1])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Header().Get("Content-Type"), "application/json")
	require.Equal(t, `attachment; filename="hooked.sig"; filename*=UTF-8''hooked.sig`, w.Header().Get("Content-Disposition"))
	sig := append([]byte(nil), w.Body.Bytes()...)
	require.NoError(t, pkgsign.Verify(archive, sig, pub))

	req = importPkgRequest(t, sess, archive, sig)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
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
	require.Equal(t, created.Key.KeyID, imported.Package.SignerKeyID)

	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/signing-keys/"+created.Key.KeyID, nil), sess)
	req.Header.Set("X-TOTP-Code", codes[2])
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())

	_, err = st.GetSigningKey(context.Background(), created.Key.KeyID)
	require.ErrorIs(t, err, store.ErrNotFound)

	w = getPkg(t, h, sess, "/api/v1/trusted-keys")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var trustedList struct {
		Keys []struct {
			KeyID string `json:"key_id"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &trustedList))
	require.Len(t, trustedList.Keys, 1)
	require.Equal(t, created.Key.KeyID, trustedList.Keys[0].KeyID)

	// The public key stays trusted, so the already-signed package still imports.
	req = importPkgRequest(t, sess, archive, sig)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &imported))
	require.Equal(t, "signed", imported.Package.Trust)
	require.Equal(t, created.Key.KeyID, imported.Package.SignerKeyID)

	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0)
	require.NoError(t, err)
	actions := map[string]bool{}
	var deleteTarget string
	for _, e := range entries {
		if e.Result == "success" {
			actions[e.Action] = true
			if e.Action == "signingkey.delete" {
				deleteTarget = e.TargetID
			}
		}
	}
	require.True(t, actions["signingkey.create"], "signingkey.create audit entry missing")
	require.True(t, actions["package.sign"], "package.sign audit entry missing")
	require.True(t, actions["signingkey.delete"], "signingkey.delete audit entry missing")
	require.Equal(t, created.Key.KeyID, deleteTarget)
}

func TestSignPackageKeepsNonASCIIDownloadName(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, MasterKey: key})
	sess := newSession(t, st)
	raw := confirmUserTotp(t, st, key, "admin")
	codes := totpCodesAhead(t, raw, 2)

	w := postPkgJSON(t, h, sess, "/api/v1/signing-keys", map[string]any{
		"name":       "publisher",
		"totp_code":  codes[0],
		"auto_trust": true,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	var created struct {
		Key struct {
			KeyID     string `json:"key_id"`
			PubKeyPEM string `json:"pubkey_pem"`
		} `json:"key"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	pub, err := parseEd25519PubPEM([]byte(created.Key.PubKeyPEM))
	require.NoError(t, err)

	archive := []byte("not-a-real-archive")
	req := signPkgRequest(t, sess, "发布包.opsx", archive, created.Key.KeyID, codes[1])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	disp := w.Header().Get("Content-Disposition")
	require.NotContains(t, disp, `\u`)
	require.Contains(t, disp, `filename="package.sig"`)
	require.Contains(t, disp, "filename*=UTF-8''%E5%8F%91%E5%B8%83%E5%8C%85.sig")
	require.NoError(t, pkgsign.Verify(archive, w.Body.Bytes(), pub))
}
