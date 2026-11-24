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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// signingKeyView is the public JSON shape of a managed signing key.
// The sealed private key is never included.
type signingKeyView struct {
	KeyID     string    `json:"key_id"`
	Name      string    `json:"name"`
	PubKeyPEM string    `json:"pubkey_pem"`
	Trusted   bool      `json:"trusted"`
	CreatedAt time.Time `json:"created_at"`
}

// listSigningKeysHandler serves GET /api/v1/signing-keys.
func listSigningKeysHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keys, err := st.ListSigningKeys(r.Context())
		if err != nil {
			slog.Error("api: list signing keys", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]signingKeyView, 0, len(keys))
		for _, k := range keys {
			view, err := signingKeyResponse(r.Context(), st, k)
			if err != nil {
				slog.Error("api: signing key view", "key_id", k.KeyID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, view)
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": views})
	}
}

// createSigningKeyHandler serves POST /api/v1/signing-keys. An empty
// private_key_pem generates a new ed25519 key. Otherwise the PEM is a
// PKCS#8 ed25519 private key. The private key is sealed before it is
// stored and is never returned. auto_trust registers the public key,
// ignoring a key that is already trusted.
//
// The AuditLog middleware already records signingkey.create for this
// route; the handler must not write an audit entry itself.
func createSigningKeyHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		var req struct {
			Name          string `json:"name"`
			TOTPCode      string `json:"totp_code"`
			PrivateKeyPEM string `json:"private_key_pem"`
			AutoTrust     bool   `json:"auto_trust"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		var priv ed25519.PrivateKey
		if pemText := strings.TrimSpace(req.PrivateKeyPEM); pemText != "" {
			priv, err = pkgsign.ParsePrivatePEM([]byte(pemText))
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid private_key_pem")
				return
			}
		}
		if !verifyStepUpTOTP(w, r, st, master, strings.TrimSpace(req.TOTPCode)) {
			return
		}
		if priv == nil {
			_, priv, err = pkgsign.GenerateKeyPair()
			if err != nil {
				slog.Error("api: generate signing key", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		pub, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid private_key_pem")
			return
		}
		keyID := pkgsign.KeyID(pub)
		sealed, err := pkgsign.SealPrivateKey(master, keyID, priv)
		if err != nil {
			slog.Error("api: seal signing key", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		createdAt := time.Now().UTC().Truncate(time.Millisecond)
		record := store.SigningKey{
			KeyID:         keyID,
			Name:          req.Name,
			PubKey:        pub,
			PrivKeySealed: sealed,
			CreatedAt:     createdAt,
		}
		if err := st.PutSigningKey(r.Context(), record); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				writeError(w, http.StatusConflict, "signing key already exists")
				return
			}
			slog.Error("api: put signing key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if req.AutoTrust {
			if err := trustSigningPublicKey(r.Context(), st, req.Name, pub); err != nil {
				slog.Error("api: auto-trust signing key", "key_id", keyID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		view, err := signingKeyResponse(r.Context(), st, record)
		if err != nil {
			slog.Error("api: signing key view", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"key": view})
	}
}

// deleteSigningKeyHandler serves DELETE /api/v1/signing-keys/{key_id}.
// The TOTP code comes from JSON {"totp_code":"..."} or the X-TOTP-Code
// header. The trusted public key is left in place so packages already
// signed by this key remain verifiable.
//
// The AuditLog middleware already records signingkey.delete for this
// route; the handler must not write an audit entry itself.
func deleteSigningKeyHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keyID := chi.URLParam(r, "key_id")
		if _, err := st.GetSigningKey(r.Context(), keyID); errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "signing key not found")
			return
		} else if err != nil {
			slog.Error("api: get signing key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		code, ok := stepUpCode(w, r)
		if !ok {
			return
		}
		if !verifyStepUpTOTP(w, r, st, master, code) {
			return
		}
		if err := st.DeleteSigningKey(r.Context(), keyID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "signing key not found")
				return
			}
			slog.Error("api: delete signing key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// signPackageHandler serves POST /api/v1/packages/sign. The multipart
// body carries archive (.opsx, at most 256 MiB), key_id and totp_code.
// The response body is the detached signature JSON.
//
// The AuditLog middleware already records package.sign for this route;
// the handler must not write an audit entry itself.
func signPackageHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
			return
		}
		defer r.MultipartForm.RemoveAll()

		f, hdr, err := r.FormFile("archive")
		if err != nil {
			if errors.Is(err, http.ErrMissingFile) {
				writeError(w, http.StatusBadRequest, "multipart field archive is required")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid archive file: "+err.Error())
			return
		}
		archive, err := io.ReadAll(io.LimitReader(f, maxPackageUploadBytes+1))
		closeErr := f.Close()
		if err != nil {
			writeError(w, http.StatusBadRequest, "read archive file: "+err.Error())
			return
		}
		if closeErr != nil {
			writeError(w, http.StatusBadRequest, "read archive file: "+closeErr.Error())
			return
		}
		if int64(len(archive)) > maxPackageUploadBytes {
			writeError(w, http.StatusBadRequest, "archive file exceeds the 256 MiB upload limit")
			return
		}
		if len(archive) == 0 {
			writeError(w, http.StatusBadRequest, "archive file is empty")
			return
		}
		filename := ""
		if hdr != nil {
			filename = hdr.Filename
		}
		if !strings.HasSuffix(strings.ToLower(archiveBaseName(filename)), ".opsx") {
			writeError(w, http.StatusBadRequest, "archive must be a .opsx file")
			return
		}
		keyID := strings.TrimSpace(r.FormValue("key_id"))
		if keyID == "" {
			writeError(w, http.StatusBadRequest, "key_id is required")
			return
		}
		rec, err := st.GetSigningKey(r.Context(), keyID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "signing key not found")
			return
		}
		if err != nil {
			slog.Error("api: get signing key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		code := strings.TrimSpace(r.FormValue("totp_code"))
		if code == "" {
			code = strings.TrimSpace(r.Header.Get("X-TOTP-Code"))
		}
		if !verifyStepUpTOTP(w, r, st, master, code) {
			return
		}
		priv, err := pkgsign.OpenPrivateKey(master, rec.KeyID, rec.PrivKeySealed)
		if err != nil {
			slog.Error("api: open signing key", "key_id", rec.KeyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		openedPub, ok := priv.Public().(ed25519.PublicKey)
		if !ok || !bytes.Equal(openedPub, rec.PubKey) {
			slog.Error("api: signing key public key mismatch", "key_id", rec.KeyID)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		sig, err := pkgsign.Sign(archive, priv)
		if err != nil {
			slog.Error("api: sign package", "key_id", rec.KeyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", contentDispositionAttachment(sigDownloadName(filename)))
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(sig); err != nil {
			slog.Error("api: write package signature", "key_id", rec.KeyID, "error", err)
		}
	}
}

// stepUpCode reads a TOTP code from a JSON body or the X-TOTP-Code
// header. A non-empty JSON totp_code wins. ok is false when the response
// has already been written.
func stepUpCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	header := strings.TrimSpace(r.Header.Get("X-TOTP-Code"))
	bodyReader := r.Body
	if bodyReader == nil {
		return header, true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, bodyReader, 64<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return "", false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return header, true
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		if header != "" {
			return header, true
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return "", false
	}
	if code := strings.TrimSpace(req.TOTPCode); code != "" {
		return code, true
	}
	return header, true
}

func signingKeyResponse(ctx context.Context, st *store.Store, k store.SigningKey) (signingKeyView, error) {
	pemBytes, err := pkgsign.EncodePublicPEM(k.PubKey)
	if err != nil {
		return signingKeyView{}, err
	}
	trusted, err := signingKeyTrusted(ctx, st, k.KeyID)
	if err != nil {
		return signingKeyView{}, err
	}
	return signingKeyView{
		KeyID:     k.KeyID,
		Name:      k.Name,
		PubKeyPEM: string(pemBytes),
		Trusted:   trusted,
		CreatedAt: k.CreatedAt.UTC(),
	}, nil
}

func signingKeyTrusted(ctx context.Context, st *store.Store, keyID string) (bool, error) {
	_, _, err := st.GetTrustedKey(ctx, keyID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// trustSigningPublicKey registers pub under name. A key that is already
// trusted is left unchanged.
func trustSigningPublicKey(ctx context.Context, st *store.Store, name string, pub ed25519.PublicKey) error {
	if _, _, err := st.GetTrustedKey(ctx, pkgsign.KeyID(pub)); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := st.AddTrustedKey(ctx, name, pub); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil
		}
		return err
	}
	return nil
}

func archiveBaseName(filename string) string {
	name := path.Base(strings.ReplaceAll(filename, "\\", "/"))
	if name == "." || name == "/" {
		return ""
	}
	return name
}

func sigDownloadName(filename string) string {
	name := archiveBaseName(filename)
	base := name
	if strings.HasSuffix(strings.ToLower(name), ".opsx") {
		base = name[:len(name)-len(".opsx")]
	}
	base = strings.Map(func(r rune) rune {
		if r < 0x20 || r == '"' || r == '\\' || r == '/' || r == ';' {
			return -1
		}
		return r
	}, base)
	if base == "" || base == "." {
		base = "package"
	}
	return base + ".sig"
}

// contentDispositionAttachment names the detached signature. filename is
// an ASCII quoted fallback (package.sig when the real name is not ASCII).
// filename* carries the real UTF-8 name so a base such as 发布包 is not
// escaped as \uXXXX.
func contentDispositionAttachment(downloadName string) string {
	fallback := downloadName
	if !asciiDispositionName(downloadName) {
		fallback = "package.sig"
	}
	return fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", fallback, rfc5987Encode(downloadName))
}

func asciiDispositionName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == ';' {
			return false
		}
	}
	return true
}

// rfc5987Encode percent-encodes UTF-8 bytes that are not RFC 5987 attr-chars.
func rfc5987Encode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if rfc5987AttrChar(c) {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func rfc5987AttrChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	default:
		return strings.ContainsRune("!#$&+-.^_`|~", rune(c))
	}
}
