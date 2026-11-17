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
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// maxPackageUploadBytes caps the archive (and signature) size accepted by
// POST /api/v1/packages/import, bounding memory use during import.
const maxPackageUploadBytes = 256 << 20 // 256 MiB

// packageSummaryView is the JSON representation of an imported package
// in list and import responses. The original manifest and lock bytes are
// only served by the detail endpoint.
type packageSummaryView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Revision    int       `json:"revision"`
	Trust       string    `json:"trust"`
	SignerKeyID string    `json:"signer_key_id"`
	CreatedAt   time.Time `json:"created_at"`
}

// newPackageSummaryView converts a stored package record to its API
// representation.
func newPackageSummaryView(p store.PackageRecord) packageSummaryView {
	return packageSummaryView{
		ID:          p.ID,
		Name:        p.Name,
		Version:     p.Version,
		Revision:    p.Revision,
		Trust:       p.Trust,
		SignerKeyID: p.SignerKeyID,
		CreatedAt:   p.CreatedAt,
	}
}

// artifactView is the JSON representation of one artifact's metadata.
// The bytes themselves are downloaded through the mTLS endpoint
// GET /api/v1/artifacts/{sha256}, not through this management API.
type artifactView struct {
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// trustedKeyView is the JSON representation of a trusted publisher key.
// PubKey is the base64 (standard encoding) of the raw ed25519 bytes.
type trustedKeyView struct {
	KeyID     string    `json:"key_id"`
	Name      string    `json:"name"`
	PubKey    string    `json:"pubkey"`
	CreatedAt time.Time `json:"created_at"`
}

// newTrustedKeyView converts a stored trusted key to its API
// representation.
func newTrustedKeyView(k store.TrustedKey) trustedKeyView {
	return trustedKeyView{
		KeyID:     k.KeyID,
		Name:      k.Name,
		PubKey:    base64.StdEncoding.EncodeToString(k.PubKey),
		CreatedAt: k.CreatedAt,
	}
}

// listPackagesHandler serves GET /api/v1/packages: every imported
// package, ordered by name, version, revision.
func listPackagesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pkgs, err := st.ListPackages(r.Context())
		if err != nil {
			slog.Error("api: list packages", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]packageSummaryView, 0, len(pkgs))
		for _, p := range pkgs {
			views = append(views, newPackageSummaryView(p))
		}
		writeJSON(w, http.StatusOK, map[string]any{"packages": views})
	}
}

// getPackageHandler serves GET /api/v1/packages/{id}: the package
// metadata together with the original package.yaml (manifest) and
// artifacts.lock (lock) YAML text. Unknown ids yield 404.
func getPackageHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		p, err := st.GetPackage(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			slog.Error("api: get package", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"package":  newPackageSummaryView(p),
			"manifest": string(p.Manifest),
			"lock":     string(p.Lock),
		})
	}
}

// listArtifactsHandler serves GET /api/v1/artifacts: artifact metadata
// (newest first). When no artifact service is configured the endpoint
// reports 501. The exact path is also registered on the server's root
// mux via ArtifactsListHandler so ServeMux does not 301-redirect it to
// the mTLS download subtree.
func listArtifactsHandler(arts *artifact.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if arts == nil {
			writeError(w, http.StatusNotImplemented, "artifact service not configured")
			return
		}
		metas, err := arts.List(r.Context())
		if err != nil {
			slog.Error("api: list artifacts", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]artifactView, 0, len(metas))
		for _, m := range metas {
			views = append(views, artifactView{
				SHA256:    m.SHA256,
				Size:      m.Size,
				Name:      m.Name,
				CreatedAt: m.CreatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"artifacts": views})
	}
}

// ArtifactsListHandler returns the session-authenticated artifact list
// handler for registration on the server's root mux at the exact path
// "/api/v1/artifacts". Without that exact registration ServeMux would
// redirect the path to the "/api/v1/artifacts/" mTLS download subtree.
// Only GET is served; other methods yield 405. Reads are not audited.
func ArtifactsListHandler(st *store.Store, arts *artifact.Service) http.Handler {
	list := SessionAuth(st, auth.SessionIdleTimeout)(listArtifactsHandler(arts))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		list.ServeHTTP(w, r)
	})
}

// importPackageHandler serves POST /api/v1/packages/import: a multipart
// form with the required "archive" file (the .opsx tar.gz) and an
// optional "sig" file (the detached JSON signature). Success yields 200
// with the stored package (re-importing the same id replaces it).
// Import rejections — unsafe archives, unsigned packages, untrusted
// keys, invalid manifests or templates, missing lock artifacts — yield
// 400 with the importer's message. When no importer is configured the
// endpoint reports 501.
//
// The AuditLog middleware already records package.import for this
// route; the handler must not write an audit entry itself.
func importPackageHandler(im *pkgimport.Importer, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if im == nil {
			writeError(w, http.StatusNotImplemented, "package import service not configured")
			return
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
			return
		}
		defer r.MultipartForm.RemoveAll()

		archive, err := readFormFile(r, "archive")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var sig []byte
		if _, _, hdrErr := r.FormFile("sig"); hdrErr == nil {
			sig, err = readFormFile(r, "sig")
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		} else if !errors.Is(hdrErr, http.ErrMissingFile) {
			writeError(w, http.StatusBadRequest, "invalid sig file: "+hdrErr.Error())
			return
		}

		p, err := im.ImportPackage(r.Context(), archive, sig)
		if err != nil {
			writeImportError(w, err)
			return
		}
		rec, err := st.GetPackage(r.Context(), p.ID())
		if err != nil {
			slog.Error("api: read back imported package", "id", p.ID(), "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"package": newPackageSummaryView(rec)})
	}
}

// readFormFile reads the named multipart file, rejecting missing fields
// and uploads larger than maxPackageUploadBytes.
func readFormFile(r *http.Request, field string) ([]byte, error) {
	f, _, err := r.FormFile(field)
	if err != nil {
		if errors.Is(err, http.ErrMissingFile) {
			return nil, errors.New("multipart field " + field + " is required")
		}
		return nil, errors.New("invalid " + field + " file: " + err.Error())
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPackageUploadBytes+1))
	if err != nil {
		return nil, errors.New("read " + field + " file: " + err.Error())
	}
	if len(b) > maxPackageUploadBytes {
		return nil, errors.New(field + " file exceeds the 256 MiB upload limit")
	}
	return b, nil
}

// writeImportError maps an import failure to a response. Every error
// produced by the import pipeline itself (unsafe archive, signature
// rejection, format/template validation, missing lock artifacts — the
// pkgimport/pkgsign sentinels included) is a client error and yields 400
// with the original message. Storage failures surface as "store:"
// prefixed errors from internal/store and yield 500 instead.
func writeImportError(w http.ResponseWriter, err error) {
	if strings.HasPrefix(err.Error(), "store:") {
		slog.Error("api: import package storage failure", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// addTrustedKeyRequest is the body of POST /api/v1/trusted-keys.
// PubKeyPEM is a PEM-encoded PKIX ed25519 public key ("PUBLIC KEY").
type addTrustedKeyRequest struct {
	Name      string `json:"name"`
	PubKeyPEM string `json:"pubkey_pem"`
}

// listTrustedKeysHandler serves GET /api/v1/trusted-keys: every trusted
// publisher key, ordered by name, key id.
func listTrustedKeysHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keys, err := st.ListTrustedKeys(r.Context())
		if err != nil {
			slog.Error("api: list trusted keys", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]trustedKeyView, 0, len(keys))
		for _, k := range keys {
			views = append(views, newTrustedKeyView(k))
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": views})
	}
}

// addTrustedKeyHandler serves POST /api/v1/trusted-keys: it registers a
// publisher public key under the given name. Success yields 201 with
// the derived key id; an already-trusted key yields 409 and invalid
// input 400.
//
// The AuditLog middleware already records trustedkey.add for this
// route; the handler must not write an audit entry itself.
func addTrustedKeyHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req addTrustedKeyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		pub, err := parseEd25519PubPEM([]byte(req.PubKeyPEM))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		keyID := pkgsign.KeyID(pub)
		if _, _, err := st.GetTrustedKey(r.Context(), keyID); err == nil {
			writeError(w, http.StatusConflict, "trusted key already exists: "+keyID)
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			slog.Error("api: check trusted key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := st.AddTrustedKey(r.Context(), req.Name, pub); err != nil {
			slog.Error("api: add trusted key", "name", req.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"key": map[string]string{"key_id": keyID, "name": req.Name},
		})
	}
}

// removeTrustedKeyHandler serves DELETE /api/v1/trusted-keys/{key_id}:
// it removes the trusted key. Success yields 204; unknown key ids 404.
//
// The AuditLog middleware already records trustedkey.remove for this
// route; the handler must not write an audit entry itself.
func removeTrustedKeyHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keyID := chi.URLParam(r, "key_id")
		if err := st.RemoveTrustedKey(r.Context(), keyID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "trusted key not found")
				return
			}
			slog.Error("api: remove trusted key", "key_id", keyID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// parseEd25519PubPEM decodes a PEM-encoded PKIX public key and requires
// it to be ed25519, the only package signature algorithm in M2.
func parseEd25519PubPEM(b []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("pubkey_pem is not valid PEM data")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("pubkey_pem is not a valid PKIX public key: " + err.Error())
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("only ed25519 public keys are supported")
	}
	return edPub, nil
}
