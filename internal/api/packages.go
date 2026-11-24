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
	"os"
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

// maxLargeUploadBytes caps a streaming artifact or bundle upload. It is a
// package variable so tests can exercise the limit with a tiny threshold;
// production stays at 10 GiB. The handler copies at most one extra byte of
// the file or bundle part. Past that it closes the request body and
// returns 413 without reading the rest of that part or any later part.
// multipart.Part.Close is not called on an oversized part: Close reads
// through to the next boundary.
var maxLargeUploadBytes int64 = 10 << 30 // 10 GiB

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
// metadata together with the original package.yaml (manifest),
// artifacts.lock (lock) YAML text, the decoded templates map and the
// deployments, adoptions and bundles that reference the package.
// Unknown ids yield 404. templates is always an object and used_by
// lists are always arrays.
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
		templates, err := packageTemplates(p)
		if err != nil {
			slog.Error("api: decode package templates", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if templates == nil {
			templates = map[string]string{}
		}
		usage, err := st.PackageUsage(r.Context(), id)
		if err != nil {
			slog.Error("api: package usage", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"package":   newPackageSummaryView(p),
			"manifest":  string(p.Manifest),
			"lock":      string(p.Lock),
			"templates": templates,
			"used_by": map[string]any{
				"deployments": nonNilStrings(usage.Deployments),
				"adoptions":   nonNilStrings(usage.Adoptions),
				"bundles":     nonNilStrings(usage.Bundles),
			},
		})
	}
}

// deletePackageHandler serves DELETE /api/v1/packages/{id}. A missing
// package is 404. Builtin packages are rejected with 400. A package
// referenced by a deployment, adoption or product bundle is 409 and the
// error names those blockers. Success is 204.
//
// The AuditLog middleware already records package.delete for this route;
// the handler must not write an audit entry itself.
func deletePackageHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		p, err := st.GetPackage(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			slog.Error("api: get package for delete", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if p.Trust == "builtin" {
			writeError(w, http.StatusBadRequest, "builtin packages cannot be deleted")
			return
		}
		usage, err := st.PackageUsage(r.Context(), id)
		if err != nil {
			slog.Error("api: package usage for delete", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if usage.InUse() {
			writeError(w, http.StatusConflict, packageInUseMessage(usage))
			return
		}
		if err := st.DeletePackage(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "package not found")
				return
			}
			slog.Error("api: delete package", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// packageInUseMessage names the deployments, adoptions and bundles that
// block deleting a package.
func packageInUseMessage(u store.PackageUsage) string {
	refs := make([]string, 0, len(u.Deployments)+len(u.Adoptions)+len(u.Bundles))
	for _, name := range u.Deployments {
		refs = append(refs, "deployment "+name)
	}
	for _, name := range u.Adoptions {
		refs = append(refs, "adoption "+name)
	}
	for _, name := range u.Bundles {
		refs = append(refs, "bundle "+name)
	}
	return "package is in use: " + strings.Join(refs, ", ")
}

// nonNilStrings returns s, or an empty slice when s is nil, so JSON
// encoding emits [] rather than null.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// listArtifactsHandler serves GET /api/v1/artifacts: artifact metadata
// (newest first). When no artifact service is configured the endpoint
// reports 501. The server mounts this router on the exact path so
// ServeMux does not 301-redirect it to the mTLS download subtree.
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
// handler. The control plane no longer mounts it: the exact path
// "/api/v1/artifacts" is served by NewRouter so POST reaches the upload
// handler, and only GET/HEAD under "/api/v1/artifacts/" stay on the mTLS
// downloader. Only GET is served here; other methods yield 405. Reads
// are not audited.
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

// writeImportError maps an import failure to a response. Overwriting a
// builtin package or one in runtime use (pkgimport.ErrPackageProtected)
// is 409. Every other error produced by the import pipeline itself
// (unsafe archive, signature rejection, format/template validation,
// missing lock artifacts, tampered bundles — the pkgimport/pkgsign
// sentinels included) is a client error and yields 400 with the original
// message. Storage failures surface as "store:" prefixed errors from
// internal/store and yield 500 instead.
func writeImportError(w http.ResponseWriter, err error) {
	if errors.Is(err, pkgimport.ErrPackageProtected) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if strings.HasPrefix(err.Error(), "store:") {
		slog.Error("api: import package storage failure", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// uploadArtifactHandler serves POST /api/v1/artifacts: a multipart body
// with a required "file" part and an optional "name" field. The file is
// streamed, bounded by maxLargeUploadBytes. Success is 200 with the
// stored artifact and whether the bytes were already present. An empty
// file is 400, an overflow is 413, and a missing artifact service is 501.
// The optional name wins over the part filename; the first upload's name
// is kept when the same bytes are uploaded again.
//
// The AuditLog middleware already records artifact.upload for this route;
// the handler must not write an audit entry itself.
func uploadArtifactHandler(arts *artifact.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if arts == nil {
			writeError(w, http.StatusNotImplemented, "artifact service not configured")
			return
		}
		mr, err := r.MultipartReader()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
			return
		}
		var (
			name     string
			fileName string
			tmp      *os.File
			n        int64
			sawFile  bool
		)
		defer func() {
			if tmp != nil {
				tmp.Close()
				os.Remove(tmp.Name())
			}
		}()
	parts:
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
				return
			}
			switch part.FormName() {
			case "name":
				b, readErr := io.ReadAll(io.LimitReader(part, 1<<20+1))
				if readErr != nil {
					abandonRequestBody(r)
					writeError(w, http.StatusBadRequest, "invalid name field: "+readErr.Error())
					return
				}
				if int64(len(b)) > 1<<20 {
					abandonRequestBody(r)
					writeError(w, http.StatusBadRequest, "name field is too large")
					return
				}
				_ = part.Close()
				name = strings.TrimSpace(string(b))
			case "file":
				if sawFile {
					abandonRequestBody(r)
					break parts
				}
				sawFile = true
				fileName = part.FileName()
				tmp, err = os.CreateTemp("", "opsx-upload-artifact-*")
				if err != nil {
					abandonRequestBody(r)
					slog.Error("api: create artifact upload temp", "error", err)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
				copied, overflow, readErr := copyLimited(tmp, part, maxLargeUploadBytes)
				if readErr != nil {
					abandonRequestBody(r)
					slog.Error("api: read artifact upload", "error", readErr)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
				n = copied
				if overflow {
					abandonRequestBody(r)
					writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds the 10 GiB limit")
					return
				}
				_ = part.Close()
			default:
				if err := discardBounded(part, r, 1<<20); err != nil {
					writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
					return
				}
			}
		}
		if !sawFile {
			writeError(w, http.StatusBadRequest, "multipart field file is required")
			return
		}
		if n == 0 {
			writeError(w, http.StatusBadRequest, artifact.ErrEmpty.Error())
			return
		}
		if n > maxLargeUploadBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds the 10 GiB limit")
			return
		}
		if name == "" {
			name = fileName
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			slog.Error("api: rewind artifact upload", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		meta, dedup, err := arts.PutDedup(r.Context(), name, tmp)
		if err != nil {
			if errors.Is(err, artifact.ErrEmpty) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			slog.Error("api: store artifact", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"artifact": artifactView{
				SHA256:    meta.SHA256,
				Size:      meta.Size,
				Name:      meta.Name,
				CreatedAt: meta.CreatedAt,
			},
			"deduplicated": dedup,
		})
	}
}

// deleteArtifactHandler serves DELETE /api/v1/artifacts/{sha256}. An
// invalid or missing digest is 404. A digest still named by a package
// lock is 409 and the error lists those package ids. Success removes the
// metadata and the content file and yields 204.
//
// The AuditLog middleware already records artifact.delete for this route;
// the handler must not write an audit entry itself.
func deleteArtifactHandler(st *store.Store, arts *artifact.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sha := chi.URLParam(r, "sha256")
		if !canonicalSHA256(sha) {
			writeError(w, http.StatusNotFound, "artifact not found")
			return
		}
		if arts == nil {
			writeError(w, http.StatusNotImplemented, "artifact service not configured")
			return
		}
		refs, err := st.ArtifactReferrers(r.Context(), sha)
		if err != nil {
			slog.Error("api: artifact referrers", "sha256", sha, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if len(refs) > 0 {
			writeError(w, http.StatusConflict, "artifact is referenced by packages: "+strings.Join(refs, ", "))
			return
		}
		if err := arts.Delete(r.Context(), sha); err != nil {
			if errors.Is(err, artifact.ErrNotFound) {
				writeError(w, http.StatusNotFound, "artifact not found")
				return
			}
			slog.Error("api: delete artifact", "sha256", sha, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// importBundleHandler serves POST /api/v1/bundles/import: a multipart body
// with a required "bundle" part (an offline bundle .tar). The part is
// streamed to a temporary file, bounded by maxLargeUploadBytes, then
// imported. Success is 200 with the product bundle name and version
// (null when the tar has no kind: Bundle manifest) and the imported
// package summaries. An empty part is 400, an overflow is 413, and a
// missing importer is 501.
//
// The AuditLog middleware already records bundle.import for this route;
// the handler must not write an audit entry itself.
func importBundleHandler(im *pkgimport.Importer, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if im == nil {
			writeError(w, http.StatusNotImplemented, "package import service not configured")
			return
		}
		mr, err := r.MultipartReader()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
			return
		}
		var (
			tmp     *os.File
			n       int64
			sawFile bool
		)
		defer func() {
			if tmp != nil {
				tmp.Close()
				os.Remove(tmp.Name())
			}
		}()
	parts:
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
				return
			}
			if part.FormName() != "bundle" {
				if err := discardBounded(part, r, 1<<20); err != nil {
					writeError(w, http.StatusBadRequest, "invalid multipart form: "+err.Error())
					return
				}
				continue
			}
			if sawFile {
				abandonRequestBody(r)
				break parts
			}
			sawFile = true
			tmp, err = os.CreateTemp("", "opsx-upload-bundle-*.tar")
			if err != nil {
				abandonRequestBody(r)
				slog.Error("api: create bundle upload temp", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			copied, overflow, readErr := copyLimited(tmp, part, maxLargeUploadBytes)
			if readErr != nil {
				abandonRequestBody(r)
				slog.Error("api: read bundle upload", "error", readErr)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			n = copied
			if overflow {
				abandonRequestBody(r)
				writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds the 10 GiB limit")
				return
			}
			_ = part.Close()
		}
		if !sawFile {
			writeError(w, http.StatusBadRequest, "multipart field bundle is required")
			return
		}
		if n == 0 {
			writeError(w, http.StatusBadRequest, "empty bundle")
			return
		}
		if n > maxLargeUploadBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds the 10 GiB limit")
			return
		}
		if err := tmp.Close(); err != nil {
			slog.Error("api: close bundle upload", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		bundle, pkgs, err := im.ImportBundleProduct(r.Context(), tmp.Name())
		if err != nil {
			writeImportError(w, err)
			return
		}
		views := make([]packageSummaryView, 0, len(pkgs))
		for _, p := range pkgs {
			rec, err := st.GetPackage(r.Context(), p.ID())
			if err != nil {
				slog.Error("api: read back imported bundle package", "id", p.ID(), "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, newPackageSummaryView(rec))
		}
		var bundleSummary any
		if bundle != nil {
			bundleSummary = map[string]string{
				"name":    bundle.Metadata.Name,
				"version": bundle.Metadata.Version,
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"bundle":   bundleSummary,
			"packages": views,
		})
	}
}

// copyLimited copies at most limit+1 bytes from src to dst. overflow is
// set when src still had data after limit bytes, so the caller can tell
// an exact-limit body from one that is too large without reading further.
func copyLimited(dst io.Writer, src io.Reader, limit int64) (n int64, overflow bool, err error) {
	n, err = io.Copy(dst, io.LimitReader(src, limit+1))
	if err != nil {
		return n, false, err
	}
	return n, n > limit, nil
}

// abandonRequestBody closes the request body so the unread remainder of a
// multipart upload is dropped. Do not also Close the multipart.Part: that
// reads until the next boundary.
func abandonRequestBody(r *http.Request) {
	if r != nil && r.Body != nil {
		_ = r.Body.Close()
	}
}

// discardBounded drops a non-file part, reading at most limit+1 bytes.
// A longer part closes the request body and is not drained. A part that
// fits is Closed, which is then a no-op because it is already at EOF.
func discardBounded(part io.ReadCloser, r *http.Request, limit int64) error {
	_, overflow, err := copyLimited(io.Discard, part, limit)
	if err != nil {
		abandonRequestBody(r)
		return err
	}
	if overflow {
		abandonRequestBody(r)
		return errors.New("multipart part is too large")
	}
	_ = part.Close()
	return nil
}

// canonicalSHA256 reports whether s is 64 lowercase hex characters.
func canonicalSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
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
