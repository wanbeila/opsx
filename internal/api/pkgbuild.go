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
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgbuild"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	packageBuildModeDownload = "download"
	packageBuildModeImport   = "import"
)

// packageSourceRequest is the JSON body shared by validate and build.
// Field names stay on this struct; pkgbuild.Input has no JSON tags.
type packageSourceRequest struct {
	Manifest  string            `json:"manifest"`
	Lock      string            `json:"lock"`
	Templates map[string]string `json:"templates"`
	Scripts   map[string]string `json:"scripts"`
}

func (r packageSourceRequest) input() pkgbuild.Input {
	return pkgbuild.Input{
		Manifest:  r.Manifest,
		Lock:      r.Lock,
		Templates: r.Templates,
		Scripts:   r.Scripts,
	}
}

type packageSignRequest struct {
	KeyID    string `json:"key_id"`
	TOTPCode string `json:"totp_code"`
}

type buildPackageRequest struct {
	packageSourceRequest
	Mode string              `json:"mode"`
	Sign *packageSignRequest `json:"sign"`
}

type packageUsageView struct {
	Deployments []string `json:"deployments"`
	Adoptions   []string `json:"adoptions"`
	Bundles     []string `json:"bundles"`
}

type packageValidationView struct {
	Valid             bool              `json:"valid"`
	TargetID          string            `json:"target_id"`
	Errors            []string          `json:"errors"`
	MissingArtifacts  []string          `json:"missing_artifacts"`
	RenderedTemplates map[string]string `json:"rendered_templates"`
	HasScripts        bool              `json:"has_scripts"`
	ExistingStatus    string            `json:"existing_status"`
	UsedBy            packageUsageView  `json:"used_by"`
}

// validatePackageHandler serves POST /api/v1/packages/validate. A preview
// with missing artifacts is still 200. Content and path failures are 400.
// A store or context failure from ValidateAndPreview is 500.
func validatePackageHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req packageSourceRequest
		if !readPackageJSON(w, r, &req) {
			return
		}
		res, err := pkgbuild.ValidateAndPreview(r.Context(), st, req.input())
		if err != nil {
			slog.Error("api: validate package", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !res.Valid {
			writePackageValidationError(w, res)
			return
		}
		writeJSON(w, http.StatusOK, packageValidationViewFrom(res))
	}
}

// buildPackageHandler serves POST /api/v1/packages/build. mode is
// "download" or "import". sign is optional; when present the archive is
// signed with a managed key after a fresh TOTP code. The AuditLog
// middleware records package.build; this handler does not write an audit
// row and does not add the signing key to the trusted set.
func buildPackageHandler(im *pkgimport.Importer, st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req buildPackageRequest
		if !readPackageJSON(w, r, &req) {
			return
		}
		if req.Mode != packageBuildModeDownload && req.Mode != packageBuildModeImport {
			writeError(w, http.StatusBadRequest, `mode must be "download" or "import"`)
			return
		}
		if req.Sign != nil && strings.TrimSpace(req.Sign.KeyID) == "" {
			writeError(w, http.StatusBadRequest, "key_id is required")
			return
		}
		res, err := pkgbuild.ValidateAndPreview(r.Context(), st, req.input())
		if err != nil {
			slog.Error("api: validate package build", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !res.Valid {
			writePackageValidationError(w, res)
			return
		}
		archive, err := pkgbuild.BuildArchive(req.input())
		if err != nil {
			slog.Error("api: build package archive", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var sig []byte
		if req.Sign != nil {
			sig, err = signBuiltArchive(w, r, st, master, strings.TrimSpace(req.Sign.KeyID), strings.TrimSpace(req.Sign.TOTPCode), archive, req.Mode == packageBuildModeImport)
			if err != nil || sig == nil {
				return
			}
		}
		if req.Mode == packageBuildModeDownload {
			writeBuiltDownload(w, res.TargetID, archive, sig)
			return
		}
		if im == nil {
			writeError(w, http.StatusNotImplemented, "package import service not configured")
			return
		}
		p, err := im.ImportPackage(r.Context(), archive, sig)
		if err != nil {
			writeImportError(w, err)
			return
		}
		rec, err := st.GetPackage(r.Context(), p.ID())
		if err != nil {
			slog.Error("api: read back built package", "id", p.ID(), "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"package": newPackageSummaryView(rec)})
	}
}

// signBuiltArchive opens the managed key and signs archive. A nil signature
// with a nil error means the response was already written. GetSigningKey
// runs before TOTP so a missing key does not consume the code. Import
// checks trust before TOTP for the same reason: an untrusted key is
// rejected by ImportPackage, and that rejection must not burn the code.
func signBuiltArchive(w http.ResponseWriter, r *http.Request, st *store.Store, master seal.Key, keyID, code string, archive []byte, requireTrusted bool) ([]byte, error) {
	rec, err := st.GetSigningKey(r.Context(), keyID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "signing key not found")
		return nil, nil
	}
	if err != nil {
		slog.Error("api: get signing key", "key_id", keyID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, nil
	}
	if requireTrusted {
		trusted, trustErr := signingKeyTrusted(r.Context(), st, rec.KeyID)
		if trustErr != nil {
			slog.Error("api: check signing key trust", "key_id", rec.KeyID, "error", trustErr)
			writeError(w, http.StatusInternalServerError, "internal error")
			return nil, nil
		}
		if !trusted {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%s: %s", pkgimport.ErrUntrustedKey.Error(), rec.KeyID))
			return nil, nil
		}
	}
	if !verifyStepUpTOTP(w, r, st, master, code) {
		return nil, nil
	}
	priv, err := pkgsign.OpenPrivateKey(master, rec.KeyID, rec.PrivKeySealed)
	if err != nil {
		slog.Error("api: open signing key", "key_id", rec.KeyID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, err
	}
	openedPub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(openedPub, rec.PubKey) {
		slog.Error("api: signing key public key mismatch", "key_id", rec.KeyID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, errors.New("signing key public key mismatch")
	}
	sig, err := pkgsign.Sign(archive, priv)
	if err != nil {
		slog.Error("api: sign package", "key_id", rec.KeyID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, err
	}
	return sig, nil
}

func writeBuiltDownload(w http.ResponseWriter, pkgID string, archive, sig []byte) {
	payload := archive
	contentType := "application/gzip"
	name := pkgID + ".opsx"
	if sig != nil {
		packed, err := pkgbuild.BuildSignedZip(pkgID, archive, sig)
		if err != nil {
			slog.Error("api: pack signed package", "id", pkgID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		payload = packed
		contentType = "application/zip"
		name = pkgID + "-signed.zip"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", contentDispositionAttachment(name))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		slog.Error("api: write built package", "id", pkgID, "error", err)
	}
}

func writePackageValidationError(w http.ResponseWriter, res pkgbuild.ValidationResult) {
	msg := strings.Join(res.Errors, "; ")
	if msg == "" {
		msg = "invalid package"
	}
	writeError(w, http.StatusBadRequest, msg)
}

func packageValidationViewFrom(res pkgbuild.ValidationResult) packageValidationView {
	rendered := res.RenderedTemplates
	if rendered == nil {
		rendered = map[string]string{}
	}
	return packageValidationView{
		Valid:             res.Valid,
		TargetID:          res.TargetID,
		Errors:            stringList(res.Errors),
		MissingArtifacts:  stringList(res.MissingArtifacts),
		RenderedTemplates: rendered,
		HasScripts:        res.HasScripts,
		ExistingStatus:    string(res.ExistingStatus),
		UsedBy: packageUsageView{
			Deployments: stringList(res.UsedBy.Deployments),
			Adoptions:   stringList(res.UsedBy.Adoptions),
			Bundles:     stringList(res.UsedBy.Bundles),
		},
	}
}

func stringList(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// readPackageJSON reads a JSON body no larger than maxPackageUploadBytes.
// An oversized body is 400 before the JSON is decoded. false means the
// response was already written.
func readPackageJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPackageUploadBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusBadRequest, "request body exceeds the 256 MiB upload limit")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}
