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
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/license"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/version"
)

// getLicenseHandler serves GET /api/v1/license. It evaluates expiry
// reminders and returns the current license plus those reminders.
// There is no control here that locks the site.
func getLicenseHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, reminders, err := license.Snapshot(r.Context(), &license.ControlPlane{Store: st}, time.Now())
		if err != nil {
			slog.Error("api: license", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"current":   current,
			"reminders": reminders,
		})
	}
}

// importLicenseHandler serves POST /api/v1/license/import. It verifies the
// detached ed25519 signature over the exact license JSON bytes and persists
// the license file. vendor_pub may be raw base64 (32-byte ed25519 key) or
// PEM-encoded PKIX public key; when omitted, a previously stored vendor key
// is reused.
func importLicenseHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LicenseJSON string `json:"license_json"`
			Signature   string `json:"signature"`
			VendorPub   string `json:"vendor_pub"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if len(req.LicenseJSON) == 0 {
			writeError(w, http.StatusBadRequest, "license_json is required")
			return
		}
		sig, err := decodeBase64Any(req.Signature)
		if err != nil || len(sig) == 0 {
			writeError(w, http.StatusBadRequest, "signature must be valid base64")
			return
		}
		pub, err := resolveLicenseVendorPub(r, st, req.VendorPub)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cp := &license.ControlPlane{Store: st}
		if err := license.Import(r.Context(), cp, []byte(req.LicenseJSON), sig, pub); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		current, reminders, err := license.Snapshot(r.Context(), cp, time.Now())
		if err != nil {
			slog.Error("api: license snapshot after import", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"current":   current,
			"reminders": reminders,
		})
	}
}

// exportActivationHandler serves GET /api/v1/license/activation-request:
// exports a site-CA-signed offline activation request document.
func exportActivationHandler(st *store.Store, ca *pki.CA) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ca == nil {
			writeError(w, http.StatusNotImplemented, "site CA not configured")
			return
		}
		data, err := license.ExportActivation(r.Context(), &license.ControlPlane{Store: st, CA: ca}, version.Version, time.Now())
		if err != nil {
			slog.Error("api: export license activation request", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="opsx-activation-request.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func resolveLicenseVendorPub(r *http.Request, st *store.Store, raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		stored, err := st.GetSetting(r.Context(), "license_vendor_pub")
		if errors.Is(err, store.ErrNotFound) || strings.TrimSpace(stored) == "" {
			return nil, errors.New("未配置授权公钥")
		}
		if err != nil {
			return nil, err
		}
		trimmed = stored
	}
	if strings.Contains(trimmed, "BEGIN ") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("授权公钥 PEM 无效")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("授权公钥 PEM 无效")
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("授权公钥必须是 Ed25519 公钥")
		}
		return key, nil
	}
	decoded, err := decodeBase64Any(trimmed)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("授权公钥无效（请提供 32 字节 Base64 或 PEM 格式 Ed25519 公钥）")
	}
	return ed25519.PublicKey(decoded), nil
}

func decodeBase64Any(s string) ([]byte, error) {
	cleaned := strings.Join(strings.Fields(s), "")
	if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(cleaned)
}
