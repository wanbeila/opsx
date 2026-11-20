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
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// siteSecretView is the JSON representation of one secret's metadata
// (sitesecret.Meta): never a value. Name is the storage name
// ("site:<siteKey>" or "dep:<deploymentID>:<param>"); RotatedAt is null
// when the secret was never rotated.
type siteSecretView struct {
	Name        string     `json:"name"`
	Generate    string     `json:"generate"`
	Immutable   bool       `json:"immutable"`
	Dual        bool       `json:"dual"`
	HasPrevious bool       `json:"has_previous"`
	CreatedAt   time.Time  `json:"created_at"`
	RotatedAt   *time.Time `json:"rotated_at"`
}

// newSiteSecretView converts a Meta to the API representation.
func newSiteSecretView(mt sitesecret.Meta) siteSecretView {
	view := siteSecretView{
		Name:        mt.Name,
		Generate:    mt.Generate,
		Immutable:   mt.Immutable,
		Dual:        mt.Dual,
		HasPrevious: mt.HasPrevious,
		CreatedAt:   mt.CreatedAt,
	}
	if !mt.RotatedAt.IsZero() {
		rotated := mt.RotatedAt
		view.RotatedAt = &rotated
	}
	return view
}

// listSiteSecretsHandler serves GET /api/v1/site-secrets: metadata for
// every site- and instance-level secret, wrapped as {"secrets": [...]}.
// Values are never included. When no sitesecret service is configured the
// endpoint reports 501.
func listSiteSecretsHandler(svc *sitesecret.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "sitesecret service not configured")
			return
		}
		metas, err := svc.ListMeta(r.Context())
		if err != nil {
			slog.Error("api: list site secrets", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]siteSecretView, 0, len(metas))
		for _, mt := range metas {
			views = append(views, newSiteSecretView(mt))
		}
		writeJSON(w, http.StatusOK, map[string]any{"secrets": views})
	}
}

// rotateSiteSecretHandler serves POST /api/v1/site-secrets/{key}/rotate:
// it generates a fresh value for the rotate:dual site secret, demoting the
// old current value to previous (kept until clear-previous). Success
// yields 204; unknown keys yield 404; immutable, non-dual or user-provided
// secrets yield 400. When no sitesecret service is configured the endpoint
// reports 501.
//
// The AuditLog middleware already records sitesecret.rotate for this
// route; the handler must not write an audit entry itself.
func rotateSiteSecretHandler(svc *sitesecret.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "sitesecret service not configured")
			return
		}
		key := chi.URLParam(r, "key")
		if !requireReadyApproval(w, r, st, "site_secret.rotate", key) {
			return
		}
		if err := svc.Rotate(r.Context(), key); err != nil {
			writeSiteSecretError(w, "rotate site secret", key, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// clearPreviousSiteSecretHandler serves POST
// /api/v1/site-secrets/{key}/clear-previous: it drops the previous value
// after all consumers confirmed the rotation. Idempotent; success yields
// 204 and unknown keys 404. When no sitesecret service is configured the
// endpoint reports 501.
//
// The AuditLog middleware already records sitesecret.clear_previous for
// this route; the handler must not write an audit entry itself.
func clearPreviousSiteSecretHandler(svc *sitesecret.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "sitesecret service not configured")
			return
		}
		key := chi.URLParam(r, "key")
		if !requireReadyApproval(w, r, st, "site_secret.clear_previous", key) {
			return
		}
		if err := svc.ClearPrevious(r.Context(), key); err != nil {
			writeSiteSecretError(w, "clear site secret previous", key, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// writeSiteSecretError maps sitesecret service errors to HTTP statuses:
// unknown secret → 404, immutable/not-rotatable/invalid scope → 400,
// missing master key or anything else → 500 (fail closed, never leak).
func writeSiteSecretError(w http.ResponseWriter, op, key string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "site secret not found")
	case errors.Is(err, sitesecret.ErrImmutable),
		errors.Is(err, sitesecret.ErrNotRotatable),
		errors.Is(err, sitesecret.ErrInvalidScope):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("api: "+op, "key", key, "error", err)
		if errors.Is(err, seal.ErrNoMasterKey) {
			writeError(w, http.StatusInternalServerError, "no master key available")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
