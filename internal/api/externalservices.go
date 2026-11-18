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
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// externalSecretMask replaces secretRef output values in API responses.
// External-service secrets are write-only: registration accepts plaintext
// once, every later read shows the mask (spec 03 section 9.3, D-26).
const externalSecretMask = "******"

// registerExternalServiceRequest is the body of POST
// /api/v1/external-services. Manifest carries the ExternalService YAML
// text; Secrets maps each secretRef output name to its plaintext value
// (write-only: validated, sealed, never echoed or logged).
type registerExternalServiceRequest struct {
	Manifest string            `json:"manifest"`
	Secrets  map[string]string `json:"secrets"`
}

// externalServiceView is the JSON representation of a registered external
// service, returned bare by register/get and inside
// {"external_services":...} by list. Outputs keeps literal values and
// replaces every secretRef output with the mask; Health is the stored
// probe configuration rendered as a parsed object.
type externalServiceView struct {
	Name      string          `json:"name"`
	Provides  string          `json:"provides"`
	Version   string          `json:"version"`
	Outputs   json.RawMessage `json:"outputs"`
	Health    json.RawMessage `json:"health"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// newExternalServiceView converts a stored external service record to the
// masked API representation.
func newExternalServiceView(rec store.ExternalServiceRecord) externalServiceView {
	return externalServiceView{
		Name:      rec.Name,
		Provides:  rec.Provides,
		Version:   rec.Version,
		Outputs:   maskExternalOutputs(rec.Outputs),
		Health:    deploymentSection(rec.Health, "{}"),
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}
}

// maskExternalOutputs renders the stored outputs JSON with every secretRef
// output replaced by the mask. Literal outputs pass through unchanged; an
// empty or corrupt section falls back to {}.
func maskExternalOutputs(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return json.RawMessage("{}")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return json.RawMessage("{}")
	}
	for name, value := range m {
		if obj, ok := value.(map[string]any); ok {
			if ref, ok := obj["secretRef"].(string); ok && ref != "" {
				m[name] = externalSecretMask
			}
		}
	}
	blob, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage("{}")
	}
	return blob
}

// checkResultView is the snake_case JSON representation of an
// external.CheckResult, shared by the register failure body and the check
// endpoint.
type checkResultView struct {
	Reachable         bool     `json:"reachable"`
	DatabaseExists    bool     `json:"database_exists"`
	MissingPrivileges []string `json:"missing_privileges"`
	Error             string   `json:"error"`
}

// newCheckResultView converts a CheckResult, normalizing nil privileges to
// an empty array so clients always see a list.
func newCheckResultView(res external.CheckResult) checkResultView {
	privileges := res.MissingPrivileges
	if privileges == nil {
		privileges = []string{}
	}
	return checkResultView{
		Reachable:         res.Reachable,
		DatabaseExists:    res.DatabaseExists,
		MissingPrivileges: privileges,
		Error:             res.Error,
	}
}

// listExternalServicesHandler serves GET /api/v1/external-services: every
// registered service ordered by name with masked outputs, wrapped as
// {"external_services": [...]}. When no external service is configured the
// endpoint reports 501.
func listExternalServicesHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		records, err := svc.List(r.Context())
		if err != nil {
			slog.Error("api: list external services", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]externalServiceView, 0, len(records))
		for _, rec := range records {
			views = append(views, newExternalServiceView(rec))
		}
		writeJSON(w, http.StatusOK, map[string]any{"external_services": views})
	}
}

// registerExternalServiceHandler serves POST /api/v1/external-services:
// it parses the ExternalService manifest, validates the service with the
// supplied plaintext secrets (TCP probe plus postgres database/privilege
// checks) and only then seals and stores it. Success yields 201 with the
// bare masked record; a taken name yields 409; a parse or validation
// failure yields 400 with {"error":..., "check": CheckResult} and nothing
// is stored. When no external service is configured the endpoint reports
// 501.
//
// The AuditLog middleware already records externalservice.register for
// this route (masking the secrets field); the handler must not write an
// audit entry itself.
func registerExternalServiceHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		var req registerExternalServiceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		manifest := strings.TrimSpace(req.Manifest)
		if manifest == "" {
			writeError(w, http.StatusBadRequest, "manifest is required")
			return
		}
		es, err := pkgformat.ParseExternalService([]byte(manifest))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": err.Error(),
				"check": newCheckResultView(external.CheckResult{}),
			})
			return
		}
		res, err := svc.Register(r.Context(), es, req.Secrets)
		if err != nil {
			if errors.Is(err, store.ErrExternalServiceExists) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": err.Error(),
				"check": newCheckResultView(res),
			})
			return
		}
		rec, err := svc.Get(r.Context(), es.Metadata.Name)
		if err != nil {
			slog.Error("api: get registered external service", "name", es.Metadata.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, newExternalServiceView(rec))
	}
}

// getExternalServiceHandler serves GET /api/v1/external-services/{name}:
// the bare masked record. Unknown names yield 404. When no external
// service is configured the endpoint reports 501.
func getExternalServiceHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		rec, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "external service not found")
			return
		}
		if err != nil {
			slog.Error("api: get external service", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newExternalServiceView(rec))
	}
}

// deleteExternalServiceHandler serves DELETE
// /api/v1/external-services/{name}: success yields 204, unknown names 404.
// Sealed secrets under dep:ext:<name>:* are retained (sitesecret exposes no
// deletion). When no external service is configured the endpoint reports
// 501.
//
// The AuditLog middleware already records externalservice.delete for this
// route; the handler must not write an audit entry itself.
func deleteExternalServiceHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if err := svc.Delete(r.Context(), name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "external service not found")
				return
			}
			slog.Error("api: delete external service", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkExternalServiceHandler serves POST
// /api/v1/external-services/{name}/check: it revalidates the registered
// service on demand (decrypting its secretRef outputs first) without
// modifying the record. The CheckResult is returned with 200 even when the
// probe fails — reachable/error carry the outcome. Unknown names yield
// 404; a corrupt stored record yields 500. When no external service is
// configured the endpoint reports 501.
func checkExternalServiceHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		res, err := svc.Check(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "external service not found")
			return
		}
		if err != nil && !res.Reachable && res.Error == "" {
			slog.Error("api: check external service", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, newCheckResultView(res))
	}
}

// externalServiceSQLScriptHandler serves GET
// /api/v1/external-services/{name}/sql-script?consumers=a,b: it generates
// the database provisioning script (one database and account per consumer)
// for the customer DBA to execute with an administrator account. The
// consumers query parameter is a required comma-separated list. Success
// yields 200 {"script":...}; missing or invalid consumers and unsupported
// provides yield 400; unknown names 404. When no external service is
// configured the endpoint reports 501.
func externalServiceSQLScriptHandler(svc *external.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "external service not configured")
			return
		}
		name := chi.URLParam(r, "name")
		rec, err := svc.Get(r.Context(), name)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "external service not found")
			return
		}
		if err != nil {
			slog.Error("api: get external service for sql script", "name", name, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var consumers []string
		for _, c := range strings.Split(r.URL.Query().Get("consumers"), ",") {
			if c = strings.TrimSpace(c); c != "" {
				consumers = append(consumers, c)
			}
		}
		if len(consumers) == 0 {
			writeError(w, http.StatusBadRequest, "consumers is required (comma-separated list)")
			return
		}
		script, err := external.SQLScript(rec.Provides, consumers)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"script": script})
	}
}
