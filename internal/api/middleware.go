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
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// maxAuditBodyBytes caps how much of a request body is captured for the
// audit params field. The handler still receives the full body.
const maxAuditBodyBytes = 64 << 10 // 64 KiB

// sessionContextKey is the context key under which SessionAuth stores the
// authenticated session.
type sessionContextKey struct{}

// SessionFromContext returns the session authenticated by SessionAuth, or
// nil when the request carries no valid session (e.g. the login route).
func SessionFromContext(ctx context.Context) *auth.Session {
	sess, _ := ctx.Value(sessionContextKey{}).(*auth.Session)
	return sess
}

// isPublicAuthPath reports routes that must be reachable without a
// session or a CSRF cookie. An empty issuer or LDAP URL makes the
// corresponding handler answer 404; the route stays mounted so a later
// settings change does not require a restart, and password login is
// unchanged.
func isPublicAuthPath(path string) bool {
	switch path {
	case loginPath, loginTotpPath, initPath, externalAuthPath, oidcStartPath, oidcCallbackPath, ldapLoginPath:
		return true
	default:
		return false
	}
}

// SessionAuth authenticates requests via the opsx_session cookie: it
// loads the session, rejects expired sessions (absolute lifetime) and
// sessions idle beyond idleTimeout, and refreshes LastActiveAt on every
// accepted request. Failures produce 401. The login and init routes are
// exempt so unauthenticated clients can sign in and bootstrap the first
// admin account.
func SessionAuth(st *store.Store, idleTimeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isPublicAuthPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			cookie, err := r.Cookie(auth.SessionCookieName)
			if err != nil || cookie.Value == "" {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			sess, err := auth.GetSession(r.Context(), st, cookie.Value)
			if errors.Is(err, auth.ErrSessionInvalid) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			if idleTimeout > 0 && time.Since(sess.LastActiveAt) > idleTimeout {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if err := sess.Touch(r.Context(), st); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			ctx := context.WithValue(r.Context(), sessionContextKey{}, sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CSRF protects mutating requests (POST/PUT/PATCH/DELETE) with the
// double submit cookie pattern: the X-CSRF-Token header must match the
// _csrf cookie. Failures produce 403. Safe methods and the login and
// init routes are exempt (neither has a CSRF cookie yet). When enabled
// is false the middleware is a pass-through.
func CSRF(enabled bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !enabled || !isMutatingMethod(r.Method) || isPublicAuthPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			var cookieValue string
			if cookie, err := r.Cookie(auth.CSRFCookieName); err == nil {
				cookieValue = cookie.Value
			}
			if !auth.ValidateCSRF(cookieValue, r.Header.Get(auth.CSRFHeaderName)) {
				writeError(w, http.StatusForbidden, "csrf token missing or invalid")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// auditActions maps mutating routes to their audit action names. Login,
// logout and init are absent on purpose: their handlers write their own
// audit entries with success/failure semantics, and the middleware skips
// those routes to avoid double records. The same applies to the routes
// in handlerOwnedAuditRoutes. Handlers for the routes listed here must
// NOT write audit entries themselves.
var auditActions = map[string]string{
	"POST /api/v1/tokens":                                          "token.create",
	"DELETE /api/v1/tokens/{id}":                                   "token.delete",
	"DELETE /api/v1/nodes/{id}":                                    "node.delete",
	"POST /api/v1/agents/upgrade":                                  "agent.upgrade",
	"POST /api/v1/tasks":                                           "task.create",
	"POST /api/v1/tasks/{id}/cancel":                               "task.cancel",
	"POST /api/v1/baseline/apply":                                  "baseline.apply",
	"POST /api/v1/packages/import":                                 "package.import",
	"DELETE /api/v1/packages/{id}":                                 "package.delete",
	"POST /api/v1/artifacts":                                       "artifact.upload",
	"DELETE /api/v1/artifacts/{sha256}":                            "artifact.delete",
	"POST /api/v1/bundles/import":                                  "bundle.import",
	"POST /api/v1/deployments":                                     "deployment.create",
	"DELETE /api/v1/deployments/{id}":                              "deployment.delete",
	"POST /api/v1/deployments/{id}/deploy":                         "deployment.deploy",
	"DELETE /api/v1/deployments/{id}/patches/*":                    "drift.patch_delete",
	"POST /api/v1/drift/check-now":                                 "drift.check",
	"POST /api/v1/drift/{id}/accept":                               "drift.accept",
	"POST /api/v1/drift/{id}/overwrite":                            "drift.overwrite",
	"POST /api/v1/products/install":                                "product.install",
	"DELETE /api/v1/products/{name}":                               "product.delete",
	"POST /api/v1/products/{name}/upgrade":                         "product.upgrade",
	"POST /api/v1/products/{name}/resume":                          "product.resume",
	"POST /api/v1/products/{name}/components/{component}/rollback": "product.rollback",
	"POST /api/v1/gateway-routes":                                  "gatewayroute.register",
	"DELETE /api/v1/gateway-routes/{name}":                         "gatewayroute.delete",
	"POST /api/v1/config-groups":                                   "configgroup.create",
	"PUT /api/v1/config-groups/{name}":                             "configgroup.update",
	"DELETE /api/v1/config-groups/{name}":                          "configgroup.delete",
	"POST /api/v1/config-groups/{name}/apply":                      "configgroup.apply",
	"POST /api/v1/external-services":                               "externalservice.register",
	"DELETE /api/v1/external-services/{name}":                      "externalservice.delete",
	"POST /api/v1/site-secrets/{key}/rotate":                       "sitesecret.rotate",
	"POST /api/v1/site-secrets/{key}/clear-previous":               "sitesecret.clear_previous",
	"POST /api/v1/trusted-keys":                                    "trustedkey.add",
	"DELETE /api/v1/trusted-keys/{key_id}":                         "trustedkey.remove",
	"POST /api/v1/signing-keys":                                    "signingkey.create",
	"DELETE /api/v1/signing-keys/{key_id}":                         "signingkey.delete",
	"POST /api/v1/packages/sign":                                   "package.sign",
	"POST /api/v1/packages/build":                                  "package.build",
	"POST /api/v1/catalog/apps":                                    "catalog.app_create",
	"POST /api/v1/backup":                                          "backup.create",
	"POST /api/v1/instance-backups/schedules":                      "instancebackup.schedule_save",
	"DELETE /api/v1/instance-backups/schedules/{id}":               "instancebackup.schedule_delete",
	"POST /api/v1/instance-backups/schedules/{id}/run":             "instancebackup.run",
	"POST /api/v1/instance-backups/{id}/verify":                    "instancebackup.verify",
	"POST /api/v1/instance-backups/{id}/restore":                   "instancebackup.restore",
	"POST /api/v1/license/import":                                  "license.import",
	"POST /api/v1/relay-groups":                                    "relaygroup.upsert",
	"DELETE /api/v1/relay-groups/{name}":                           "relaygroup.delete",
	"POST /api/v1/api-tokens":                                      "apitoken.create",
	"DELETE /api/v1/api-tokens/{id}":                               "apitoken.delete",
	"POST /api/v1/port-forwards":                                   "portforward.create",
	"DELETE /api/v1/port-forwards/{id}":                            "portforward.delete",
	"DELETE /api/v1/ssh-tunnels/{id}":                              "sshtunnel.delete",
	"PUT /api/v1/settings":                                         "settings.update",
	"POST /api/v1/separation/enable":                               "separation.enable",
	"POST /api/v1/adoptions":                                       "adoption.create",
	"POST /api/v1/adoptions/{name}/advance":                        "adoption.advance",
	"POST /api/v1/adoptions/{name}/abort":                          "adoption.abort",
	"POST /api/v1/users":                                           "user.create",
	"POST /api/v1/vendor-accounts":                                 "vendor.assist",
	"PATCH /api/v1/users/{username}":                               "user.update",
	"POST /api/v1/auth/totp/begin":                                 "user.totp_begin",
	"POST /api/v1/auth/totp/confirm":                               "user.totp_confirm",
	"POST /api/v1/auth/totp/disable":                               "user.totp_disable",
	"POST /api/v1/users/{username}/totp/reset":                     "user.totp_reset",
	"POST /api/v1/totp/policy":                                     "totp.policy",
	"POST /api/v1/audit/verify":                                    "audit.verify",
	"POST /api/v1/approvals":                                       "approval.request",
	"POST /api/v1/approvals/{id}/approve":                          "approval.approve",
	"POST /api/v1/approvals/{id}/reject":                           "approval.reject",
	"PUT /api/v1/approvals/policy":                                 "approval.policy",
}

// handlerOwnedAuditRoutes lists mutating routes whose handlers write
// their own audit entries with details richer than the captured request
// body (product.confirm_backup records the operator explicitly alongside
// backup_id/component, D-35). Like the login/logout/init exemptions, the
// middleware skips them to avoid double records.
var handlerOwnedAuditRoutes = map[string]bool{
	"POST /api/v1/products/{name}/confirm-backup": true,
	"POST /api/v1/commands":                       true,
	// file.distribute records path and sha256 only; the request body
	// also carries the file bytes, which must not be audited.
	"POST /api/v1/files": true,
	// ssh-tunnels records host/user/port only; passwords and private keys
	// must never enter the audit log.
	"POST /api/v1/ssh-tunnels":           true,
	"POST /api/v1/ssh-tunnels/bootstrap": true,
	// SSH node management & agent mode transitions carry SSH credentials
	// that must never enter the audit log.
	"POST /api/v1/nodes/ssh":                 true,
	"PUT /api/v1/nodes/{id}/ssh":             true,
	"POST /api/v1/nodes/{id}/test-ssh":       true,
	"POST /api/v1/nodes/{id}/install-agent":  true,
	"POST /api/v1/nodes/{id}/uninstall-agent": true,
	// Deploy & preview / SSH compose inspection may carry one-shot ssh_credentials
	// or secret params; deployHandler writes a redacted package.deploy audit entry.
	"POST /api/v1/packages/deploy":                true,
	"POST /api/v1/packages/deploy/preview":        true,
	"POST /api/v1/nodes/{id}/ssh-compose/status":  true,
	"POST /api/v1/nodes/{id}/ssh-compose/logs":    true,
	// Deployment lifecycle actions, SSH upgrade/rollback, and SSH status sync may carry
	// one-shot ssh_credentials; handlers write redacted audit entries directly.
	"POST /api/v1/deployments/{id}/upgrade":     true,
	"POST /api/v1/deployments/{id}/rollback":    true,
	"POST /api/v1/deployments/{id}/actions":     true,
	"POST /api/v1/deployments/{id}/sync-status": true,
	// container registries carry pull passwords that must never be audited.
	"POST /api/v1/registries":        true,
	"PUT /api/v1/registries/{id}":    true,
	"DELETE /api/v1/registries/{id}": true,
	// store submission review, offline store export/import & catalog edits write structured audit logs.
	"POST /api/v1/store/submissions/{id}/approve": true,
	"POST /api/v1/store/submissions/{id}/reject":  true,
	"POST /api/v1/store/offline/export":           true,
	"POST /api/v1/store/offline/import":           true,
	"PUT /api/v1/catalog/apps/{id}":               true,
	// Delivery bundle export & push-only distribution may carry secret params
	// or one-shot ssh_credentials; handlers write redacted deliver.* audits.
	"POST /api/v1/catalog/apps/{id}/delivery-bundle": true,
	"POST /api/v1/packages/push-bundle":              true,
}

// handlerOwnsAudit reports whether the matched route's handler writes
// the audit entry itself. Chi finalizes the route pattern during
// routing, so the lookup must run after next.ServeHTTP (like auditAction).
func handlerOwnsAudit(r *http.Request) bool {
	rc := chi.RouteContext(r.Context())
	if rc == nil {
		return false
	}
	return handlerOwnedAuditRoutes[r.Method+" "+rc.RoutePattern()]
}

// AuditLog appends an audit record after each mutating request completes
// (spec §11: login plus all mutating API calls; reads are not audited).
// The actor comes from the authenticated session, the source IP from
// X-Forwarded-For or RemoteAddr, the action from the route name, and the
// params from the request body with secret fields masked. Login and
// logout are skipped because their handlers own those audit entries.
//
// A failing audit write is logged but does not alter the response: the
// handler has already run by then.
func AuditLog(st *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutatingMethod(r.Method) || r.URL.Path == loginPath || r.URL.Path == loginTotpPath || r.URL.Path == logoutPath || r.URL.Path == initPath || r.URL.Path == ldapLoginPath {
				next.ServeHTTP(w, r)
				return
			}

			// Capture a bounded prefix of the body for the audit params,
			// then hand the full stream back to the handler.
			prefix, err := io.ReadAll(io.LimitReader(r.Body, maxAuditBodyBytes+1))
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), r.Body))
			paramsBody := prefix
			if len(paramsBody) > maxAuditBodyBytes {
				paramsBody = paramsBody[:maxAuditBodyBytes]
			}

			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)

			// Handler-owned routes already wrote their own audit entry
			// (with richer details than the request body); skip them to
			// avoid double records.
			if handlerOwnsAudit(r) {
				return
			}

			actor := "anonymous"
			if sess := SessionFromContext(r.Context()); sess != nil {
				actor = sess.Username
			}
			action := auditAction(r)
			entry := audit.Entry{
				Timestamp:  time.Now(),
				Actor:      actor,
				SourceIP:   sourceIP(r),
				Action:     action,
				TargetType: targetType(action),
				TargetID:   auditTargetID(r),
				Params:     maskSecrets(paramsBody),
				Result:     auditResult(rec.status),
			}
			if err := audit.Log(r.Context(), st, entry); err != nil {
				slog.Error("api: write audit log", "action", action, "error", err)
			}
		})
	}
}

// rejectEnrollSession limits a session that still has to bind TOTP to
// the enrollment routes. A full session is unchanged.
func rejectEnrollSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := SessionFromContext(r.Context())
		if sess != nil && sess.Purpose == "enroll" && !enrollSessionAllowed(r) {
			writeError(w, http.StatusForbidden, "totp enrollment required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func enrollSessionAllowed(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v1/auth/me",
		"POST /api/v1/auth/logout",
		"GET /api/v1/auth/totp",
		"POST /api/v1/auth/totp/begin",
		"POST /api/v1/auth/totp/confirm",
		"GET /api/v1/totp/policy":
		return true
	default:
		return false
	}
}

// requestLogger logs one line per request via slog.
func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("api request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration", time.Since(start),
		)
	})
}

// statusRecorder captures the response status code for logging/audit.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// isMutatingMethod reports whether the method changes server state and
// therefore needs CSRF protection and auditing.
func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// auditAction resolves the audit action name from the matched route
// pattern. Unmapped mutating routes fall back to "method pattern" so they
// are still recorded truthfully.
func auditAction(r *http.Request) string {
	key := r.Method + " " + r.URL.Path
	if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
		key = r.Method + " " + rc.RoutePattern()
	}
	if action, ok := auditActions[key]; ok {
		return action
	}
	return strings.ToLower(key)
}

// auditTargetID picks the resource identifier from the matched route:
// most routes use {id}, config groups and external services use {name},
// site secrets use {key}, signing and trusted keys use {key_id}, and
// artifact deletion uses {sha256}. Routes without any of them (e.g.
// collection creates) record an empty target.
func auditTargetID(r *http.Request) string {
	for _, param := range []string{"id", "name", "key", "key_id", "username", "sha256"} {
		if v := chi.URLParam(r, param); v != "" {
			return v
		}
	}
	return ""
}

// targetType derives the audit target type from the action's resource
// prefix ("node.delete" → "node").
func targetType(action string) string {
	if i := strings.IndexByte(action, '.'); i > 0 {
		return action[:i]
	}
	return ""
}

// clientIPContextKey stores the validated client IP computed by RealIP.
type clientIPContextKey struct{}

// ParseTrustedProxies parses a list of IP addresses or CIDR ranges (comma- or
// element-separated) into netip.Prefixes for RealIP validation.
func ParseTrustedProxies(raw []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			s := strings.TrimSpace(part)
			if s == "" {
				continue
			}
			if strings.Contains(s, "/") {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return nil, err
				}
				out = append(out, p.Masked())
				continue
			}
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out, nil
}

func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func peerAddr(remoteAddr string) (netip.Addr, string) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr, addr.String()
	}
	return netip.Addr{}, host
}

// resolveClientIP computes the client IP from RemoteAddr and, only when the
// immediate peer belongs to trusted proxies, walks X-Forwarded-For right-to-left
// to return the right-most untrusted hop (or X-Real-IP when XFF is absent).
func resolveClientIP(r *http.Request, trusted []netip.Prefix) string {
	peer, rawPeer := peerAddr(r.RemoteAddr)
	if len(trusted) == 0 || !ipInPrefixes(peer, trusted) {
		return rawPeer
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		var fallback string
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			addr, err := netip.ParseAddr(cand)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			fallback = addr.String()
			if !ipInPrefixes(addr, trusted) {
				return addr.String()
			}
		}
		if fallback != "" {
			return fallback
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.Unmap().String()
		}
	}
	return rawPeer
}

// RealIP records the validated client IP into request context for audit logs
// and rate-limiting. Forwarded headers from untrusted peers are ignored.
func RealIP(trusted []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := resolveClientIP(r, trusted)
			ctx := context.WithValue(r.Context(), clientIPContextKey{}, ip)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// SecurityHeaders injects baseline HTTPS and browser hardening headers on
// responses served by the control plane.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if h.Get("Strict-Transport-Security") == "" {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if h.Get("X-Content-Type-Options") == "" {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		if h.Get("X-Frame-Options") == "" {
			h.Set("X-Frame-Options", "DENY")
		}
		if h.Get("Referrer-Policy") == "" {
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		}
		if h.Get("Permissions-Policy") == "" {
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		}
		next.ServeHTTP(w, r)
	})
}

// sourceIP returns the validated client IP from RealIP context when present,
// otherwise the RemoteAddr host. Untrusted X-Forwarded-For headers are ignored.
func sourceIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPContextKey{}).(string); ok && ip != "" {
		return ip
	}
	_, rawPeer := peerAddr(r.RemoteAddr)
	return rawPeer
}

// auditResult maps the response status to the audit result vocabulary:
// "success", "denied" (auth/authz rejection) or "failure".
func auditResult(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "success"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "denied"
	default:
		return "failure"
	}
}

// secretKeyParts are the case-insensitive substrings that mark a JSON
// field as secret; matching values are replaced with "***" in audit
// params. Over-masking is deliberate: losing a benign field is cheaper
// than leaking a credential.
var secretKeyParts = []string{"password", "passphrase", "secret", "token", "private_key", "api_key", "apikey", "credential"}

// maskSecrets renders a request body as audit params: JSON objects are
// re-encoded with every secret field (at any depth) replaced by "***".
// Empty or non-JSON bodies yield "" so unstructured payloads can never
// leak secrets into the log.
func maskSecrets(body []byte) string {
	if len(bytes.TrimSpace(body)) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return ""
	}
	maskValue(v)
	out, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(out)
}

// maskValue walks decoded JSON and masks secret fields in place.
func maskValue(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if strings.EqualFold(k, "code") || strings.EqualFold(k, "totp_code") {
				t[k] = "***"
				continue
			}
			if isSecretKey(k) {
				t[k] = "***"
				continue
			}
			if k == "url" {
				if s, ok := val.(string); ok {
					t[k] = maskURLSecrets(s)
					continue
				}
			}
			maskValue(val)
		}
	case []any:
		for _, val := range t {
			maskValue(val)
		}
	}
}

// isSecretKey reports whether a JSON field name looks like a credential.
func isSecretKey(key string) bool {
	lk := strings.ToLower(key)
	for _, part := range secretKeyParts {
		if strings.Contains(lk, part) {
			return true
		}
	}
	return false
}
