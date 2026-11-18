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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
)

// --- helpers ---

// apiTCPListener starts a reachable TCP listener for registration probes
// and returns its address. The listener is closed on test cleanup.
func apiTCPListener(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	addr := l.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// apiClosedPort returns a port that nothing listens on: bind an ephemeral
// port, then close the listener so dialing it is refused.
func apiClosedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// externalManifestYAML builds an ExternalService manifest (mysql: TCP-only
// validation, no driver-level check) with one secretRef password output.
func externalManifestYAML(name, host string, port int) string {
	return fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: %s }
provides: mysql
version: "8.4"
outputs:
  host: %s
  port: %d
  database: agora
  username: agora_app
  password: { secretRef: %s-password }
health:
  tcp: { host: %s, port: %d }
`, name, host, port, name, host, port)
}

// externalServiceViewShape mirrors the bare external-service record object
// returned by register/get and wrapped by list.
type externalServiceViewShape struct {
	Name      string          `json:"name"`
	Provides  string          `json:"provides"`
	Version   string          `json:"version"`
	Outputs   json.RawMessage `json:"outputs"`
	Health    json.RawMessage `json:"health"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// checkResultShape mirrors the snake_case CheckResult JSON.
type checkResultShape struct {
	Reachable         bool     `json:"reachable"`
	DatabaseExists    bool     `json:"database_exists"`
	MissingPrivileges []string `json:"missing_privileges"`
	Error             string   `json:"error"`
}

// --- tests ---

func TestExternalServiceAPI(t *testing.T) {
	st := openTestStore(t)
	h, _, extSvc, secrets, _ := newSecretsTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)
	ctx := context.Background()

	// Registration against an unreachable probe: 400 with the CheckResult,
	// nothing stored.
	w := postTask(t, h, sess, "/api/v1/external-services", map[string]any{
		"manifest": externalManifestYAML("unreachable-db", "127.0.0.1", apiClosedPort(t)),
		"secrets":  map[string]string{"password": "s3cret-pw"},
	})
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	var failed struct {
		Error string           `json:"error"`
		Check checkResultShape `json:"check"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &failed))
	require.NotEmpty(t, failed.Error)
	require.False(t, failed.Check.Reachable)
	require.NotEmpty(t, failed.Check.Error)
	w = getTask(t, h, sess, "/api/v1/external-services/unreachable-db")
	require.Equal(t, http.StatusNotFound, w.Code, "a rejected registration must not persist")

	// Invalid manifests: 400.
	for _, manifest := range []string{
		"not: [valid",
		"apiVersion: opsx.suaniao.tech/v1alpha1\nkind: ExternalService\nmetadata: { name: x }\noutputs: { host: h }\n", // no provides
		"",
	} {
		w = postTask(t, h, sess, "/api/v1/external-services", map[string]any{
			"manifest": manifest, "secrets": map[string]string{"password": "p"},
		})
		require.Equal(t, http.StatusBadRequest, w.Code, "manifest %q → %s", manifest, w.Body.String())
	}

	// A secretRef output without its plaintext value: 400.
	host, port := apiTCPListener(t)
	w = postTask(t, h, sess, "/api/v1/external-services", map[string]any{
		"manifest": externalManifestYAML("nosecret-db", host, port),
		"secrets":  map[string]string{},
	})
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/external-services/nosecret-db")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Successful registration: 201 bare record, secret outputs masked.
	w = postTask(t, h, sess, "/api/v1/external-services", map[string]any{
		"manifest": externalManifestYAML("customer-db", host, port),
		"secrets":  map[string]string{"password": "s3cret-pw"},
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "s3cret-pw", "register response must not echo the secret")
	var created externalServiceViewShape
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, "customer-db", created.Name)
	require.Equal(t, "mysql", created.Provides)
	require.Equal(t, "8.4", created.Version)
	require.False(t, created.CreatedAt.IsZero())
	var outputs map[string]any
	require.NoError(t, json.Unmarshal(created.Outputs, &outputs))
	require.Equal(t, "******", outputs["password"], "secretRef outputs must be masked")
	require.Equal(t, "127.0.0.1", outputs["host"])
	require.Equal(t, float64(port), outputs["port"])
	require.Equal(t, "agora", outputs["database"])
	var health map[string]any
	require.NoError(t, json.Unmarshal(created.Health, &health))
	require.IsType(t, map[string]any{}, health["tcp"])

	// The plaintext was sealed, not stored: it decrypts back via sitesecret.
	got, err := secrets.Get(ctx, sitesecret.Scope{DeploymentID: "ext:customer-db", Param: "password"})
	require.NoError(t, err)
	require.Equal(t, "s3cret-pw", got)
	rec, err := extSvc.Get(ctx, "customer-db")
	require.NoError(t, err)
	require.NotContains(t, rec.Outputs, "s3cret-pw")

	// Duplicate name: 409.
	w = postTask(t, h, sess, "/api/v1/external-services", map[string]any{
		"manifest": externalManifestYAML("customer-db", host, port),
		"secrets":  map[string]string{"password": "other-pw"},
	})
	require.Equal(t, http.StatusConflict, w.Code, "body: %s", w.Body.String())

	// List: {"external_services":[...]} with masked outputs.
	w = getTask(t, h, sess, "/api/v1/external-services")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "s3cret-pw")
	var list struct {
		ExternalServices []externalServiceViewShape `json:"external_services"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.ExternalServices, 1)
	require.Equal(t, "customer-db", list.ExternalServices[0].Name)

	// Get: bare masked record; unknown name: 404.
	w = getTask(t, h, sess, "/api/v1/external-services/customer-db")
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "s3cret-pw")
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, "customer-db", created.Name)
	w = getTask(t, h, sess, "/api/v1/external-services/no-such-service")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Check: 200 with the reachable TCP-only result (mysql: no database or
	// privilege evaluation).
	w = postTask(t, h, sess, "/api/v1/external-services/customer-db/check", nil)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var check checkResultShape
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &check))
	require.True(t, check.Reachable)
	require.False(t, check.DatabaseExists)
	require.Empty(t, check.MissingPrivileges)
	require.Empty(t, check.Error)
	w = postTask(t, h, sess, "/api/v1/external-services/no-such-service/check", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// SQL script: one database/account per consumer, password placeholder.
	w = getTask(t, h, sess, "/api/v1/external-services/customer-db/sql-script?consumers=agora,system-server")
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var script struct {
		Script string `json:"script"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &script))
	require.Contains(t, script.Script, "CREATE DATABASE `agora`")
	require.Contains(t, script.Script, "agora_app")
	require.Contains(t, script.Script, "system-server_app")
	require.Contains(t, script.Script, ":password")
	require.NotContains(t, script.Script, "s3cret-pw")

	// Missing/invalid consumers: 400; unknown service: 404.
	w = getTask(t, h, sess, "/api/v1/external-services/customer-db/sql-script")
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = getTask(t, h, sess, "/api/v1/external-services/customer-db/sql-script?consumers=bad;name")
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = getTask(t, h, sess, "/api/v1/external-services/no-such-service/sql-script?consumers=agora")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Delete: 204, then 404 on get and repeat delete.
	w = deleteWithCSRF(t, h, sess, "/api/v1/external-services/customer-db")
	require.Equal(t, http.StatusNoContent, w.Code, "body: %s", w.Body.String())
	w = getTask(t, h, sess, "/api/v1/external-services/customer-db")
	require.Equal(t, http.StatusNotFound, w.Code)
	w = deleteWithCSRF(t, h, sess, "/api/v1/external-services/customer-db")
	require.Equal(t, http.StatusNotFound, w.Code)

	// Audit: register (success and failure) plus delete; the plaintext
	// secret must never reach the audit params.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var registerOK, registerFail, delOK bool
	for _, e := range entries {
		require.NotContains(t, e.Params, "s3cret-pw", "audit params must mask the secrets field")
		switch {
		case e.Action == "externalservice.register" && e.Result == "success":
			registerOK = true
			require.Equal(t, "externalservice", e.TargetType)
			require.Equal(t, "admin", e.Actor)
		case e.Action == "externalservice.register" && e.Result == "failure":
			registerFail = true
		case e.Action == "externalservice.delete" && e.Result == "success":
			delOK = true
			require.Equal(t, "customer-db", e.TargetID)
		}
	}
	require.True(t, registerOK, "missing successful externalservice.register audit entry")
	require.True(t, registerFail, "missing failed externalservice.register audit entry")
	require.True(t, delOK, "missing externalservice.delete audit entry")
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestExternalServiceAPINotConfigured(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/external-services"},
		{http.MethodPost, "/api/v1/external-services"},
		{http.MethodGet, "/api/v1/external-services/es1"},
		{http.MethodDelete, "/api/v1/external-services/es1"},
		{http.MethodPost, "/api/v1/external-services/es1/check"},
		{http.MethodGet, "/api/v1/external-services/es1/sql-script?consumers=a"},
	} {
		var req *http.Request
		if rt.method == http.MethodPost {
			req = httptest.NewRequest(rt.method, rt.path, bytes.NewReader([]byte(`{}`)))
			req.Header.Set("Content-Type", "application/json")
			withCSRF(req, newCSRFToken(t))
		} else {
			req = httptest.NewRequest(rt.method, rt.path, nil)
		}
		withSession(req, sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusNotImplemented, w.Code, "%s %s", rt.method, rt.path)
	}
}
