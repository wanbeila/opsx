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

// Package external implements registration-time validation and secret
// sealing for external services (docs/specs/03-package-format.md section
// 9.3, decision D-26). The platform never installs, upgrades or backs up an
// external service and never touches its administrator account: the
// customer DBA creates databases and accounts from the generated SQL
// script (SQLScript) and hands the account passwords to the delivery
// engineer, who registers the service with those values.
//
// Registration validates immediately with the plaintext values (TCP probe,
// plus a PostgreSQL database-existence and CONNECT/CREATE privilege check
// when credentials are declared). A failed validation rejects the
// registration: nothing is sealed and nothing is stored. Only after the
// checks pass are secret values sealed via sitesecret (scope
// dep:ext:<name>:<output>) and the record persisted with secretRef
// references — plaintext never reaches the external_services table.
//
// MySQL is validated over TCP only: the go-sql-driver/mysql driver is
// MPL-2.0, which is incompatible with the project's license whitelist, so
// no driver-level MySQL check is performed (Global Constraints).
package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// probeTimeout bounds every registration/recheck network probe.
const probeTimeout = 5 * time.Second

// CheckResult reports the outcome of a connectivity validation. Reachable
// means the TCP probe succeeded. DatabaseExists and MissingPrivileges are
// only evaluated for postgres registrations that declare username,
// password and database outputs; for TCP-only checks they stay false/empty.
// Error carries the failure reason and is empty on success.
type CheckResult struct {
	Reachable         bool
	DatabaseExists    bool
	MissingPrivileges []string
	Error             string
}

// Service registers and rechecks external services over the shared store
// and the sitesecret sealing service.
type Service struct {
	store   *store.Store
	secrets *sitesecret.Service
}

// NewService builds an external service service bound to st and secrets.
func NewService(st *store.Store, secrets *sitesecret.Service) *Service {
	return &Service{store: st, secrets: secrets}
}

// tcpProbe is the stored health.tcp probe configuration.
type tcpProbe struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// httpProbe is the stored health.http probe configuration (accepted by the
// parser but not usable for registration validation).
type httpProbe struct {
	URL string `json:"url"`
}

// healthConfig is the JSON shape persisted in external_services.health.
type healthConfig struct {
	TCP  *tcpProbe  `json:"tcp,omitempty"`
	HTTP *httpProbe `json:"http,omitempty"`
}

// Register validates and persists an external service. secretValues maps
// output names to their plaintext secret values (one entry per output that
// declares a secretRef). Validation runs first with the plaintext values:
// a TCP dial of health.tcp (5s timeout) and, for postgres with username,
// password and database outputs, a PostgreSQL check that the database
// exists and the account holds CONNECT and CREATE. Any failure returns the
// CheckResult plus an error without sealing or storing anything. On
// success the secrets are sealed under dep:ext:<name>:<output> and the
// record is stored with secretRef references only.
func (s *Service) Register(ctx context.Context, es *pkgformat.ExternalService, secretValues map[string]string) (CheckResult, error) {
	if es == nil {
		return CheckResult{}, errors.New("external: nil external service manifest")
	}
	name := es.Metadata.Name
	if name == "" {
		return CheckResult{}, errors.New("external: metadata.name is required")
	}

	// Reject a taken name before probing so it never triggers network
	// traffic or secret sealing.
	switch _, err := s.store.GetExternalService(ctx, name); {
	case err == nil:
		return CheckResult{}, fmt.Errorf("external: register %q: %w", name, store.ErrExternalServiceExists)
	case !errors.Is(err, store.ErrNotFound):
		return CheckResult{}, err
	}

	if es.Health.TCP == nil {
		return CheckResult{}, fmt.Errorf("external: register %q: health.tcp is required for registration validation", name)
	}

	plain, err := resolveOutputs(es, secretValues)
	if err != nil {
		return CheckResult{}, err
	}

	// Validate with plaintext first; on failure nothing is sealed or stored.
	res, err := s.probe(ctx, es.Provides, &tcpProbe{Host: es.Health.TCP.Host, Port: es.Health.TCP.Port}, plain)
	if err != nil {
		return res, err
	}

	// Validation passed: seal every secretRef output, then persist the
	// record with references only.
	for _, output := range sortedOutputNames(es) {
		out := es.Outputs[output]
		if out.SecretRef == "" {
			continue
		}
		scope := sitesecret.Scope{DeploymentID: "ext:" + name, Param: output}
		spec := pkgformat.ParamSpec{Name: output, Type: "string", Secret: true}
		if err := s.secrets.SetUserValue(ctx, scope, spec, secretValues[output]); err != nil {
			return res, fmt.Errorf("external: seal output %q of %q: %w", output, name, err)
		}
	}

	outputsJSON, err := marshalOutputs(es)
	if err != nil {
		return res, err
	}
	hc := healthConfig{}
	if es.Health.TCP != nil {
		hc.TCP = &tcpProbe{Host: es.Health.TCP.Host, Port: es.Health.TCP.Port}
	}
	if es.Health.HTTP != nil {
		hc.HTTP = &httpProbe{URL: es.Health.HTTP.URL}
	}
	healthJSON, err := json.Marshal(hc)
	if err != nil {
		return res, fmt.Errorf("external: marshal health of %q: %w", name, err)
	}

	now := time.Now()
	rec := store.ExternalServiceRecord{
		Name:      name,
		Provides:  es.Provides,
		Version:   es.Version,
		Outputs:   outputsJSON,
		Health:    string(healthJSON),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.store.CreateExternalService(ctx, rec); err != nil {
		return res, err
	}
	return res, nil
}

// Check revalidates a registered external service on demand, decrypting
// its secretRef outputs first. It does not modify the stored record.
func (s *Service) Check(ctx context.Context, name string) (CheckResult, error) {
	rec, err := s.store.GetExternalService(ctx, name)
	if err != nil {
		return CheckResult{}, err
	}
	var hc healthConfig
	if err := json.Unmarshal([]byte(rec.Health), &hc); err != nil {
		return CheckResult{}, fmt.Errorf("external: decode health of %q: %w", name, err)
	}
	if hc.TCP == nil {
		return CheckResult{}, fmt.Errorf("external: check %q: no tcp probe stored", name)
	}
	outputs, err := s.Outputs(ctx, name)
	if err != nil {
		return CheckResult{}, err
	}
	return s.probe(ctx, rec.Provides, hc.TCP, outputs)
}

// Outputs returns the service outputs for binding resolution: literal
// values pass through unchanged and secretRef values are decrypted via
// sitesecret. The returned map contains plaintext secrets and must never
// be exposed through the API or logs unmasked.
func (s *Service) Outputs(ctx context.Context, name string) (map[string]any, error) {
	rec, err := s.store.GetExternalService(ctx, name)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(rec.Outputs), &raw); err != nil {
		return nil, fmt.Errorf("external: decode outputs of %q: %w", name, err)
	}
	out := make(map[string]any, len(raw))
	for key, value := range raw {
		if m, ok := value.(map[string]any); ok {
			if ref, ok := m["secretRef"].(string); ok && ref != "" {
				plain, err := s.secrets.Get(ctx, sitesecret.Scope{DeploymentID: "ext:" + name, Param: key})
				if err != nil {
					return nil, fmt.Errorf("external: decrypt output %q of %q: %w", key, name, err)
				}
				out[key] = plain
				continue
			}
		}
		out[key] = value
	}
	return out, nil
}

// Get returns the external service record with the given name, or
// store.ErrNotFound. Outputs keeps secretRef references, never plaintext.
func (s *Service) Get(ctx context.Context, name string) (store.ExternalServiceRecord, error) {
	return s.store.GetExternalService(ctx, name)
}

// List returns all external services ordered by name.
func (s *Service) List(ctx context.Context) ([]store.ExternalServiceRecord, error) {
	return s.store.ListExternalServices(ctx)
}

// Delete removes the external service with the given name. Sealed secrets
// under dep:ext:<name>:* are retained (sitesecret exposes no deletion).
func (s *Service) Delete(ctx context.Context, name string) error {
	return s.store.DeleteExternalService(ctx, name)
}

// probe runs the TCP health check and, for postgres with full credentials,
// the database existence and privilege checks. outputs holds plaintext
// values (secrets already resolved).
func (s *Service) probe(ctx context.Context, provides string, tcp *tcpProbe, outputs map[string]any) (CheckResult, error) {
	res := CheckResult{}
	addr := net.JoinHostPort(tcp.Host, strconv.Itoa(tcp.Port))
	dialer := net.Dialer{Timeout: probeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = fmt.Sprintf("tcp %s: %v", addr, err)
		return res, fmt.Errorf("external: tcp probe %s: %w", addr, err)
	}
	conn.Close()
	res.Reachable = true

	if provides != "postgres" {
		// mysql and other provides: TCP-only probe. Driver-level MySQL
		// validation is intentionally not implemented: go-sql-driver/mysql
		// is MPL-2.0, incompatible with the project's license whitelist;
		// MySQL support is limited to the TCP check and SQLScript.
		return res, nil
	}
	username, hasUser := scalarString(outputs["username"])
	password, hasPass := scalarString(outputs["password"])
	database, hasDB := scalarString(outputs["database"])
	if !hasUser || !hasPass || !hasDB {
		// Without full credentials only the TCP probe can run.
		return res, nil
	}
	host := tcp.Host
	if h, ok := scalarString(outputs["host"]); ok && h != "" {
		host = h
	}
	port := tcp.Port
	if p, ok := scalarString(outputs["port"]); ok {
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			port = n
		}
	}
	if err := checkPostgres(ctx, host, port, username, password, database, &res); err != nil {
		return res, err
	}
	return res, nil
}

// checkPostgres connects with the declared account (never an administrator
// account), verifies the database exists in pg_database and lists missing
// CONNECT/CREATE privileges. The whole check shares one 5s budget.
func checkPostgres(ctx context.Context, host string, port int, username, password, database string, res *CheckResult) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(username, password),
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + database,
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "3D000" { // invalid_catalog_name
			res.Error = fmt.Sprintf("database %q does not exist", database)
			return fmt.Errorf("external: postgres check: %s", res.Error)
		}
		res.Error = err.Error()
		return fmt.Errorf("external: postgres connect: %w", err)
	}
	defer conn.Close(ctx)

	var exists bool
	if err := conn.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)`, database).Scan(&exists); err != nil {
		res.Error = err.Error()
		return fmt.Errorf("external: postgres check database existence: %w", err)
	}
	res.DatabaseExists = exists
	if !exists {
		res.Error = fmt.Sprintf("database %q does not exist", database)
		return fmt.Errorf("external: postgres check: %s", res.Error)
	}

	for _, priv := range []string{"CONNECT", "CREATE"} {
		var granted bool
		if err := conn.QueryRow(ctx,
			`SELECT has_database_privilege($1, $2, $3)`, username, database, priv).Scan(&granted); err != nil {
			res.Error = err.Error()
			return fmt.Errorf("external: postgres check privilege %s: %w", priv, err)
		}
		if !granted {
			res.MissingPrivileges = append(res.MissingPrivileges, priv)
		}
	}
	if len(res.MissingPrivileges) > 0 {
		res.Error = "missing database privileges: " + strings.Join(res.MissingPrivileges, ", ")
		return fmt.Errorf("external: postgres check: %s", res.Error)
	}
	return nil
}

// resolveOutputs builds the plaintext output map used for validation:
// literals pass through and every secretRef output requires an entry in
// secretValues keyed by the output name.
func resolveOutputs(es *pkgformat.ExternalService, secretValues map[string]string) (map[string]any, error) {
	plain := make(map[string]any, len(es.Outputs))
	for _, name := range sortedOutputNames(es) {
		out := es.Outputs[name]
		if out.SecretRef == "" {
			plain[name] = out.Literal
			continue
		}
		value, ok := secretValues[name]
		if !ok {
			return nil, fmt.Errorf("external: missing secret value for output %q (secretRef %q)", name, out.SecretRef)
		}
		plain[name] = value
	}
	return plain, nil
}

// marshalOutputs serializes the output map keeping secretRef references;
// plaintext secret values are never included.
func marshalOutputs(es *pkgformat.ExternalService) (string, error) {
	m := make(map[string]any, len(es.Outputs))
	for name, out := range es.Outputs {
		if out.SecretRef != "" {
			m[name] = map[string]any{"secretRef": out.SecretRef}
		} else {
			m[name] = out.Literal
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("external: marshal outputs: %w", err)
	}
	return string(b), nil
}

// sortedOutputNames returns the output names in deterministic order.
func sortedOutputNames(es *pkgformat.ExternalService) []string {
	names := make([]string, 0, len(es.Outputs))
	for name := range es.Outputs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// scalarString renders a scalar output value as a string. Non-scalar
// values (maps, slices, nil) report false.
func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case json.Number:
		return t.String(), true
	case bool:
		return strconv.FormatBool(t), true
	default:
		return "", false
	}
}
