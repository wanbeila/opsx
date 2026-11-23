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

package external

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newTestService opens a fresh store, a real master key file and the
// sitesecret service in a temporary directory.
func newTestService(t *testing.T) (*Service, *store.Store, *sitesecret.Service) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	key, err := seal.LoadOrCreateKey(filepath.Join(dir, "master.key"), true)
	require.NoError(t, err)
	secrets := sitesecret.NewService(st, key)
	return NewService(st, secrets), st, secrets
}

// externalManifest builds the spec 03 section 9.3 example manifest with the
// given provides and probe address.
func externalManifest(t *testing.T, provides, host string, port int) *pkgformat.ExternalService {
	t.Helper()
	yamlText := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: customer-pg }
provides: %s
version: "16.4"
outputs:
  host: %s
  port: %d
  database: agora
  username: agora_app
  password: { secretRef: customer-pg-password }
health:
  tcp: { host: %s, port: %d }
`, provides, host, port, host, port)
	es, err := pkgformat.ParseExternalService([]byte(yamlText))
	require.NoError(t, err)
	return es
}

// closedPort returns a port that nothing listens on: bind an ephemeral
// port, then close the listener so dialing it is refused.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

// tcpListener starts a reachable TCP listener and returns its address.
// The listener is closed on test cleanup.
func tcpListener(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	addr := l.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func TestRegisterTCPUnreachableRejects(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	es := externalManifest(t, "mysql", "127.0.0.1", closedPort(t))

	res, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.Error(t, err, "unreachable service must be rejected")
	require.False(t, res.Reachable)
	require.NotEmpty(t, res.Error)

	// Rejection must not persist the record or seal any secret.
	_, err = st.GetExternalService(ctx, es.Metadata.Name)
	require.ErrorIs(t, err, store.ErrNotFound)
	names, err := st.ListSecretNames(ctx, "dep:ext:")
	require.NoError(t, err)
	require.Empty(t, names, "no secret may be sealed for a rejected registration")
}

func TestRegisterSecretSealed(t *testing.T) {
	svc, st, secrets := newTestService(t)
	ctx := context.Background()
	// mysql: TCP-only validation (the MySQL driver is MPL-2.0 and not
	// license-compatible, so no driver-level check is performed).
	host, port := tcpListener(t)
	es := externalManifest(t, "mysql", host, port)

	res, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)
	require.True(t, res.Reachable)
	require.Empty(t, res.Error)
	require.Empty(t, res.MissingPrivileges)
	require.False(t, res.DatabaseExists, "database existence is only checked for postgres")

	rec, err := st.GetExternalService(ctx, es.Metadata.Name)
	require.NoError(t, err)
	require.Equal(t, "mysql", rec.Provides)
	require.Equal(t, "16.4", rec.Version)
	require.Contains(t, rec.Outputs, `"secretRef":"customer-pg-password"`, "outputs must keep the secretRef reference")
	require.NotContains(t, rec.Outputs, "s3cret-pw", "plaintext must never reach the external_services table")
	require.NotContains(t, rec.Health, "s3cret-pw")

	// The secret is sealed under dep:ext:<name>:<output> and decrypts back.
	names, err := st.ListSecretNames(ctx, "dep:ext:customer-pg:")
	require.NoError(t, err)
	require.Equal(t, []string{"dep:ext:customer-pg:password"}, names)
	blob, err := st.GetSecret(ctx, "dep:ext:customer-pg:password")
	require.NoError(t, err)
	require.NotContains(t, string(blob), "s3cret-pw", "stored blob must be sealed, not plaintext")
	got, err := secrets.Get(ctx, sitesecret.Scope{DeploymentID: "ext:customer-pg", Param: "password"})
	require.NoError(t, err)
	require.Equal(t, "s3cret-pw", got)
}

func TestRegisterPostgresTCPOnlyWithoutCredentials(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	host, port := tcpListener(t)
	es := externalManifest(t, "postgres", host, port)
	// Without username/database outputs the postgres driver check cannot
	// run; registration falls back to the TCP probe.
	delete(es.Outputs, "username")
	delete(es.Outputs, "database")

	res, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)
	require.True(t, res.Reachable)
	require.False(t, res.DatabaseExists)
	_, err = st.GetExternalService(ctx, es.Metadata.Name)
	require.NoError(t, err)
}

func TestRegisterNoHealthTCPRejects(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	yamlText := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: ExternalService
metadata: { name: customer-pg }
provides: postgres
outputs:
  host: 10.20.0.15
health:
  http: { url: "http://10.20.0.15/health" }
`
	es, err := pkgformat.ParseExternalService([]byte(yamlText))
	require.NoError(t, err)

	_, err = svc.Register(ctx, es, nil)
	require.Error(t, err)
	require.ErrorContains(t, err, "health.tcp")
	_, err = st.GetExternalService(ctx, es.Metadata.Name)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestRegisterMissingSecretValueRejects(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	host, port := tcpListener(t)
	es := externalManifest(t, "mysql", host, port)

	_, err := svc.Register(ctx, es, nil)
	require.Error(t, err)
	require.ErrorContains(t, err, "password")
	_, err = st.GetExternalService(ctx, es.Metadata.Name)
	require.ErrorIs(t, err, store.ErrNotFound)
	names, err := st.ListSecretNames(ctx, "dep:ext:")
	require.NoError(t, err)
	require.Empty(t, names)
}

func TestRegisterDuplicateNameRejects(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	host, port := tcpListener(t)
	es := externalManifest(t, "mysql", host, port)

	_, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)
	_, err = svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.ErrorIs(t, err, store.ErrExternalServiceExists)
}

func TestCheckRechecks(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().(*net.TCPAddr)
	es := externalManifest(t, "mysql", addr.IP.String(), addr.Port)

	_, err = svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)

	res, err := svc.Check(ctx, es.Metadata.Name)
	require.NoError(t, err)
	require.True(t, res.Reachable)

	// Once the service goes away the on-demand recheck must report it.
	require.NoError(t, l.Close())
	res, err = svc.Check(ctx, es.Metadata.Name)
	require.Error(t, err)
	require.False(t, res.Reachable)
	require.NotEmpty(t, res.Error)

	_, err = svc.Check(ctx, "missing")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestOutputsDecrypts(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	host, port := tcpListener(t)
	es := externalManifest(t, "mysql", host, port)

	_, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)

	out, err := svc.Outputs(ctx, es.Metadata.Name)
	require.NoError(t, err)
	require.Equal(t, host, out["host"], "literal outputs pass through unchanged")
	require.Equal(t, float64(port), out["port"])
	require.Equal(t, "agora", out["database"])
	require.Equal(t, "agora_app", out["username"])
	require.Equal(t, "s3cret-pw", out["password"], "secretRef outputs must be decrypted")

	_, err = svc.Outputs(ctx, "missing")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestGetListDelete(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	host, port := tcpListener(t)
	es := externalManifest(t, "mysql", host, port)

	_, err := svc.Register(ctx, es, map[string]string{"password": "s3cret-pw"})
	require.NoError(t, err)

	rec, err := svc.Get(ctx, es.Metadata.Name)
	require.NoError(t, err)
	require.Equal(t, es.Metadata.Name, rec.Name)

	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	require.NoError(t, svc.Delete(ctx, es.Metadata.Name))
	_, err = svc.Get(ctx, es.Metadata.Name)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.ErrorIs(t, svc.Delete(ctx, es.Metadata.Name), store.ErrNotFound)
}
