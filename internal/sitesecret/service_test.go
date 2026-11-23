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

package sitesecret

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newTestService opens a fresh store and a real master key file in a
// temporary directory.
func newTestService(t *testing.T) (*Service, *store.Store, seal.Key) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	key, err := seal.LoadOrCreateKey(filepath.Join(dir, "master.key"), true)
	require.NoError(t, err)
	return NewService(st, key), st, key
}

func siteSpec(siteKey, generate string) pkgformat.ParamSpec {
	return pkgformat.ParamSpec{
		Name:     "p",
		Type:     "string",
		Secret:   true,
		Scope:    "site",
		SiteKey:  siteKey,
		Generate: generate,
	}
}

func TestSiteSecretGenerateAndReuse(t *testing.T) {
	svc, st, key := newTestService(t)
	ctx := context.Background()
	scope := Scope{SiteKey: "hmac_key", DeploymentID: "dep-1", Param: "hmac"}
	spec := siteSpec("hmac_key", "random32")

	v1, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)
	s1, ok := v1.(string)
	require.True(t, ok, "random32 must yield a string, got %T", v1)
	require.NotEmpty(t, s1)

	// Second Ensure must reuse, never regenerate.
	v2, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)
	require.Equal(t, v1, v2)

	// At rest the blob is sealed: no plaintext, decryptable only with the
	// master key and the name as AAD.
	blob, err := st.GetSecret(ctx, "site:hmac_key")
	require.NoError(t, err)
	require.NotContains(t, string(blob), s1)
	plain, err := seal.Open(key, blob, []byte("site:hmac_key"))
	require.NoError(t, err)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(plain, &rec))
	require.Equal(t, s1, rec["value"])
	require.Equal(t, "random32", rec["generate"])

	// Wrong AAD must fail.
	_, err = seal.Open(key, blob, []byte("site:other"))
	require.ErrorIs(t, err, seal.ErrDecrypt)
}

func TestSiteSecretReuseOnRedeploy(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	spec := siteSpec("mybatis_encryptor", "random32")
	spec.Immutable = true

	v1, err := svc.Ensure(ctx, Scope{SiteKey: "mybatis_encryptor", DeploymentID: "dep-1", Param: "pwd"}, spec)
	require.NoError(t, err)

	// A redeploy under a different deployment (and param name) must reuse
	// the same site value.
	v2, err := svc.Ensure(ctx, Scope{SiteKey: "mybatis_encryptor", DeploymentID: "dep-2", Param: "other"}, spec)
	require.NoError(t, err)
	require.Equal(t, v1, v2)

	names, err := st.ListSecretNames(ctx, "site:")
	require.NoError(t, err)
	require.Equal(t, []string{"site:mybatis_encryptor"}, names)
}

func TestImmutableRejectsOverwrite(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	scope := Scope{SiteKey: "enc_pwd"}
	spec := siteSpec("enc_pwd", "random32")
	spec.Immutable = true

	v1, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)

	require.ErrorIs(t, svc.SetUserValue(ctx, scope, spec, "attacker"), ErrImmutable)
	require.ErrorIs(t, svc.Rotate(ctx, "enc_pwd"), ErrImmutable)

	// Ensure and Get still return the original value.
	v2, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)
	require.Equal(t, v1, v2)
	got, err := svc.Get(ctx, scope)
	require.NoError(t, err)
	require.Equal(t, v1, got)
}

func TestRotateDualKeepsPrevious(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	scope := Scope{SiteKey: "hmac"}
	spec := siteSpec("hmac", "random32")
	spec.Rotate = "dual"

	v1, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)

	// Before any rotation Get already exposes the dual shape.
	m, ok := svc.mustGet(t, ctx, scope).(map[string]any)
	require.True(t, ok)
	require.Equal(t, v1, m["current"])
	require.Nil(t, m["previous"])

	require.NoError(t, svc.Rotate(ctx, "hmac"))
	m = svc.mustGet(t, ctx, scope).(map[string]any)
	v2 := m["current"]
	require.NotEqual(t, v1, v2)
	require.Equal(t, v1, m["previous"], "previous must survive rotation")

	// Ensure reuses the rotated current value, never regenerates.
	v3, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)
	require.Equal(t, v2, v3)

	// A second rotation moves the old current into previous.
	require.NoError(t, svc.Rotate(ctx, "hmac"))
	m = svc.mustGet(t, ctx, scope).(map[string]any)
	require.Equal(t, v2, m["previous"])
	require.NotEqual(t, v2, m["current"])
	current := m["current"]

	// Only an explicit ClearPrevious drops previous.
	require.NoError(t, svc.ClearPrevious(ctx, "hmac"))
	m = svc.mustGet(t, ctx, scope).(map[string]any)
	require.Nil(t, m["previous"])
	require.Equal(t, current, m["current"])

	// Non-dual secrets refuse rotation; unknown names are not found.
	plain := siteSpec("plain", "random32")
	_, err = svc.Ensure(ctx, Scope{SiteKey: "plain"}, plain)
	require.NoError(t, err)
	require.ErrorIs(t, svc.Rotate(ctx, "plain"), ErrNotRotatable)
	require.ErrorIs(t, svc.Rotate(ctx, "missing"), store.ErrNotFound)
	require.ErrorIs(t, svc.ClearPrevious(ctx, "missing"), store.ErrNotFound)
}

// mustGet is a test helper failing the test on Get errors.
func (s *Service) mustGet(t *testing.T, ctx context.Context, scope Scope) any {
	t.Helper()
	v, err := s.Get(ctx, scope)
	require.NoError(t, err)
	return v
}

func TestSiteSecretNoMasterKey(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })

	svc := NewService(st, seal.Key{})
	ctx := context.Background()
	scope := Scope{SiteKey: "k"}
	spec := siteSpec("k", "random32")

	_, err = svc.Ensure(ctx, scope, spec)
	require.ErrorIs(t, err, seal.ErrNoMasterKey)
	require.ErrorIs(t, svc.SetUserValue(ctx, scope, spec, "v"), seal.ErrNoMasterKey)
	_, err = svc.Get(ctx, scope)
	require.ErrorIs(t, err, seal.ErrNoMasterKey)
	require.ErrorIs(t, svc.Rotate(ctx, "k"), seal.ErrNoMasterKey)
	require.ErrorIs(t, svc.ClearPrevious(ctx, "k"), seal.ErrNoMasterKey)
	_, err = svc.ListMeta(ctx)
	require.ErrorIs(t, err, seal.ErrNoMasterKey)

	// Fail closed: nothing may be written without a master key.
	has, err := st.HasSealedData(ctx)
	require.NoError(t, err)
	require.False(t, has, "no plaintext or sealed fallback may be stored")
}

func TestInstanceScopeSecret(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	spec := pkgformat.ParamSpec{Name: "db_pwd", Type: "string", Secret: true}
	scope := Scope{DeploymentID: "dep-1", Param: "db_pwd"}

	require.NoError(t, svc.SetUserValue(ctx, scope, spec, "s3cret"))
	got, err := svc.Get(ctx, scope)
	require.NoError(t, err)
	require.Equal(t, "s3cret", got)

	// Instance secrets are independent per deployment.
	scope2 := Scope{DeploymentID: "dep-2", Param: "db_pwd"}
	_, err = svc.Get(ctx, scope2)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.NoError(t, svc.SetUserValue(ctx, scope2, spec, "other"))

	// Instance-scoped generation works too.
	genSpec := pkgformat.ParamSpec{Name: "token", Secret: true, Generate: "hex64"}
	v, err := svc.Ensure(ctx, Scope{DeploymentID: "dep-3", Param: "token"}, genSpec)
	require.NoError(t, err)
	require.Len(t, v.(string), 64)

	names, err := st.ListSecretNames(ctx, "dep:")
	require.NoError(t, err)
	require.Equal(t, []string{"dep:dep-1:db_pwd", "dep:dep-2:db_pwd", "dep:dep-3:token"}, names)
}

func TestSiteKeyKindMismatch(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	scope := Scope{SiteKey: "shared"}

	v1, err := svc.Ensure(ctx, scope, siteSpec("shared", "random32"))
	require.NoError(t, err)

	// Another package referencing the same siteKey with a different
	// generate kind must be rejected, not silently regenerated.
	_, err = svc.Ensure(ctx, scope, siteSpec("shared", "hex64"))
	require.ErrorIs(t, err, ErrGenerateMismatch)

	v2, err := svc.Ensure(ctx, scope, siteSpec("shared", "random32"))
	require.NoError(t, err)
	require.Equal(t, v1, v2)
	got, err := svc.Get(ctx, scope)
	require.NoError(t, err)
	require.Equal(t, v1, got)
}

func TestListMetaNoValues(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()

	dual := siteSpec("hmac", "random32")
	dual.Rotate = "dual"
	v1, err := svc.Ensure(ctx, Scope{SiteKey: "hmac"}, dual)
	require.NoError(t, err)
	require.NoError(t, svc.Rotate(ctx, "hmac"))
	m := svc.mustGet(t, ctx, Scope{SiteKey: "hmac"}).(map[string]any)
	v2 := m["current"].(string)

	imm := siteSpec("enc", "hex64")
	imm.Immutable = true
	encVal, err := svc.Ensure(ctx, Scope{SiteKey: "enc"}, imm)
	require.NoError(t, err)

	userSpec := pkgformat.ParamSpec{Name: "pwd", Secret: true}
	require.NoError(t, svc.SetUserValue(ctx, Scope{DeploymentID: "dep-1", Param: "pwd"}, userSpec, "user-secret"))

	// Unrelated sealed rows (e.g. the CA key) must not show up.
	require.NoError(t, st.PutSecret(ctx, "ca-key", []byte{0x01, 0x02}))

	metas, err := svc.ListMeta(ctx)
	require.NoError(t, err)
	require.Len(t, metas, 3)
	byName := make(map[string]Meta, len(metas))
	for _, mt := range metas {
		byName[mt.Name] = mt
	}

	hmac := byName["site:hmac"]
	require.Equal(t, "random32", hmac.Generate)
	require.True(t, hmac.Dual)
	require.True(t, hmac.HasPrevious)
	require.False(t, hmac.Immutable)
	require.False(t, hmac.CreatedAt.IsZero())
	require.False(t, hmac.RotatedAt.IsZero())

	enc := byName["site:enc"]
	require.Equal(t, "hex64", enc.Generate)
	require.True(t, enc.Immutable)
	require.False(t, enc.Dual)
	require.False(t, enc.HasPrevious)
	require.True(t, enc.RotatedAt.IsZero())

	dep := byName["dep:dep-1:pwd"]
	require.Equal(t, "", dep.Generate)
	require.False(t, dep.Dual)
	require.False(t, dep.HasPrevious)

	// Metadata must never carry secret values, even serialized.
	data, err := json.Marshal(metas)
	require.NoError(t, err)
	for _, secret := range []string{v1.(string), v2, encVal.(string), "user-secret"} {
		require.NotContains(t, string(data), secret)
	}
}

func TestGenerateKinds(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	t.Run("random32", func(t *testing.T) {
		v, err := svc.Ensure(ctx, Scope{SiteKey: "r32"}, siteSpec("r32", "random32"))
		require.NoError(t, err)
		s := v.(string)
		require.Len(t, s, 43, "32 bytes base64url without padding")
		raw, err := base64.RawURLEncoding.DecodeString(s)
		require.NoError(t, err)
		require.Len(t, raw, 32)
	})

	t.Run("random64", func(t *testing.T) {
		v, err := svc.Ensure(ctx, Scope{SiteKey: "r64"}, siteSpec("r64", "random64"))
		require.NoError(t, err)
		s := v.(string)
		require.Len(t, s, 86, "64 bytes base64url without padding")
		raw, err := base64.RawURLEncoding.DecodeString(s)
		require.NoError(t, err)
		require.Len(t, raw, 64)
	})

	t.Run("hex64", func(t *testing.T) {
		v, err := svc.Ensure(ctx, Scope{SiteKey: "h64"}, siteSpec("h64", "hex64"))
		require.NoError(t, err)
		s := v.(string)
		require.Len(t, s, 64)
		raw, err := hex.DecodeString(s)
		require.NoError(t, err)
		require.Len(t, raw, 32)
	})

	t.Run("tls-cert", func(t *testing.T) {
		v, err := svc.Ensure(ctx, Scope{SiteKey: "tls"}, siteSpec("tls", "tls-cert"))
		require.NoError(t, err)
		m, ok := v.(map[string]any)
		require.True(t, ok, "tls-cert must yield map{cert,key}, got %T", v)

		certBlock, _ := pem.Decode([]byte(m["cert"].(string)))
		require.NotNil(t, certBlock)
		require.Equal(t, "CERTIFICATE", certBlock.Type)
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		require.NoError(t, err)

		keyBlock, _ := pem.Decode([]byte(m["key"].(string)))
		require.NotNil(t, keyBlock)
		require.Equal(t, "EC PRIVATE KEY", keyBlock.Type)
		priv, err := x509.ParseECPrivateKey(keyBlock.Bytes)
		require.NoError(t, err)

		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		require.True(t, ok)
		require.Equal(t, elliptic.P256(), pub.Curve)
		require.True(t, pub.Equal(&priv.PublicKey))
		require.NoError(t, cert.CheckSignatureFrom(cert), "must be self-signed")
		require.GreaterOrEqual(t, cert.NotAfter.Sub(cert.NotBefore), 9*365*24*time.Hour, "~10 year validity")
	})

	t.Run("pkcs12", func(t *testing.T) {
		v, err := svc.Ensure(ctx, Scope{SiteKey: "p12"}, siteSpec("p12", "pkcs12"))
		require.NoError(t, err)
		m, ok := v.(map[string]any)
		require.True(t, ok, "pkcs12 must yield map{keystore,password}, got %T", v)

		pfx, err := base64.StdEncoding.DecodeString(m["keystore"].(string))
		require.NoError(t, err)
		password, ok := m["password"].(string)
		require.True(t, ok)
		require.Len(t, password, 43, "password is a random32 value")

		priv, cert, err := pkcs12.Decode(pfx, password)
		require.NoError(t, err)
		require.NotNil(t, cert)
		_, ok = priv.(*ecdsa.PrivateKey)
		require.True(t, ok)

		_, _, err = pkcs12.Decode(pfx, "wrong-password")
		require.Error(t, err)
	})

	t.Run("unknown", func(t *testing.T) {
		_, err := svc.Ensure(ctx, Scope{SiteKey: "bogus"}, siteSpec("bogus", "bogus"))
		require.Error(t, err)
	})
}

func TestEnsureRequiresValueOrGenerate(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	scope := Scope{SiteKey: "manual"}
	spec := siteSpec("manual", "")

	_, err := svc.Ensure(ctx, scope, spec)
	require.ErrorIs(t, err, ErrMissingValue)

	require.NoError(t, svc.SetUserValue(ctx, scope, spec, "manual-value"))
	v, err := svc.Ensure(ctx, scope, spec)
	require.NoError(t, err)
	require.Equal(t, "manual-value", v)
	got, err := svc.Get(ctx, scope)
	require.NoError(t, err)
	require.Equal(t, "manual-value", got)
}

func TestSetUserValueOverwrite(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	scope := Scope{DeploymentID: "dep-1", Param: "pwd"}
	spec := pkgformat.ParamSpec{Name: "pwd", Secret: true}

	require.NoError(t, svc.SetUserValue(ctx, scope, spec, "v1"))
	require.NoError(t, svc.SetUserValue(ctx, scope, spec, "v2"))
	got, err := svc.Get(ctx, scope)
	require.NoError(t, err)
	require.Equal(t, "v2", got)
}

func TestGetNotFoundAndInvalidScope(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	_, err := svc.Get(ctx, Scope{SiteKey: "missing"})
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = svc.Get(ctx, Scope{DeploymentID: "d", Param: "p"})
	require.ErrorIs(t, err, store.ErrNotFound)

	// Scopes must identify either a site key or a deployment+param pair.
	_, err = svc.Ensure(ctx, Scope{}, siteSpec("", "random32"))
	require.ErrorIs(t, err, ErrInvalidScope)
	_, err = svc.Ensure(ctx, Scope{DeploymentID: "d"}, pkgformat.ParamSpec{Generate: "random32"})
	require.ErrorIs(t, err, ErrInvalidScope)
}
