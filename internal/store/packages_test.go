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

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgsign"
)

func TestMigrationsCreatePackagesTables(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "packages")
	requireTable(t, s, "trusted_keys")

	cols := tableColumns(t, s, "packages")
	for _, name := range []string{"id", "name", "version", "revision", "manifest", "lock", "trust", "signer_key_id", "created_at"} {
		require.Contains(t, cols, name, "packages must have column %s", name)
	}
	require.Equal(t, 1, cols["id"].pk, "id must be the primary key")
	require.Equal(t, "BLOB", cols["manifest"].typ)
	require.Equal(t, "BLOB", cols["lock"].typ)
	require.Equal(t, "INTEGER", cols["revision"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	for _, name := range []string{"name", "version", "revision", "manifest", "lock", "trust", "signer_key_id", "created_at"} {
		require.True(t, cols[name].notNull, "packages.%s must be NOT NULL", name)
	}
	requireIndex(t, s, "idx_packages_name")

	keyCols := tableColumns(t, s, "trusted_keys")
	for _, name := range []string{"key_id", "name", "pubkey", "created_at"} {
		require.Contains(t, keyCols, name, "trusted_keys must have column %s", name)
	}
	require.Equal(t, 1, keyCols["key_id"].pk, "key_id must be the primary key")
	require.Equal(t, "BLOB", keyCols["pubkey"].typ)
	require.Equal(t, "INTEGER", keyCols["created_at"].typ, "created_at must store Unix milliseconds")
	for _, name := range []string{"name", "pubkey", "created_at"} {
		require.True(t, keyCols[name].notNull, "trusted_keys.%s must be NOT NULL", name)
	}
}

func TestPackageCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetPackage(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	signed := PackageRecord{
		ID:          "docker-engine-1.4.0-1",
		Name:        "docker-engine",
		Version:     "1.4.0",
		Revision:    1,
		Manifest:    []byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Package\n"),
		Lock:        []byte("artifacts:\n  docker-engine.tar.gz:\n    sha256: abcd\n"),
		Trust:       string(pkgsign.TrustSigned),
		SignerKeyID: "0123456789abcdef",
		CreatedAt:   now,
	}
	require.NoError(t, s.PutPackage(ctx, signed))
	got, err := s.GetPackage(ctx, signed.ID)
	require.NoError(t, err)
	require.Equal(t, signed, got, "all package fields must round-trip")

	unsigned := PackageRecord{
		ID:        "tools-0.1.0-1",
		Name:      "tools",
		Version:   "0.1.0",
		Revision:  1,
		Manifest:  []byte("kind: Package\n"),
		Lock:      []byte("artifacts: {}\n"),
		Trust:     string(pkgsign.TrustUnsigned),
		CreatedAt: now.Add(time.Second),
	}
	require.NoError(t, s.PutPackage(ctx, unsigned))
	got, err = s.GetPackage(ctx, unsigned.ID)
	require.NoError(t, err)
	require.Equal(t, unsigned, got)
	require.Empty(t, got.SignerKeyID, "unsigned packages have no signer key id")

	list, err := s.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "docker-engine-1.4.0-1", list[0].ID, "list must be ordered by name")
	require.Equal(t, "tools-0.1.0-1", list[1].ID)

	// Re-importing the same id replaces the record instead of duplicating.
	signed.Manifest = []byte("updated manifest")
	require.NoError(t, s.PutPackage(ctx, signed))
	got, err = s.GetPackage(ctx, signed.ID)
	require.NoError(t, err)
	require.Equal(t, []byte("updated manifest"), got.Manifest)
	list, err = s.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
}

func TestPackageTemplatesRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	// Migration 0010 adds the templates column with the '{}' default.
	cols := tableColumns(t, s, "packages")
	require.Contains(t, cols, "templates")
	require.Equal(t, "BLOB", cols["templates"].typ)
	require.True(t, cols["templates"].notNull)
	require.True(t, cols["templates"].dflt.Valid)
	require.Equal(t, "'{}'", cols["templates"].dflt.String)

	// nil Templates round-trips as nil (stored as the empty JSON object).
	rec := PackageRecord{
		ID:        "tmpl-1.0.0-1",
		Name:      "tmpl",
		Version:   "1.0.0",
		Revision:  1,
		Manifest:  []byte("kind: Package\n"),
		Lock:      []byte("artifacts: {}\n"),
		Trust:     string(pkgsign.TrustUnsigned),
		CreatedAt: now,
	}
	require.NoError(t, s.PutPackage(ctx, rec))
	got, err := s.GetPackage(ctx, rec.ID)
	require.NoError(t, err)
	require.Nil(t, got.Templates, "no templates must round-trip as nil")

	// Template contents round-trip verbatim, in Get and List alike.
	rec.Templates = []byte(`{"templates/app.conf.tmpl":"hello={{ .Params.x }}"}`)
	require.NoError(t, s.PutPackage(ctx, rec))
	got, err = s.GetPackage(ctx, rec.ID)
	require.NoError(t, err)
	require.Equal(t, rec.Templates, got.Templates)
	list, err := s.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, rec.Templates, list[0].Templates)
}

func TestTrustedKeyCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyID := pkgsign.KeyID(pub)

	_, _, err = s.GetTrustedKey(ctx, keyID)
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.AddTrustedKey(ctx, "vendor-a", pub))
	name, gotPub, err := s.GetTrustedKey(ctx, keyID)
	require.NoError(t, err)
	require.Equal(t, "vendor-a", name)
	require.Equal(t, pub, gotPub)

	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, s.AddTrustedKey(ctx, "vendor-b", pub2))

	keys, err := s.ListTrustedKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Equal(t, "vendor-a", keys[0].Name, "list must be ordered by name")
	require.Equal(t, keyID, keys[0].KeyID)
	require.Equal(t, pub, keys[0].PubKey)
	require.False(t, keys[0].CreatedAt.IsZero())
	require.Equal(t, "vendor-b", keys[1].Name)
	require.Equal(t, pkgsign.KeyID(pub2), keys[1].KeyID)

	// Adding the same key again is an error, not a silent overwrite.
	require.Error(t, s.AddTrustedKey(ctx, "vendor-a-again", pub))

	// Invalid inputs are rejected.
	require.Error(t, s.AddTrustedKey(ctx, "", pub))
	require.Error(t, s.AddTrustedKey(ctx, "bad-key", ed25519.PublicKey([]byte{1, 2, 3})))

	require.NoError(t, s.RemoveTrustedKey(ctx, keyID))
	_, _, err = s.GetTrustedKey(ctx, keyID)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.RemoveTrustedKey(ctx, keyID), ErrNotFound)

	keys, err = s.ListTrustedKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, "vendor-b", keys[0].Name)
}

func testPackage(id, name, version string, revision int, lock []byte) PackageRecord {
	// packages.lock is NOT NULL. A nil slice would be inserted as NULL;
	// an empty slice is a lock with no bytes, which referrer scans skip.
	if lock == nil {
		lock = []byte{}
	}
	return PackageRecord{
		ID:        id,
		Name:      name,
		Version:   version,
		Revision:  revision,
		Manifest:  []byte("kind: Package\n"),
		Lock:      lock,
		Trust:     string(pkgsign.TrustUnsigned),
		CreatedAt: time.UnixMilli(1_700_000_000_000),
	}
}

// bundleYAML is a minimal valid Bundle whose one component requires
// pkg@version. metadata name and version become the usage entry.
func bundleYAML(bundleName, bundleVersion, pkg, version string) string {
	return "apiVersion: opsx.suaniao.tech/v1alpha1\n" +
		"kind: Bundle\n" +
		"metadata:\n" +
		"  name: " + bundleName + "\n" +
		"  version: " + bundleVersion + "\n" +
		"components:\n" +
		"  main:\n" +
		"    package: " + pkg + "\n" +
		"    version: " + version + "\n" +
		"stages:\n" +
		"  - name: main\n" +
		"    components: [main]\n"
}

func TestPackageUsageAndDelete(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.PutPackage(ctx, testPackage("app-1.0.0-1", "app", "1.0.0", 1, nil)))
	require.NoError(t, s.CreateDeployment(ctx, DeploymentRecord{
		ID:        "dep-app",
		Name:      "app-web",
		PackageID: "app-1.0.0-1",
		Runtime:   "systemd",
		Targets:   `{"nodes":["n1"]}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{"batch":1,"max_failures":0}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, s.CreateExternalService(ctx, ExternalServiceRecord{
		Name: "customer-app", Provides: "app", Version: "1.0.0",
		Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, s.CreateAdoption(ctx, AdoptionPlan{
		ExternalName: "customer-app",
		PackageID:    "app-1.0.0-1",
		Runtime:      "systemd",
		NodeIDs:      []string{"n1"},
		State:        "draft",
		CreatedAt:    now,
		UpdatedAt:    now,
	}))
	require.NoError(t, s.PutProductBundle(ctx, ProductBundleRecord{
		Name: "suite", Version: "1.0.0",
		Manifest:  bundleYAML("suite", "1.0.0", "app", "1.0.0"),
		CreatedAt: now,
	}))
	// A bundle that requires a different package must not be reported.
	require.NoError(t, s.PutProductBundle(ctx, ProductBundleRecord{
		Name: "other", Version: "9.0.0",
		Manifest:  bundleYAML("other", "9.0.0", "postgres", "16.0.0"),
		CreatedAt: now.Add(time.Second),
	}))

	usage, err := s.PackageUsage(ctx, "app-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, []string{"app-web"}, usage.Deployments)
	require.Equal(t, []string{"customer-app"}, usage.Adoptions)
	require.Equal(t, []string{"suite@1.0.0"}, usage.Bundles)
	require.True(t, usage.InUse())
	require.True(t, usage.InRuntimeUse())

	// A second revision of the same name and version makes the bundle
	// ambiguous: neither revision is the sole packages row.
	require.NoError(t, s.PutPackage(ctx, testPackage("app-1.0.0-2", "app", "1.0.0", 2, nil)))
	usage, err = s.PackageUsage(ctx, "app-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, []string{"app-web"}, usage.Deployments)
	require.Equal(t, []string{"customer-app"}, usage.Adoptions)
	require.Empty(t, usage.Bundles)
	require.True(t, usage.InUse())
	require.True(t, usage.InRuntimeUse())

	require.NoError(t, s.DeletePackage(ctx, "app-1.0.0-2"))
	_, err = s.GetPackage(ctx, "app-1.0.0-2")
	require.ErrorIs(t, err, ErrNotFound)
	usage, err = s.PackageUsage(ctx, "app-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, []string{"suite@1.0.0"}, usage.Bundles)

	require.ErrorIs(t, s.DeletePackage(ctx, "missing-package"), ErrNotFound)

	// Bundles alone are in use, but not runtime use.
	require.NoError(t, s.PutPackage(ctx, testPackage("solo-3.0.0-1", "solo", "3.0.0", 1, nil)))
	require.NoError(t, s.PutProductBundle(ctx, ProductBundleRecord{
		Name: "extras", Version: "1.0.0",
		Manifest:  bundleYAML("extras", "1.0.0", "solo", "3.0.0"),
		CreatedAt: now.Add(2 * time.Second),
	}))
	usage, err = s.PackageUsage(ctx, "solo-3.0.0-1")
	require.NoError(t, err)
	require.Empty(t, usage.Deployments)
	require.Empty(t, usage.Adoptions)
	require.Equal(t, []string{"extras@1.0.0"}, usage.Bundles)
	require.True(t, usage.InUse())
	require.False(t, usage.InRuntimeUse())
}

func TestArtifactReferrers(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	const (
		shaA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		shaB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	lockA := []byte("artifacts:\n  app.bin:\n    sha256: " + shaA + "\n    size: 4\n")
	lockOther := []byte("artifacts:\n  other.bin:\n    sha256: " + strings.Repeat("c", 64) + "\n    size: 1\n")

	// Insert out of ID order so the result must be sorted.
	require.NoError(t, s.PutPackage(ctx, testPackage("zeta-1.0.0-1", "zeta", "1.0.0", 1, lockA)))
	require.NoError(t, s.PutPackage(ctx, testPackage("alpha-1.0.0-1", "alpha", "1.0.0", 1, lockA)))
	require.NoError(t, s.PutPackage(ctx, testPackage("other-1.0.0-1", "other", "1.0.0", 1, lockOther)))
	require.NoError(t, s.PutPackage(ctx, testPackage("empty-1.0.0-1", "empty", "1.0.0", 1, nil)))

	refs, err := s.ArtifactReferrers(ctx, shaA)
	require.NoError(t, err)
	require.Equal(t, []string{"alpha-1.0.0-1", "zeta-1.0.0-1"}, refs)

	refs, err = s.ArtifactReferrers(ctx, shaB)
	require.NoError(t, err)
	require.Equal(t, []string{}, refs)
}
