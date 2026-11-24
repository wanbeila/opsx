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

package pkgimport

// The helpers below are the reference pattern for constructing test packages
// and offline bundles (also used by the end-to-end tests):
//
//   - newTestEnv: fresh store + artifact service + importer.
//   - newTrustedKey: runtime ed25519 key pair registered as trusted.
//   - buildTestPackage: minimal valid .opsx tar.gz (package.yaml +
//     artifacts.lock + a template), optionally with extra entries such as
//     scripts/ or bad templates.
//   - putTestArtifact: store artifact bytes ahead of a single-package import.
//   - makeBundleTar: assemble bundle files, compute SHA256SUMS and sign it.
//   - makeTar / buildSums: low-level pieces, useful for tamper tests that
//     modify content after the sums were computed.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// testEnv bundles a fresh store, artifact service and importer for one test.
type testEnv struct {
	st   *store.Store
	arts *artifact.Service
	im   *Importer
}

// newTestEnv creates an isolated environment under a temporary directory.
func newTestEnv(t *testing.T, allowUnsigned bool) *testEnv {
	t.Helper()
	base := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(base, "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	arts := artifact.NewService(filepath.Join(base, "artifacts"), st)
	return &testEnv{st: st, arts: arts, im: NewImporter(st, arts, allowUnsigned)}
}

// newTrustedKey generates an ed25519 key pair and registers the public key
// in the trusted keys table under name.
func newTrustedKey(t *testing.T, st *store.Store, name string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, st.AddTrustedKey(context.Background(), name, pub))
	return pub, priv
}

// sumHex returns the lowercase hex SHA-256 of b.
func sumHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// minimalManifest returns a structurally valid package.yaml: one static
// runtime, readiness health, linux/amd64 platform and a params schema whose
// log_level property has a default (so templates may reference it).
func minimalManifest(name, version string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
  version: %s
  revision: 1
platforms:
  - linux/amd64
runtimes:
  static:
    command: ["bin/app"]
health:
  readiness:
    type: tcp
    port: 8080
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`, name, version))
}

// buildLock marshals lock entries into artifacts.lock YAML.
func buildLock(t *testing.T, entries map[string]pkgformat.LockEntry) []byte {
	t.Helper()
	b, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	return b
}

// rawTarEntry is one tar member with an explicit header, for building both
// well-formed and deliberately unsafe archives.
type rawTarEntry struct {
	header *tar.Header
	data   []byte
}

// regularEntry builds a regular-file tar entry.
func regularEntry(name string, data []byte) rawTarEntry {
	return rawTarEntry{
		header: &tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg},
		data:   data,
	}
}

// buildTarGz writes entries into a tar.gz archive (the .opsx format).
func buildTarGz(t *testing.T, entries []rawTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		require.NoError(t, tw.WriteHeader(e.header))
		if len(e.data) > 0 {
			_, err := tw.Write(e.data)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// buildPackageArchive builds a .opsx tar.gz from a file map, writing members
// in sorted name order for determinism.
func buildPackageArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	entries := make([]rawTarEntry, 0, len(files))
	for _, name := range sortedKeys(files) {
		entries = append(entries, regularEntry(name, files[name]))
	}
	return buildTarGz(t, entries)
}

// buildTestPackage builds a minimal valid .opsx archive for name/version
// referencing lockEntries, with one template that uses the defaulted param
// and the package version. extra entries override or add files (e.g.
// scripts/postinstall.sh or a broken templates/bad.tmpl).
func buildTestPackage(t *testing.T, name, version string, lockEntries map[string]pkgformat.LockEntry, extra map[string][]byte) []byte {
	t.Helper()
	files := map[string][]byte{
		"package.yaml":            minimalManifest(name, version),
		"artifacts.lock":          buildLock(t, lockEntries),
		"templates/app.conf.tmpl": []byte("log_level={{ .Params.log_level }}\nversion={{ .Version }}\n"),
	}
	for k, v := range extra {
		files[k] = v
	}
	return buildPackageArchive(t, files)
}

// putTestArtifact stores content in the artifact service and returns its
// sha256 and size, for lock entries of single-package imports.
func putTestArtifact(t *testing.T, arts *artifact.Service, name string, content []byte) (string, int64) {
	t.Helper()
	meta, err := arts.Put(context.Background(), name, bytes.NewReader(content))
	require.NoError(t, err)
	return meta.SHA256, meta.Size
}

// buildSums renders SHA256SUMS content ("<sha256>  <relpath>" per line,
// sorted by path) over files.
func buildSums(files map[string][]byte) []byte {
	var sb strings.Builder
	for _, name := range sortedKeys(files) {
		fmt.Fprintf(&sb, "%s  %s\n", sumHex(files[name]), name)
	}
	return []byte(sb.String())
}

// makeTar writes files into a plain tar archive (the bundle format), sorted
// by name. It does NOT add SHA256SUMS; use makeBundleTar for a complete,
// signed bundle, or add sums manually to tamper with them.
func makeTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range sortedKeys(files) {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

// makeBundleTar completes files with a freshly computed SHA256SUMS signed by
// sumsPriv and returns the bundle tar bytes.
func makeBundleTar(t *testing.T, files map[string][]byte, sumsPriv ed25519.PrivateKey) []byte {
	t.Helper()
	sums := buildSums(files)
	sig, err := pkgsign.Sign(sums, sumsPriv)
	require.NoError(t, err)
	all := make(map[string][]byte, len(files)+2)
	for k, v := range files {
		all[k] = v
	}
	all["SHA256SUMS"] = sums
	all["SHA256SUMS.sig"] = sig
	return makeTar(t, all)
}

// writeBundleFile writes data to a temporary bundle tar file and returns its
// path, for ImportBundle.
func writeBundleFile(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundle.tar")
	require.NoError(t, os.WriteFile(p, data, 0o644))
	return p
}

// bundleFiles assembles the standard bundle content (bundle.yaml, one or more
// signed packages and their artifacts) without SHA256SUMS. artifacts maps
// sha256 file names to content; packages maps base names (without .opsx) to
// archive bytes already signed into sigs.
func bundleFiles(bundleName, bundleVersion string, archives, sigs map[string][]byte, artifacts map[string][]byte) map[string][]byte {
	manifest := []byte(fmt.Sprintf("metadata:\n  name: %s\n  version: %q\n", bundleName, bundleVersion))
	return bundleFilesWithManifest(manifest, archives, sigs, artifacts)
}

// lockFor builds a single-entry lock map for content.
func lockFor(fileName string, content []byte) map[string]pkgformat.LockEntry {
	return map[string]pkgformat.LockEntry{
		fileName: {SHA256: sumHex(content), Size: int64(len(content)), Arch: "amd64"},
	}
}

func TestImportSignedPackage(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	pub, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("signed-package-artifact")
	sha, size := putTestArtifact(t, env.arts, "app.bin", content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)

	p, err := env.im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)
	require.Equal(t, "demo-1.0.0-1", p.ID())

	rec, err := env.st.GetPackage(ctx, p.ID())
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustSigned), rec.Trust)
	require.Equal(t, pkgsign.KeyID(pub), rec.SignerKeyID)
	require.Equal(t, minimalManifest("demo", "1.0.0"), rec.Manifest, "manifest must be stored verbatim")
	require.Equal(t, buildLock(t, lockFor("app.bin", content)), rec.Lock, "lock must be stored verbatim")
	require.Equal(t, sha, sumHex(content))
	require.Equal(t, int64(len(content)), size)

	// Re-importing the same package id is idempotent (record replaced).
	_, err = env.im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)
	list, err := env.st.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	// A signed package may carry scripts.
	scriptsArchive := buildTestPackage(t, "with-scripts", "2.0.0", lockFor("app.bin", content),
		map[string][]byte{"scripts/postinstall.sh": []byte("#!/bin/sh\necho installed\n")})
	scriptsSig, err := pkgsign.Sign(scriptsArchive, priv)
	require.NoError(t, err)
	sp, err := env.im.ImportPackage(ctx, scriptsArchive, scriptsSig)
	require.NoError(t, err)
	rec, err = env.st.GetPackage(ctx, sp.ID())
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustSigned), rec.Trust)
}

func TestImportRejectsUnsignedWithScripts(t *testing.T) {
	ctx := context.Background()
	content := []byte("scripts-artifact")
	entries := lockFor("app.bin", content)
	archive := buildTestPackage(t, "demo", "1.0.0", entries,
		map[string][]byte{"scripts/postinstall.sh": []byte("#!/bin/sh\necho hi\n")})

	// Even with unsigned imports allowed, scripts are always rejected.
	env := newTestEnv(t, true)
	_, err := env.im.ImportPackage(ctx, archive, nil)
	require.ErrorIs(t, err, ErrUnsignedScripts)
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound, "rejected package must not be registered")

	// With unsigned imports disabled the package is rejected outright.
	strict := newTestEnv(t, false)
	_, err = strict.im.ImportPackage(ctx, archive, nil)
	require.ErrorIs(t, err, ErrUnsignedRejected)

	// Positive control: the very same archive signed by a trusted key is
	// accepted, proving the rejection is about unsigned+scripts.
	_, priv := newTrustedKey(t, env.st, "publisher")
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	putTestArtifact(t, env.arts, "app.bin", content)
	_, err = env.im.ImportPackage(ctx, archive, sig)
	require.NoError(t, err)
}

func TestImportUnsignedAllowedWhenConfigured(t *testing.T) {
	ctx := context.Background()
	content := []byte("unsigned-artifact")
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)

	env := newTestEnv(t, true)
	putTestArtifact(t, env.arts, "app.bin", content)
	p, err := env.im.ImportPackage(ctx, archive, nil)
	require.NoError(t, err)
	rec, err := env.st.GetPackage(ctx, p.ID())
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustUnsigned), rec.Trust)
	require.Empty(t, rec.SignerKeyID)

	// The default configuration rejects the same unsigned package.
	strict := newTestEnv(t, false)
	putTestArtifact(t, strict.arts, "app.bin", content)
	_, err = strict.im.ImportPackage(ctx, archive, nil)
	require.ErrorIs(t, err, ErrUnsignedRejected)
	_, err = strict.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportRejectsBadTemplate(t *testing.T) {
	ctx := context.Background()
	content := []byte("template-artifact")
	entries := lockFor("app.bin", content)

	cases := map[string]string{
		// Non-whitelisted function must error, not execute.
		"non-whitelisted func": `{{ env "SECRET" }}`,
		// Param without a declared default is absent from the context.
		"missing param": `{{ .Params.no_such_param }}`,
	}
	for name, tmpl := range cases {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t, true)
			putTestArtifact(t, env.arts, "app.bin", content)
			archive := buildTestPackage(t, "demo", "1.0.0", entries,
				map[string][]byte{"templates/bad.tmpl": []byte(tmpl)})
			_, err := env.im.ImportPackage(ctx, archive, nil)
			require.Error(t, err)
			require.ErrorContains(t, err, "templates/bad.tmpl", "error must name the failing template")
			_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
			require.ErrorIs(t, err, store.ErrNotFound)
		})
	}
}

func TestImportRejectsMissingArtifacts(t *testing.T) {
	env := newTestEnv(t, true)
	ctx := context.Background()
	content1 := []byte("missing-artifact-one")
	content2 := []byte("missing-artifact-two")
	sha1, sha2 := sumHex(content1), sumHex(content2)
	entries := map[string]pkgformat.LockEntry{
		"one.bin": {SHA256: sha1, Size: int64(len(content1)), Arch: "amd64"},
		"two.bin": {SHA256: sha2, Size: int64(len(content2)), Arch: "amd64"},
	}
	archive := buildTestPackage(t, "demo", "1.0.0", entries, nil)

	// Both missing: the error lists both hashes.
	_, err := env.im.ImportPackage(ctx, archive, nil)
	require.Error(t, err)
	require.ErrorContains(t, err, sha1)
	require.ErrorContains(t, err, sha2)
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)

	// One supplied: only the other is listed.
	putTestArtifact(t, env.arts, "one.bin", content1)
	_, err = env.im.ImportPackage(ctx, archive, nil)
	require.Error(t, err)
	require.ErrorContains(t, err, sha2)
	require.NotContains(t, err.Error(), sha1)

	// All supplied: import succeeds.
	putTestArtifact(t, env.arts, "two.bin", content2)
	_, err = env.im.ImportPackage(ctx, archive, nil)
	require.NoError(t, err)
}

func TestImportBundleRoundTrip(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	pub, priv := newTrustedKey(t, env.st, "publisher")

	// The artifact is NOT pre-stored: the bundle must supply it.
	content := []byte("bundle-artifact-payload")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)

	// Two packages sharing one artifact exercise multi-package import and
	// content-addressed dedup.
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
		"beta":  buildTestPackage(t, "beta", "2.0.0", entries, nil),
	}
	sigs := make(map[string][]byte, len(archives))
	for base, archive := range archives {
		sig, err := pkgsign.Sign(archive, priv)
		require.NoError(t, err)
		sigs[base] = sig
	}
	files := bundleFiles("demo-bundle", "2026.11", archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	pkgs, err := env.im.ImportBundle(ctx, path)
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	require.Equal(t, "alpha-1.0.0-1", pkgs[0].ID(), "packages return in sorted order")
	require.Equal(t, "beta-2.0.0-1", pkgs[1].ID())

	for _, id := range []string{"alpha-1.0.0-1", "beta-2.0.0-1"} {
		rec, err := env.st.GetPackage(ctx, id)
		require.NoError(t, err)
		require.Equal(t, string(pkgsign.TrustSigned), rec.Trust)
		require.Equal(t, pkgsign.KeyID(pub), rec.SignerKeyID)
	}

	// The artifact landed in the store exactly once, with the right bytes.
	has, err := env.st.HasArtifact(ctx, sha)
	require.NoError(t, err)
	require.True(t, has)
	list, err := env.arts.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	f, meta, err := env.arts.Open(sha)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	f.Close()
	require.NoError(t, err)
	require.Equal(t, content, got)
	require.Equal(t, int64(len(content)), meta.Size)

	// Re-importing the same bundle is idempotent.
	pkgs, err = env.im.ImportBundle(ctx, path)
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	list, err = env.arts.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "artifact dedup must survive re-import")
}

func TestImportBundleRejectsTamperedFile(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("bundle-artifact-payload")
	sha := sumHex(content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	files := bundleFiles("demo-bundle", "1.0.0",
		map[string][]byte{"demo": archive}, map[string][]byte{"demo": sig},
		map[string][]byte{sha: content})

	// Compute and sign the sums over the pristine content...
	sums := buildSums(files)
	sumsSig, err := pkgsign.Sign(sums, priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = sums
	files["SHA256SUMS.sig"] = sumsSig
	// ...then tamper with one artifact byte without re-signing.
	tampered := append([]byte(nil), content...)
	tampered[0] ^= 0xff
	files["artifacts/"+sha] = tampered
	path := writeBundleFile(t, makeTar(t, files))

	_, err = env.im.ImportBundle(ctx, path)
	require.ErrorIs(t, err, ErrBundleTampered)
	require.ErrorContains(t, err, "checksum mismatch")

	// The package must NOT be registered...
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
	// ...and no artifact residue may remain: verification precedes storage.
	list, err := env.arts.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestImportBundleRejectsBadSumSignature(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("sums-signature-artifact")
	sha := sumHex(content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	base := bundleFiles("demo-bundle", "1.0.0",
		map[string][]byte{"demo": archive}, map[string][]byte{"demo": sig},
		map[string][]byte{sha: content})

	cases := map[string]func(t *testing.T) []byte{
		"untrusted key": func(t *testing.T) []byte {
			// Sums signed by a key that is not in the trusted table.
			_, strangerPriv, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			return makeBundleTar(t, base, strangerPriv)
		},
		"tampered sums": func(t *testing.T) []byte {
			// Sums signed by the trusted key, then altered afterwards.
			files := make(map[string][]byte, len(base)+2)
			for k, v := range base {
				files[k] = v
			}
			sums := buildSums(base)
			sumsSig, err := pkgsign.Sign(sums, priv)
			require.NoError(t, err)
			sums[0] ^= 0xff
			files["SHA256SUMS"] = sums
			files["SHA256SUMS.sig"] = sumsSig
			return makeTar(t, files)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeBundleFile(t, build(t))
			_, err := env.im.ImportBundle(ctx, path)
			require.ErrorIs(t, err, ErrBundleTampered)
			_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
			require.ErrorIs(t, err, store.ErrNotFound)
			list, err := env.arts.List(ctx)
			require.NoError(t, err)
			require.Empty(t, list)
		})
	}
}

func TestImportBundleRejectsUnsignedPackage(t *testing.T) {
	env := newTestEnv(t, true) // even with unsigned allowed, bundles require signatures
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("unsigned-in-bundle-artifact")
	sha := sumHex(content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)

	cases := map[string]func(files map[string][]byte){
		"missing sig": func(files map[string][]byte) {},
		"empty sig": func(files map[string][]byte) {
			files["packages/demo.opsx.sig"] = []byte{}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			files := bundleFiles("demo-bundle", "1.0.0",
				map[string][]byte{"demo": archive}, map[string][]byte{}, // no .sig
				map[string][]byte{sha: content})
			mutate(files)
			path := writeBundleFile(t, makeBundleTar(t, files, priv))

			_, err := env.im.ImportBundle(ctx, path)
			require.Error(t, err)
			require.ErrorContains(t, err, "must be signed")
			_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
			require.ErrorIs(t, err, store.ErrNotFound)
		})
	}
}

func TestImportBundleRejectsUnlistedFile(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("unlisted-file-artifact")
	sha := sumHex(content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	files := bundleFiles("demo-bundle", "1.0.0",
		map[string][]byte{"demo": archive}, map[string][]byte{"demo": sig},
		map[string][]byte{sha: content})
	sums := buildSums(files)
	sumsSig, err := pkgsign.Sign(sums, priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = sums
	files["SHA256SUMS.sig"] = sumsSig
	// Smuggle a file that the signed sums do not cover.
	files["smuggled.txt"] = []byte("unverified content")
	path := writeBundleFile(t, makeTar(t, files))

	_, err = env.im.ImportBundle(ctx, path)
	require.ErrorIs(t, err, ErrBundleTampered)
	require.ErrorContains(t, err, "not listed")
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportRejectsUntrustedKey(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	content := []byte("untrusted-key-artifact")
	putTestArtifact(t, env.arts, "app.bin", content)
	archive := buildTestPackage(t, "demo", "1.0.0", lockFor("app.bin", content), nil)

	// Key generated but never registered as trusted.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)

	_, err = env.im.ImportPackage(ctx, archive, sig)
	require.ErrorIs(t, err, ErrUntrustedKey)
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportRejectsTamperedSignedArchive(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")
	content := []byte("tampered-archive-artifact")
	putTestArtifact(t, env.arts, "app.bin", content)
	entries := lockFor("app.bin", content)

	// Sign one archive, then present a different (still well-formed)
	// archive under that signature: extraction succeeds, verification fails.
	original := buildTestPackage(t, "demo", "1.0.0", entries, nil)
	sig, err := pkgsign.Sign(original, priv)
	require.NoError(t, err)
	modified := buildTestPackage(t, "demo", "1.0.0", entries,
		map[string][]byte{"templates/app.conf.tmpl": []byte("log_level={{ .Params.log_level }}\nextra=tampered\n")})

	_, err = env.im.ImportPackage(ctx, modified, sig)
	require.ErrorIs(t, err, pkgsign.ErrBadSignature)
	_, err = env.st.GetPackage(ctx, "demo-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportRejectsUnsafeArchive(t *testing.T) {
	env := newTestEnv(t, true)
	ctx := context.Background()

	cases := map[string]rawTarEntry{
		"parent traversal": regularEntry("../evil.txt", []byte("x")),
		"nested traversal": regularEntry("templates/../../evil.txt", []byte("x")),
		"absolute path":    regularEntry("/etc/passwd", []byte("x")),
		"windows volume":   regularEntry(`C:\windows\evil.txt`, []byte("x")),
		"backslash":        regularEntry(`templates\evil.txt`, []byte("x")),
		"symlink":          {header: &tar.Header{Name: "link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "../outside"}},
		"hardlink":         {header: &tar.Header{Name: "hard", Mode: 0o644, Typeflag: tar.TypeLink, Linkname: "package.yaml"}},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			archive := buildTarGz(t, []rawTarEntry{entry})
			_, err := env.im.ImportPackage(ctx, archive, nil)
			require.ErrorIs(t, err, ErrUnsafeArchive)
		})
	}

	t.Run("duplicate entry", func(t *testing.T) {
		archive := buildTarGz(t, []rawTarEntry{
			regularEntry("package.yaml", []byte("first")),
			regularEntry("package.yaml", []byte("second")),
		})
		_, err := env.im.ImportPackage(ctx, archive, nil)
		require.ErrorIs(t, err, ErrUnsafeArchive)
	})
}

func TestImportRejectsTooManyEntries(t *testing.T) {
	env := newTestEnv(t, true)
	entries := make([]rawTarEntry, 0, maxEntries+1)
	for i := 0; i <= maxEntries; i++ {
		entries = append(entries, regularEntry(fmt.Sprintf("f%05d", i), []byte("x")))
	}
	archive := buildTarGz(t, entries)
	_, err := env.im.ImportPackage(context.Background(), archive, nil)
	require.ErrorIs(t, err, ErrUnsafeArchive)
	require.ErrorContains(t, err, "10000")
}

// signArchives signs every archive with priv, keyed by the same base
// names, for bundle assembly.
func signArchives(t *testing.T, archives map[string][]byte, priv ed25519.PrivateKey) map[string][]byte {
	t.Helper()
	sigs := make(map[string][]byte, len(archives))
	for base, archive := range archives {
		sig, err := pkgsign.Sign(archive, priv)
		require.NoError(t, err)
		sigs[base] = sig
	}
	return sigs
}

// bundleFilesWithManifest is bundleFiles with an explicit bundle.yaml
// (e.g. a kind: Bundle product manifest instead of the legacy metadata).
func bundleFilesWithManifest(manifest []byte, archives, sigs map[string][]byte, artifacts map[string][]byte) map[string][]byte {
	files := map[string][]byte{"bundle.yaml": manifest}
	for base, archive := range archives {
		files["packages/"+base+".opsx"] = archive
		if sig := sigs[base]; len(sig) > 0 {
			files["packages/"+base+".opsx.sig"] = sig
		}
	}
	for sha, content := range artifacts {
		files["artifacts/"+sha] = content
	}
	return files
}

// productBundleManifest renders a kind: Bundle bundle.yaml (spec 03
// section 18 shape) covering every component in one stage with a
// single-node topology. components maps component name to its package
// name and version.
func productBundleManifest(t *testing.T, name, version string, components map[string]pkgformat.BundleComponent) []byte {
	t.Helper()
	var sb strings.Builder
	fmt.Fprintf(&sb, "apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Bundle\nmetadata:\n  name: %s\n  version: %q\ncomponents:\n", name, version)
	names := sortedKeys(components)
	for _, compName := range names {
		c := components[compName]
		fmt.Fprintf(&sb, "  %s: { package: %s, version: %q }\n", compName, c.Package, c.Version)
	}
	sb.WriteString("stages:\n  - name: all\n    components: [")
	for i, compName := range names {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(compName)
	}
	sb.WriteString("]\ntopologies:\n  single:\n    nodes: 1\n    place:\n")
	for _, compName := range names {
		fmt.Fprintf(&sb, "      %s: { count: 1 }\n", compName)
	}
	return []byte(sb.String())
}

func TestImportBundleProductRegisters(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("product-bundle-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
		"beta":  buildTestPackage(t, "beta", "2.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	manifest := productBundleManifest(t, "demo-product", "2026.11", map[string]pkgformat.BundleComponent{
		"alpha": {Package: "alpha", Version: "1.0.0"},
		"beta":  {Package: "beta", Version: "2.0.0"},
	})
	files := bundleFilesWithManifest(manifest, archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, pkgs, err := env.im.ImportBundleProduct(ctx, path)
	require.NoError(t, err)
	require.NotNil(t, bundle)
	require.Equal(t, "demo-product", bundle.Metadata.Name)
	require.Equal(t, "2026.11", bundle.Metadata.Version)
	require.Len(t, bundle.Components, 2)
	require.Len(t, pkgs, 2)

	rec, err := env.st.GetProductBundle(ctx, "demo-product", "2026.11")
	require.NoError(t, err)
	require.Equal(t, string(manifest), rec.Manifest, "bundle.yaml must be stored verbatim")

	// Re-importing the same bundle upserts the registration.
	_, _, err = env.im.ImportBundleProduct(ctx, path)
	require.NoError(t, err)
	list, err := env.st.ListProductBundles(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestImportBundleProductRejectsMissingComponent(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("missing-component-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	manifest := productBundleManifest(t, "demo-product", "1.0.0", map[string]pkgformat.BundleComponent{
		"alpha": {Package: "alpha", Version: "1.0.0"},
		"ghost": {Package: "ghost", Version: "9.9.9"}, // neither in the bundle nor the store
	})
	files := bundleFilesWithManifest(manifest, archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, _, err := env.im.ImportBundleProduct(ctx, path)
	require.Error(t, err)
	require.Nil(t, bundle)
	require.ErrorContains(t, err, "ghost")
	_, err = env.st.GetProductBundle(ctx, "demo-product", "1.0.0")
	require.ErrorIs(t, err, store.ErrNotFound, "rejected bundle must not be registered")
}

func TestImportBundleProductRejectsVersionMismatch(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("version-mismatch-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	// The bundle declares alpha 2.0.0, but only 1.0.0 is imported (and
	// thus the only version in the store): name match is not enough.
	manifest := productBundleManifest(t, "demo-product", "1.0.0", map[string]pkgformat.BundleComponent{
		"alpha": {Package: "alpha", Version: "2.0.0"},
	})
	files := bundleFilesWithManifest(manifest, archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, _, err := env.im.ImportBundleProduct(ctx, path)
	require.Error(t, err)
	require.Nil(t, bundle)
	require.ErrorContains(t, err, "alpha")
	require.ErrorContains(t, err, "2.0.0")
	_, err = env.st.GetProductBundle(ctx, "demo-product", "1.0.0")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportBundleProductUsesStoredPackages(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("stored-component-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)

	// beta is imported ahead of the bundle as a single package.
	putTestArtifact(t, env.arts, "app.bin", content)
	betaArchive := buildTestPackage(t, "beta", "2.0.0", entries, nil)
	betaSig, err := pkgsign.Sign(betaArchive, priv)
	require.NoError(t, err)
	_, err = env.im.ImportPackage(ctx, betaArchive, betaSig)
	require.NoError(t, err)

	// The bundle carries only alpha but references both components.
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	manifest := productBundleManifest(t, "demo-product", "1.0.0", map[string]pkgformat.BundleComponent{
		"alpha": {Package: "alpha", Version: "1.0.0"},
		"beta":  {Package: "beta", Version: "2.0.0"},
	})
	files := bundleFilesWithManifest(manifest, archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, pkgs, err := env.im.ImportBundleProduct(ctx, path)
	require.NoError(t, err)
	require.NotNil(t, bundle)
	require.Len(t, pkgs, 1, "only the bundle's own packages are returned")
	_, err = env.st.GetProductBundle(ctx, "demo-product", "1.0.0")
	require.NoError(t, err)
}

func TestImportBundleProductRejectsInvalidManifest(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("invalid-manifest-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)
	archives := map[string][]byte{
		"alpha": buildTestPackage(t, "alpha", "1.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	// kind: Bundle but stages do not cover the component: ParseBundle
	// must reject before anything is stored.
	manifest := []byte("apiVersion: opsx.suaniao.tech/v1alpha1\nkind: Bundle\nmetadata:\n  name: bad-product\n  version: \"1.0.0\"\ncomponents:\n  alpha: { package: alpha, version: \"1.0.0\" }\nstages: []\n")
	files := bundleFilesWithManifest(manifest, archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, _, err := env.im.ImportBundleProduct(ctx, path)
	require.Error(t, err)
	require.Nil(t, bundle)
	require.ErrorContains(t, err, "stages")
	_, err = env.st.GetProductBundle(ctx, "bad-product", "1.0.0")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = env.st.GetPackage(ctx, "alpha-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound, "manifest validation precedes package registration")
	list, err := env.arts.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list, "manifest validation precedes artifact storage")
}

func TestImportBundleLegacyMetaCompat(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	_, priv := newTrustedKey(t, env.st, "publisher")

	content := []byte("legacy-meta-artifact")
	sha := sumHex(content)
	entries := lockFor("app.bin", content)
	archives := map[string][]byte{
		"demo": buildTestPackage(t, "demo", "1.0.0", entries, nil),
	}
	sigs := signArchives(t, archives, priv)
	// Legacy metadata-only bundle.yaml (no kind): no product registration.
	files := bundleFiles("legacy-bundle", "1.0.0", archives, sigs, map[string][]byte{sha: content})
	path := writeBundleFile(t, makeBundleTar(t, files, priv))

	bundle, pkgs, err := env.im.ImportBundleProduct(ctx, path)
	require.NoError(t, err)
	require.Nil(t, bundle, "legacy metadata-only manifests yield no Bundle")
	require.Len(t, pkgs, 1)
	require.Equal(t, "demo-1.0.0-1", pkgs[0].ID())
	_, err = env.st.GetProductBundle(ctx, "legacy-bundle", "1.0.0")
	require.ErrorIs(t, err, store.ErrNotFound)

	// ImportBundle keeps its old signature and behavior.
	pkgs, err = env.im.ImportBundle(ctx, path)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
}

func TestDynamicAllowUnsigned(t *testing.T) {
	env := newTestEnv(t, false)
	ctx := context.Background()
	var allow atomic.Bool
	im := NewDynamicImporter(env.st, env.arts, func(context.Context) bool {
		return allow.Load()
	})

	content := []byte("dynamic-unsigned-artifact")
	putTestArtifact(t, env.arts, "app.bin", content)
	plain := buildTestPackage(t, "dyn", "1.0.0", lockFor("app.bin", content), nil)
	scripts := buildTestPackage(t, "dyn-scripts", "1.0.0", lockFor("app.bin", content),
		map[string][]byte{"scripts/postinstall.sh": []byte("#!/bin/sh\necho hi\n")})

	_, err := im.ImportPackage(ctx, plain, nil)
	require.ErrorIs(t, err, ErrUnsignedRejected)
	_, err = im.ImportPackage(ctx, scripts, nil)
	require.Error(t, err)
	_, err = env.st.GetPackage(ctx, "dyn-scripts-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)

	allow.Store(true)
	p, err := im.ImportPackage(ctx, plain, nil)
	require.NoError(t, err)
	require.Equal(t, "dyn-1.0.0-1", p.ID())
	rec, err := env.st.GetPackage(ctx, p.ID())
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustUnsigned), rec.Trust)
	_, err = im.ImportPackage(ctx, scripts, nil)
	require.ErrorIs(t, err, ErrUnsignedScripts)
	_, err = env.st.GetPackage(ctx, "dyn-scripts-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)

	allow.Store(false)
	_, err = im.ImportPackage(ctx, plain, nil)
	require.ErrorIs(t, err, ErrUnsignedRejected)
	_, err = im.ImportPackage(ctx, scripts, nil)
	require.Error(t, err)
	_, err = env.st.GetPackage(ctx, "dyn-scripts-1.0.0-1")
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestImportOverwriteProtection(t *testing.T) {
	env := newTestEnv(t, true)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	content := []byte("overwrite-protection-artifact")
	putTestArtifact(t, env.arts, "app.bin", content)
	entries := lockFor("app.bin", content)

	builtinArchive := buildTestPackage(t, "builtin-app", "1.0.0", entries, nil)
	require.NoError(t, env.st.PutPackage(ctx, store.PackageRecord{
		ID:          "builtin-app-1.0.0-1",
		Name:        "builtin-app",
		Version:     "1.0.0",
		Revision:    1,
		Manifest:    minimalManifest("builtin-app", "1.0.0"),
		Lock:        buildLock(t, entries),
		Trust:       "builtin",
		SignerKeyID: "builtin",
		CreatedAt:   now,
	}))
	_, err := env.im.ImportPackage(ctx, builtinArchive, nil)
	require.ErrorIs(t, err, ErrPackageProtected)
	builtinRec, err := env.st.GetPackage(ctx, "builtin-app-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, "builtin", builtinRec.Trust)
	require.Equal(t, now, builtinRec.CreatedAt)

	deployed := buildTestPackage(t, "deployed-app", "1.0.0", entries, nil)
	p, err := env.im.ImportPackage(ctx, deployed, nil)
	require.NoError(t, err)
	require.Equal(t, "deployed-app-1.0.0-1", p.ID())
	require.NoError(t, env.st.CreateDeployment(ctx, store.DeploymentRecord{
		ID:        "dep-deployed",
		Name:      "app-web",
		PackageID: p.ID(),
		Runtime:   "systemd",
		Targets:   `{"nodes":["n1"]}`,
		Values:    `{}`,
		Bind:      `{}`,
		Rollout:   `{"batch":1,"max_failures":0}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	_, err = env.im.ImportPackage(ctx, deployed, nil)
	require.ErrorIs(t, err, ErrPackageProtected)
	require.ErrorContains(t, err, "app-web")
	require.ErrorContains(t, err, "revision 2")

	plain := buildTestPackage(t, "plain-app", "1.0.0", entries, nil)
	_, err = env.im.ImportPackage(ctx, plain, nil)
	require.NoError(t, err)
	_, err = env.im.ImportPackage(ctx, plain, nil)
	require.NoError(t, err)
	plainRec, err := env.st.GetPackage(ctx, "plain-app-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustUnsigned), plainRec.Trust)

	_, priv := newTrustedKey(t, env.st, "publisher")
	signedArchive := buildTestPackage(t, "signed-app", "1.0.0", entries, nil)
	sig, err := pkgsign.Sign(signedArchive, priv)
	require.NoError(t, err)
	sp, err := env.im.ImportPackage(ctx, signedArchive, sig)
	require.NoError(t, err)
	require.Equal(t, "signed-app-1.0.0-1", sp.ID())
	_, err = env.im.ImportPackage(ctx, signedArchive, sig)
	require.NoError(t, err)
	signedRec, err := env.st.GetPackage(ctx, sp.ID())
	require.NoError(t, err)
	require.Equal(t, string(pkgsign.TrustSigned), signedRec.Trust)
	list, err := env.st.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 4)
}
