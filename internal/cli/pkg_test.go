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

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

// seedPkgDir creates an initialized (empty) data directory and closes
// the store so the CLI can open it.
func seedPkgDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, st.Close())
	return dir
}

// runPkgCLI executes "opsx <args...> --data-dir <dir>" in process and
// returns the captured stdout and the command error.
func runPkgCLI(t *testing.T, dataDir string, args ...string) (string, error) {
	t.Helper()
	root := NewServerCommand()
	root.SetArgs(append(args, "--data-dir", dataDir))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	err := root.Execute()
	return out.String(), err
}

// cliPkgManifest returns a structurally valid package.yaml, mirroring
// the pkgimport test reference.
func cliPkgManifest(name, version string) []byte {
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

// cliPkgFiles is the file set of a minimal valid package referencing one
// artifact by sha256/size.
func cliPkgFiles(t *testing.T, name, version, sha string, size int64) map[string][]byte {
	t.Helper()
	lockBytes, err := yaml.Marshal(pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"app.bin": {SHA256: sha, Size: size, Arch: "amd64"},
	}})
	require.NoError(t, err)
	return map[string][]byte{
		"package.yaml":            cliPkgManifest(name, version),
		"artifacts.lock":          lockBytes,
		"templates/app.conf.tmpl": []byte("log_level={{ .Params.log_level }}\nversion={{ .Version }}\n"),
	}
}

// cliTarGz writes files into a tar.gz archive (the .opsx format),
// sorted by name.
func cliTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range cliSortedNames(files) {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// cliTar writes files into a plain tar archive (the bundle format),
// sorted by name.
func cliTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range cliSortedNames(files) {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

// cliSortedNames returns the sorted keys of a file map.
func cliSortedNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// cliSumHex returns the lowercase hex SHA-256 of b.
func cliSumHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// cliWriteFile writes b to dir/name and returns the full path.
func cliWriteFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, b, 0o644))
	return p
}

// cliPubPEMFile generates an ed25519 key pair, writes the public key as
// PKIX PEM into dir and returns the path plus the key pair.
func cliPubPEMFile(t *testing.T, dir string) (string, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return cliWriteFile(t, dir, "publisher.pem", pemBytes), pub, priv
}

func TestPkgCLIImportAndList(t *testing.T) {
	dir := seedPkgDir(t)
	work := t.TempDir()

	// Trust a publisher key through the CLI.
	pemPath, pub, priv := cliPubPEMFile(t, work)
	keyID := pkgsign.KeyID(pub)
	out, err := runPkgCLI(t, dir, "pkg", "trust", "add", "--name", "publisher", "--key", pemPath)
	require.NoError(t, err)
	require.Contains(t, out, keyID)

	out, err = runPkgCLI(t, dir, "pkg", "trust", "list")
	require.NoError(t, err)
	require.Contains(t, out, "publisher")
	require.Contains(t, out, keyID)

	out, err = runPkgCLI(t, dir, "pkg", "trust", "list", "--json")
	require.NoError(t, err)
	var keys []cliTrustedKeyView
	require.NoError(t, json.Unmarshal([]byte(out), &keys), "output: %s", out)
	require.Len(t, keys, 1)
	require.Equal(t, keyID, keys[0].KeyID)

	// Store the artifact the package lock references.
	content := []byte("cli artifact content")
	sha := cliSumHex(content)
	artifactPath := cliWriteFile(t, work, "app.bin", content)
	out, err = runPkgCLI(t, dir, "artifact", "put", artifactPath)
	require.NoError(t, err)
	require.Contains(t, out, sha)

	// Build and sign the package, then import it.
	archive := cliTarGz(t, cliPkgFiles(t, "demo", "1.0.0", sha, int64(len(content))))
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	archivePath := cliWriteFile(t, work, "demo.opsx", archive)
	sigPath := cliWriteFile(t, work, "demo.opsx.sig", sig)

	out, err = runPkgCLI(t, dir, "pkg", "import", archivePath, "--sig", sigPath)
	require.NoError(t, err)
	require.Contains(t, out, "demo-1.0.0-1")
	require.Contains(t, out, "signed")

	// List shows the package (table and JSON).
	out, err = runPkgCLI(t, dir, "pkg", "list")
	require.NoError(t, err)
	require.Contains(t, out, "demo-1.0.0-1")
	require.Contains(t, out, "signed")

	out, err = runPkgCLI(t, dir, "pkg", "list", "--json")
	require.NoError(t, err)
	var pkgs []cliPackageView
	require.NoError(t, json.Unmarshal([]byte(out), &pkgs), "output: %s", out)
	require.Len(t, pkgs, 1)
	require.Equal(t, "demo-1.0.0-1", pkgs[0].ID)
	require.Equal(t, "signed", pkgs[0].Trust)
	require.Equal(t, keyID, pkgs[0].SignerKeyID)

	// Get prints metadata plus the original manifest and lock.
	out, err = runPkgCLI(t, dir, "pkg", "get", "demo-1.0.0-1")
	require.NoError(t, err)
	require.Contains(t, out, "package.yaml")
	require.Contains(t, out, "apiVersion: opsx.suaniao.tech/v1alpha1")
	require.Contains(t, out, "artifacts.lock")
	require.Contains(t, out, sha)

	out, err = runPkgCLI(t, dir, "pkg", "get", "demo-1.0.0-1", "--json")
	require.NoError(t, err)
	var detail struct {
		Package  cliPackageView `json:"package"`
		Manifest string         `json:"manifest"`
		Lock     string         `json:"lock"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &detail), "output: %s", out)
	require.Equal(t, "demo-1.0.0-1", detail.Package.ID)
	require.Contains(t, detail.Manifest, "name: demo")
	require.Contains(t, detail.Lock, sha)

	// Unknown ids fail with an actionable message.
	_, err = runPkgCLI(t, dir, "pkg", "get", "no-such-package")
	require.Error(t, err)
	require.Contains(t, err.Error(), "不存在")

	// Unsigned import is refused by default, accepted with the flag.
	unsigned := cliTarGz(t, cliPkgFiles(t, "unsigned-demo", "0.1.0", sha, int64(len(content))))
	unsignedPath := cliWriteFile(t, work, "unsigned.opsx", unsigned)
	_, err = runPkgCLI(t, dir, "pkg", "import", unsignedPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsigned")

	out, err = runPkgCLI(t, dir, "pkg", "import", unsignedPath, "--allow-unsigned")
	require.NoError(t, err)
	require.Contains(t, out, "unsigned-demo-0.1.0-1")
	require.Contains(t, out, "unsigned")

	// Remove the trusted key; a second removal reports it is gone.
	out, err = runPkgCLI(t, dir, "pkg", "trust", "remove", keyID)
	require.NoError(t, err)
	require.Contains(t, out, keyID)
	_, err = runPkgCLI(t, dir, "pkg", "trust", "remove", keyID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "不存在")

	// An uninitialized data directory is refused.
	_, err = runPkgCLI(t, t.TempDir(), "pkg", "list")
	require.Error(t, err)
	require.Contains(t, err.Error(), "尚未初始化")
}

func TestArtifactPutCLI(t *testing.T) {
	dir := seedPkgDir(t)
	work := t.TempDir()

	content := []byte("hello artifact")
	sha := cliSumHex(content)
	src := cliWriteFile(t, work, "payload.bin", content)

	// Put with the default name (the file's base name).
	out, err := runPkgCLI(t, dir, "artifact", "put", src)
	require.NoError(t, err)
	require.Contains(t, out, sha)
	require.Contains(t, out, "payload.bin")

	// The bytes live content-addressed under <data-dir>/artifacts.
	stored, err := os.ReadFile(filepath.Join(dir, "artifacts", sha))
	require.NoError(t, err)
	require.Equal(t, content, stored)

	// Putting identical content again deduplicates: same sha, one meta
	// record, and the first upload's name wins.
	out, err = runPkgCLI(t, dir, "artifact", "put", src, "--name", "renamed.bin")
	require.NoError(t, err)
	require.Contains(t, out, sha)

	out, err = runPkgCLI(t, dir, "artifact", "list")
	require.NoError(t, err)
	require.Contains(t, out, sha)
	require.Contains(t, out, "payload.bin")
	require.NotContains(t, out, "renamed.bin")

	out, err = runPkgCLI(t, dir, "artifact", "list", "--json")
	require.NoError(t, err)
	var metas []cliArtifactView
	require.NoError(t, json.Unmarshal([]byte(out), &metas), "output: %s", out)
	require.Len(t, metas, 1)
	require.Equal(t, sha, metas[0].SHA256)
	require.EqualValues(t, len(content), metas[0].Size)
	require.Equal(t, "payload.bin", metas[0].Name)

	// Empty content is rejected.
	empty := cliWriteFile(t, work, "empty.bin", nil)
	_, err = runPkgCLI(t, dir, "artifact", "put", empty)
	require.Error(t, err)
}

func TestPkgCLIImportBundle(t *testing.T) {
	dir := seedPkgDir(t)
	work := t.TempDir()
	ctx := context.Background()

	// Trust a publisher key directly in the store.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, st.AddTrustedKey(ctx, "publisher", pub))
	require.NoError(t, st.Close())

	// Assemble the bundle: artifact + signed package + bundle.yaml.
	content := []byte("bundle artifact content")
	sha := cliSumHex(content)
	archive := cliTarGz(t, cliPkgFiles(t, "demo", "1.0.0", sha, int64(len(content))))
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)

	files := map[string][]byte{
		"bundle.yaml":            []byte("metadata:\n  name: test-bundle\n  version: 1.0.0\n"),
		"packages/demo.opsx":     archive,
		"packages/demo.opsx.sig": sig,
		"artifacts/" + sha:       content,
	}
	var sums strings.Builder
	for _, name := range cliSortedNames(files) {
		fmt.Fprintf(&sums, "%s  %s\n", cliSumHex(files[name]), name)
	}
	sumsSig, err := pkgsign.Sign([]byte(sums.String()), priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = []byte(sums.String())
	files["SHA256SUMS.sig"] = sumsSig

	bundlePath := cliWriteFile(t, work, "bundle.tar", cliTar(t, files))
	out, err := runPkgCLI(t, dir, "pkg", "import-bundle", bundlePath)
	require.NoError(t, err)
	require.Contains(t, out, "demo-1.0.0-1")

	out, err = runPkgCLI(t, dir, "pkg", "list")
	require.NoError(t, err)
	require.Contains(t, out, "demo-1.0.0-1")
	require.Contains(t, out, "signed")

	out, err = runPkgCLI(t, dir, "artifact", "list")
	require.NoError(t, err)
	require.Contains(t, out, sha)

	// A tampered artifact (sums unchanged) rejects the whole bundle and
	// leaves no package record behind.
	tampered := make(map[string][]byte, len(files))
	for k, v := range files {
		tampered[k] = v
	}
	badContent := append([]byte(nil), content...)
	badContent[0] ^= 0xff
	tampered["artifacts/"+sha] = badContent
	tamperedPath := cliWriteFile(t, work, "tampered.tar", cliTar(t, tampered))
	_, err = runPkgCLI(t, dir, "pkg", "import-bundle", tamperedPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "integrity")

	out, err = runPkgCLI(t, dir, "pkg", "list", "--json")
	require.NoError(t, err)
	var pkgs []cliPackageView
	require.NoError(t, json.Unmarshal([]byte(out), &pkgs))
	require.Len(t, pkgs, 1, "tampered bundle must not add package records")
}

func TestPkgCLIImportBundleProduct(t *testing.T) {
	dir := seedPkgDir(t)
	work := t.TempDir()
	ctx := context.Background()

	// Trust a publisher key directly in the store.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, st.AddTrustedKey(ctx, "publisher", pub))
	require.NoError(t, st.Close())

	// Assemble a kind: Bundle product bundle referencing the demo package.
	content := []byte("product bundle artifact content")
	sha := cliSumHex(content)
	archive := cliTarGz(t, cliPkgFiles(t, "demo", "1.0.0", sha, int64(len(content))))
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	manifest := []byte(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: test-product
  version: "1.0.0"
components:
  demo: { package: demo, version: "1.0.0" }
stages:
  - name: all
    components: [demo]
topologies:
  single:
    nodes: 1
    place:
      demo: { count: 1 }
`)
	files := map[string][]byte{
		"bundle.yaml":            manifest,
		"packages/demo.opsx":     archive,
		"packages/demo.opsx.sig": sig,
		"artifacts/" + sha:       content,
	}
	var sums strings.Builder
	for _, name := range cliSortedNames(files) {
		fmt.Fprintf(&sums, "%s  %s\n", cliSumHex(files[name]), name)
	}
	sumsSig, err := pkgsign.Sign([]byte(sums.String()), priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = []byte(sums.String())
	files["SHA256SUMS.sig"] = sumsSig

	bundlePath := cliWriteFile(t, work, "product.tar", cliTar(t, files))
	out, err := runPkgCLI(t, dir, "pkg", "import-bundle", bundlePath)
	require.NoError(t, err)
	require.Contains(t, out, "demo-1.0.0-1")
	require.Contains(t, out, "test-product", "output must announce the registered product version")
	require.Contains(t, out, "1.0.0")

	st, err = store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	rec, err := st.GetProductBundle(ctx, "test-product", "1.0.0")
	require.NoError(t, err)
	require.Equal(t, string(manifest), rec.Manifest, "bundle.yaml must be stored verbatim")
}
