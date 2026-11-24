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

package pkgbuild_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/pkgbuild"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestValidateAndPreviewValidAndMissingArtifacts(t *testing.T) {
	ctx := context.Background()
	presentBody := []byte("present-artifact")
	present := digest(presentBody)
	missing := digest([]byte("missing-artifact"))
	in := demoInput(t, "demo", "1.0.0", 1, map[string]pkgformat.LockEntry{
		"bin/app":     {SHA256: present, Size: int64(len(presentBody)), Arch: "amd64"},
		"bin/missing": {SHA256: missing, Size: 4, Arch: "amd64"},
	}, false)
	wantRendered := map[string]string{
		"templates/app.conf.tmpl": "log_level=info\nversion=1.0.0\narch=amd64\n",
	}

	t.Run("nil store", func(t *testing.T) {
		res, err := pkgbuild.ValidateAndPreview(ctx, nil, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Empty(t, res.MissingArtifacts)
		require.Equal(t, pkgbuild.ExistingNone, res.ExistingStatus)
		require.Equal(t, store.PackageUsage{}, res.UsedBy)
	})

	t.Run("cancelled", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := pkgbuild.ValidateAndPreview(cancelled, nil, in)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("none", func(t *testing.T) {
		st := openStore(t)
		putArtifact(t, st, present, int64(len(presentBody)))
		res, err := pkgbuild.ValidateAndPreview(ctx, st, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Equal(t, []string{missing}, res.MissingArtifacts)
		require.Equal(t, pkgbuild.ExistingNone, res.ExistingStatus)
		require.Equal(t, store.PackageUsage{}, res.UsedBy)
	})

	t.Run("replaceable", func(t *testing.T) {
		st := openStore(t)
		putArtifact(t, st, present, int64(len(presentBody)))
		putPackage(t, st, "unsigned")
		require.NoError(t, st.PutProductBundle(ctx, store.ProductBundleRecord{
			Name: "suite", Version: "1.0.0",
			Manifest:  bundleYAML("suite", "1.0.0", "demo", "1.0.0"),
			CreatedAt: time.UnixMilli(1_700_000_000_000),
		}))
		res, err := pkgbuild.ValidateAndPreview(ctx, st, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Equal(t, []string{missing}, res.MissingArtifacts)
		require.Equal(t, pkgbuild.ExistingReplaceable, res.ExistingStatus)
		require.Equal(t, store.PackageUsage{
			Deployments: []string{},
			Adoptions:   []string{},
			Bundles:     []string{"suite@1.0.0"},
		}, res.UsedBy)
		require.False(t, res.UsedBy.InRuntimeUse())
		require.True(t, res.UsedBy.InUse())
	})

	t.Run("in_use deployment", func(t *testing.T) {
		st := openStore(t)
		putArtifact(t, st, present, int64(len(presentBody)))
		putPackage(t, st, "unsigned")
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: "dep-web", Name: "web", PackageID: "demo-1.0.0-1", Runtime: "systemd",
			Targets: "{}", Values: "{}", Bind: "{}", Rollout: "{}", Replicas: 1,
			CreatedAt: time.UnixMilli(1_700_000_000_000), UpdatedAt: time.UnixMilli(1_700_000_000_000),
		}))
		res, err := pkgbuild.ValidateAndPreview(ctx, st, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Equal(t, []string{missing}, res.MissingArtifacts)
		require.Equal(t, pkgbuild.ExistingInUse, res.ExistingStatus)
		require.Equal(t, []string{"web"}, res.UsedBy.Deployments)
		require.Empty(t, res.UsedBy.Adoptions)
		require.True(t, res.UsedBy.InRuntimeUse())
	})

	t.Run("in_use adoption", func(t *testing.T) {
		st := openStore(t)
		putArtifact(t, st, present, int64(len(presentBody)))
		putPackage(t, st, "unsigned")
		now := time.UnixMilli(1_700_000_000_000)
		require.NoError(t, st.CreateExternalService(ctx, store.ExternalServiceRecord{
			Name: "customer-db", Provides: "postgres", Version: "16.4",
			Outputs: "{}", Health: "{}", CreatedAt: now, UpdatedAt: now,
		}))
		require.NoError(t, st.CreateAdoption(ctx, store.AdoptionPlan{
			ExternalName: "customer-db", PackageID: "demo-1.0.0-1", Runtime: "systemd",
			NodeIDs: []string{"n1"}, State: "draft", CreatedAt: now, UpdatedAt: now,
		}))
		res, err := pkgbuild.ValidateAndPreview(ctx, st, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Equal(t, pkgbuild.ExistingInUse, res.ExistingStatus)
		require.Equal(t, []string{"customer-db"}, res.UsedBy.Adoptions)
		require.Empty(t, res.UsedBy.Deployments)
		require.True(t, res.UsedBy.InRuntimeUse())
	})

	t.Run("builtin", func(t *testing.T) {
		st := openStore(t)
		putArtifact(t, st, present, int64(len(presentBody)))
		putPackage(t, st, "builtin")
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
			ID: "dep-builtin", Name: "builtin-web", PackageID: "demo-1.0.0-1", Runtime: "systemd",
			Targets: "{}", Values: "{}", Bind: "{}", Rollout: "{}", Replicas: 1,
			CreatedAt: time.UnixMilli(1_700_000_000_000), UpdatedAt: time.UnixMilli(1_700_000_000_000),
		}))
		res, err := pkgbuild.ValidateAndPreview(ctx, st, in)
		assertValidPreview(t, res, err, wantRendered)
		require.Equal(t, []string{missing}, res.MissingArtifacts)
		require.Equal(t, pkgbuild.ExistingBuiltin, res.ExistingStatus)
		require.Equal(t, []string{"builtin-web"}, res.UsedBy.Deployments)
		require.True(t, res.UsedBy.InRuntimeUse())
	})
}

func TestValidateAndPreviewContentFailures(t *testing.T) {
	ctx := context.Background()
	base := demoInput(t, "demo", "1.0.0", 1, map[string]pkgformat.LockEntry{
		"bin/app": {SHA256: digest([]byte("x")), Size: 1, Arch: "amd64"},
	}, false)

	t.Run("manifest", func(t *testing.T) {
		in := base
		in.Manifest = "[\n"
		assertContentRejected(t, ctx, in, "")
	})

	t.Run("lock", func(t *testing.T) {
		in := base
		in.Lock = "[\n"
		assertContentRejected(t, ctx, in, "demo-1.0.0-1")
	})

	t.Run("validate", func(t *testing.T) {
		in := base
		in.Manifest = strings.Replace(in.Manifest, "kind: Package", "kind: NotAPackage", 1)
		res := assertContentRejected(t, ctx, in, "demo-1.0.0-1")
		require.Contains(t, strings.Join(res.Errors, "\n"), "kind")
	})

	t.Run("lock entry", func(t *testing.T) {
		in := base
		in.Lock = lockYAML(t, map[string]pkgformat.LockEntry{
			"bin/app": {SHA256: digest([]byte("x")), Size: 0, Arch: "amd64"},
		})
		res := assertContentRejected(t, ctx, in, "demo-1.0.0-1")
		require.Contains(t, strings.Join(res.Errors, "\n"), "size")
	})

	t.Run("template", func(t *testing.T) {
		in := base
		in.Templates = map[string]string{"templates/bad.tmpl": `{{ env "HOME" }}`}
		res := assertContentRejected(t, ctx, in, "demo-1.0.0-1")
		require.Nil(t, res.RenderedTemplates)
		require.Contains(t, strings.Join(res.Errors, "\n"), "templates/bad.tmpl")
	})
}

func TestBuildArchivePathTraversalRejected(t *testing.T) {
	ctx := context.Background()
	base := demoInput(t, "demo", "1.0.0", 1, map[string]pkgformat.LockEntry{
		"bin/app": {SHA256: digest([]byte("x")), Size: 1, Arch: "amd64"},
	}, false)

	cases := []struct {
		name   string
		key    string
		script bool
		want   string
	}{
		{name: "template traversal", key: "templates/../scripts/evil.sh", want: `path.Clean is "scripts/evil.sh"`},
		{name: "absolute", key: "/etc/passwd", want: "/etc/passwd"},
		{name: "script traversal", key: "scripts/../../x", script: true, want: "scripts/../../x"},
		{name: "empty template relative", key: "templates/", want: "templates/"},
		{name: "empty path", key: "", want: "empty path"},
		{name: "backslash", key: "templates\\evil.tmpl", want: "backslash"},
		{name: "outside templates", key: "README.md", want: "README.md"},
		{name: "outside scripts", key: "bin/tool", script: true, want: "bin/tool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := cloneInput(base)
			if tc.script {
				in.Scripts[tc.key] = "echo pwned\n"
			} else {
				in.Templates[tc.key] = "echo pwned\n"
			}
			if tc.key == "templates/../scripts/evil.sh" {
				require.NotEqual(t, path.Clean(tc.key), tc.key)
			}
			res, err := pkgbuild.ValidateAndPreview(ctx, nil, in)
			require.NoError(t, err)
			require.False(t, res.Valid)
			require.NotEmpty(t, res.Errors)
			require.Contains(t, strings.Join(res.Errors, "\n"), tc.want)
			_, buildErr := pkgbuild.BuildArchive(in)
			require.Error(t, buildErr)
			require.Contains(t, buildErr.Error(), tc.want)
		})
	}
}

func TestBuildArchiveDeterministicAndRoundTrip(t *testing.T) {
	body := []byte("round-trip-bytes")
	sha := digest(body)
	withScripts := demoInput(t, "demo", "1.0.0", 1, map[string]pkgformat.LockEntry{
		"bin/app": {SHA256: sha, Size: int64(len(body)), Arch: "amd64"},
	}, true)

	first, err := pkgbuild.BuildArchive(withScripts)
	require.NoError(t, err)
	second, err := pkgbuild.BuildArchive(withScripts)
	require.NoError(t, err)
	require.Equal(t, first, second)

	gh, members := readArchive(t, first)
	require.Empty(t, gh.Name)
	// gzip writes mtime 0 for the Unix epoch and the reader reports that as unset.
	require.Equal(t, []byte{0, 0, 0, 0}, first[4:8])
	require.True(t, gh.ModTime.IsZero(), "gzip modtime %s", gh.ModTime)
	names := make([]string, len(members))
	for i, m := range members {
		names[i] = m.name
		require.True(t, m.modTime.Equal(time.Unix(0, 0)), "modtime %s", m.modTime)
		if strings.HasPrefix(m.name, "scripts/") {
			require.Equal(t, int64(0o755), m.mode)
		} else {
			require.Equal(t, int64(0o644), m.mode)
		}
	}
	require.Equal(t, []string{
		"artifacts.lock",
		"package.yaml",
		"scripts/postinstall.sh",
		"templates/app.conf.tmpl",
	}, names)
	require.Equal(t, []byte(withScripts.Manifest), bodyOf(t, members, "package.yaml"))
	require.Equal(t, []byte(withScripts.Lock), bodyOf(t, members, "artifacts.lock"))
	require.Equal(t, []byte(withScripts.Templates["templates/app.conf.tmpl"]), bodyOf(t, members, "templates/app.conf.tmpl"))
	require.Equal(t, []byte(withScripts.Scripts["scripts/postinstall.sh"]), bodyOf(t, members, "scripts/postinstall.sh"))

	preview, err := pkgbuild.ValidateAndPreview(context.Background(), nil, withScripts)
	require.NoError(t, err)
	require.True(t, preview.Valid)
	require.True(t, preview.HasScripts)

	noScripts := demoInput(t, "demo", "1.0.0", 1, map[string]pkgformat.LockEntry{
		"bin/app": {SHA256: sha, Size: int64(len(body)), Arch: "amd64"},
	}, false)
	archive, err := pkgbuild.BuildArchive(noScripts)
	require.NoError(t, err)
	st := openStore(t)
	putArtifact(t, st, sha, int64(len(body)))
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	importer := pkgimport.NewImporter(st, arts, true)
	got, err := importer.ImportPackage(context.Background(), archive, nil)
	require.NoError(t, err)
	require.Equal(t, "demo-1.0.0-1", got.ID())
	rec, err := st.GetPackage(context.Background(), got.ID())
	require.NoError(t, err)
	require.Contains(t, string(rec.Templates), "templates/app.conf.tmpl")
	require.Contains(t, string(rec.Manifest), "kind: Package")

	// The byte-identical archive carries scripts/, so import needs a signature.
	signedStore := openStore(t)
	putArtifact(t, signedStore, sha, int64(len(body)))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, signedStore.AddTrustedKey(context.Background(), "publisher", pub))
	sig, err := pkgsign.Sign(first, priv)
	require.NoError(t, err)
	signedArts := artifact.NewService(filepath.Join(t.TempDir(), "signed-artifacts"), signedStore)
	signedPkg, err := pkgimport.NewImporter(signedStore, signedArts, false).ImportPackage(context.Background(), first, sig)
	require.NoError(t, err)
	require.Equal(t, "demo-1.0.0-1", signedPkg.ID())
}

func TestBuildSignedZipRejectsUnsafeID(t *testing.T) {
	archive := []byte("archive-bytes")
	sig := []byte("sig-bytes")
	for _, id := range []string{"", "../demo-1.0.0-1", "nested/demo-1.0.0-1", `nested\demo-1.0.0-1`, "demo..1.0.0-1"} {
		_, err := pkgbuild.BuildSignedZip(id, archive, sig)
		require.Error(t, err, "id %q", id)
	}
	packed, err := pkgbuild.BuildSignedZip("demo-1.0.0-1", archive, sig)
	require.NoError(t, err)
	require.NotEmpty(t, packed)
}

func TestBuildSignedZip(t *testing.T) {
	id := "demo-1.0.0-1"
	archive := []byte("archive-bytes")
	sig := []byte("sig-bytes")
	packed, err := pkgbuild.BuildSignedZip(id, archive, sig)
	require.NoError(t, err)

	zr, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	require.NoError(t, err)
	require.Len(t, zr.File, 2)
	got := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		got[f.Name] = b
	}
	require.Equal(t, archive, got[id+".opsx"])
	require.Equal(t, sig, got[id+".opsx.sig"])
}

func assertValidPreview(t *testing.T, res pkgbuild.ValidationResult, err error, rendered map[string]string) {
	t.Helper()
	require.NoError(t, err)
	require.True(t, res.Valid)
	require.Empty(t, res.Errors)
	require.Equal(t, "demo-1.0.0-1", res.TargetID)
	require.Equal(t, rendered, res.RenderedTemplates)
	require.False(t, res.HasScripts)
}

func assertContentRejected(t *testing.T, ctx context.Context, in pkgbuild.Input, targetID string) pkgbuild.ValidationResult {
	t.Helper()
	res, err := pkgbuild.ValidateAndPreview(ctx, nil, in)
	require.NoError(t, err)
	require.False(t, res.Valid)
	require.NotEmpty(t, res.Errors)
	require.Equal(t, targetID, res.TargetID)
	_, buildErr := pkgbuild.BuildArchive(in)
	require.Error(t, buildErr)
	for _, msg := range res.Errors {
		require.Contains(t, buildErr.Error(), msg)
	}
	return res
}

func demoInput(t *testing.T, name, version string, revision int, entries map[string]pkgformat.LockEntry, withScript bool) pkgbuild.Input {
	t.Helper()
	in := pkgbuild.Input{
		Manifest: demoManifest(name, version, revision),
		Lock:     lockYAML(t, entries),
		Templates: map[string]string{
			"templates/app.conf.tmpl": "log_level={{ .Params.log_level }}\nversion={{ .Version }}\narch={{ .Arch }}\n",
		},
		Scripts: map[string]string{},
	}
	if withScript {
		in.Scripts["scripts/postinstall.sh"] = "#!/bin/sh\necho ok\n"
	}
	return in
}

func demoManifest(name, version string, revision int) string {
	return strings.Join([]string{
		"apiVersion: opsx.suaniao.tech/v1alpha1",
		"kind: Package",
		"metadata:",
		"  name: " + name,
		"  version: " + version,
		"  revision: " + strconv.Itoa(revision),
		"platforms:",
		"  - linux/amd64",
		"runtimes:",
		"  static:",
		`    command: ["bin/app"]`,
		"health:",
		"  readiness:",
		"    type: tcp",
		"    port: 8080",
		"params:",
		"  type: object",
		"  properties:",
		"    log_level:",
		"      type: string",
		"      default: info",
		"",
	}, "\n")
}

func lockYAML(t *testing.T, entries map[string]pkgformat.LockEntry) string {
	t.Helper()
	b, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	return string(b)
}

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

func cloneInput(in pkgbuild.Input) pkgbuild.Input {
	in.Templates = cloneMap(in.Templates)
	in.Scripts = cloneMap(in.Scripts)
	return in
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func putArtifact(t *testing.T, st *store.Store, sha string, size int64) {
	t.Helper()
	require.NoError(t, st.PutArtifactMeta(context.Background(), store.ArtifactMeta{
		SHA256: sha, Size: size, Name: "bin/app", CreatedAt: time.UnixMilli(1_700_000_000_000),
	}))
}

func putPackage(t *testing.T, st *store.Store, trust string) {
	t.Helper()
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID: "demo-1.0.0-1", Name: "demo", Version: "1.0.0", Revision: 1,
		Manifest: []byte("kind: Package\n"), Lock: []byte("artifacts: {}\n"),
		Trust: trust, CreatedAt: time.UnixMilli(1_700_000_000_000),
	}))
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type archiveMember struct {
	name    string
	mode    int64
	modTime time.Time
	body    []byte
}

func readArchive(t *testing.T, archive []byte) (gzip.Header, []archiveMember) {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(archive))
	require.NoError(t, err)
	defer gr.Close()
	tr := tar.NewReader(gr)
	var members []archiveMember
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		members = append(members, archiveMember{
			name: hdr.Name, mode: hdr.Mode, modTime: hdr.ModTime, body: body,
		})
	}
	return gr.Header, members
}

func bodyOf(t *testing.T, members []archiveMember, name string) []byte {
	t.Helper()
	for _, m := range members {
		if m.name == name {
			return m.body
		}
	}
	t.Fatalf("archive missing %s", name)
	return nil
}
