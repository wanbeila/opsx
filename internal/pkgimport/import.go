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

// Package pkgimport implements control-plane import of opsx installation
// packages: single .opsx archives (tar.gz with an optional detached ed25519
// signature) and offline bundles (tar archives carrying bundle.yaml, signed
// packages, content-addressed artifacts and a signed SHA256SUMS manifest).
//
// Import is verify-then-register: archives are checked for unsafe entries,
// signatures are verified against the trusted keys table, manifests and
// templates are validated, and every artifact referenced by a package lock
// must already exist in the artifact store before the package is recorded.
package pkgimport

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// maxEntries caps the number of tar entries accepted in a package or bundle
// archive, bounding resource use during extraction.
const maxEntries = 10000

var (
	// ErrUnsafeArchive reports an archive entry that could escape the
	// extraction root (path traversal, absolute path, symlink or other
	// non-regular entry), a duplicate entry, or too many entries.
	ErrUnsafeArchive = errors.New("pkgimport: unsafe archive")
	// ErrUnsignedRejected reports an unsigned package rejected because the
	// importer is configured to require signatures.
	ErrUnsignedRejected = errors.New("pkgimport: unsigned package rejected")
	// ErrUnsignedScripts reports an unsigned package carrying scripts/,
	// which is rejected regardless of configuration.
	ErrUnsignedScripts = errors.New("pkgimport: unsigned package contains scripts")
	// ErrPackageProtected reports an import that would overwrite a builtin
	// package or a package referenced by a deployment or adoption.
	ErrPackageProtected = errors.New("pkgimport: package cannot be overwritten")
	// ErrUntrustedKey reports a package signature whose key_id is not in
	// the trusted keys table.
	ErrUntrustedKey = errors.New("pkgimport: signature key not trusted")
	// ErrBundleTampered reports a bundle that failed integrity verification:
	// SHA256SUMS.sig does not verify against any trusted key, a listed file
	// is missing or its hash differs, or an extracted file is not listed.
	ErrBundleTampered = errors.New("pkgimport: bundle failed integrity verification")
)

// Importer imports packages and bundles into the control plane.
type Importer struct {
	st              *store.Store
	arts            *artifact.Service
	allowUnsignedFn func(context.Context) bool
}

// NewImporter creates an importer backed by st (packages and trusted keys)
// and arts (artifact bytes). When allowUnsigned is false, packages without a
// signature file are rejected; unsigned packages with scripts are always
// rejected. The decision is fixed for the lifetime of the importer.
func NewImporter(st *store.Store, arts *artifact.Service, allowUnsigned bool) *Importer {
	return NewDynamicImporter(st, arts, func(context.Context) bool { return allowUnsigned })
}

// NewDynamicImporter is NewImporter with a per-import allow-unsigned
// decision. allowUnsigned is called for every unsigned package. A nil
// function rejects unsigned packages. Unsigned packages with scripts are
// always rejected.
func NewDynamicImporter(st *store.Store, arts *artifact.Service, allowUnsigned func(context.Context) bool) *Importer {
	if allowUnsigned == nil {
		allowUnsigned = func(context.Context) bool { return false }
	}
	return &Importer{st: st, arts: arts, allowUnsignedFn: allowUnsigned}
}

// ImportPackage imports a single .opsx archive (tar.gz). sigFile is the
// detached JSON signature, or nil for an unsigned package. The archive is
// extracted safely, the signature (if any) is verified against the trusted
// keys table, the manifest, lock and templates are validated, and every lock
// artifact must already exist in the artifact store. On success the package
// record (original manifest and lock bytes plus the templates/ contents as a
// JSON map) is stored and the parsed package returned. Re-importing the same
// package id replaces the previous record, unless that record has trust
// "builtin" or a deployment or adoption references it, in which case the
// import returns ErrPackageProtected.
func (im *Importer) ImportPackage(ctx context.Context, archive, sigFile []byte) (pkgformat.Package, error) {
	p, rec, err := im.preparePackage(ctx, archive, sigFile)
	if err != nil {
		return pkgformat.Package{}, err
	}
	if err := im.st.PutPackage(ctx, rec); err != nil {
		return pkgformat.Package{}, err
	}
	return p, nil
}

// ImportBundle imports an offline bundle tar at bundleTar, discarding the
// product bundle registration (if any). It is a compatibility wrapper
// around ImportBundleProduct; see there for the verification order.
func (im *Importer) ImportBundle(ctx context.Context, bundleTar string) ([]pkgformat.Package, error) {
	_, pkgs, err := im.ImportBundleProduct(ctx, bundleTar)
	return pkgs, err
}

// ImportBundleProduct imports an offline bundle tar at bundleTar. The
// bundle must contain bundle.yaml, packages/*.opsx each with a matching
// .opsx.sig, artifacts/<sha256> files, SHA256SUMS and SHA256SUMS.sig.
// Verification order is: SHA256SUMS.sig against the trusted keys table,
// then every SHA256SUMS line against the extracted files (and no unlisted
// file may be present). Only then are artifacts stored and packages
// imported; every package in a bundle must be signed. All packages are
// fully validated before any is registered, so a failure leaves no partial
// package records. Artifacts stored before a later failure stay in the
// store: they are content-addressed and deduplicated, which is harmless.
//
// A bundle.yaml declaring kind: Bundle is a product version manifest
// (spec 03 section 18): it is fully validated with pkgformat.ParseBundle,
// every component package must exist at the declared version (in this
// bundle or already in the package store), and the manifest is registered
// verbatim via store.PutProductBundle. A legacy metadata-only bundle.yaml
// yields a nil bundle and no registration.
func (im *Importer) ImportBundleProduct(ctx context.Context, bundleTar string) (*pkgformat.Bundle, []pkgformat.Package, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	f, err := os.Open(bundleTar)
	if err != nil {
		return nil, nil, fmt.Errorf("pkgimport: open bundle: %w", err)
	}
	defer f.Close()

	stageDir, err := os.MkdirTemp("", "opsx-bundle-")
	if err != nil {
		return nil, nil, fmt.Errorf("pkgimport: create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	if err := extractBundleToDir(ctx, f, stageDir); err != nil {
		return nil, nil, err
	}

	sums, err := os.ReadFile(filepath.Join(stageDir, "SHA256SUMS"))
	if err != nil {
		return nil, nil, fmt.Errorf("pkgimport: read SHA256SUMS: %w", err)
	}
	sumsSig, err := os.ReadFile(filepath.Join(stageDir, "SHA256SUMS.sig"))
	if err != nil {
		return nil, nil, fmt.Errorf("pkgimport: read SHA256SUMS.sig: %w", err)
	}
	if err := im.verifySumsSignature(ctx, sums, sumsSig); err != nil {
		return nil, nil, err
	}
	entries, err := parseSums(sums)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyBundleFiles(stageDir, entries); err != nil {
		return nil, nil, err
	}

	manifest, err := os.ReadFile(filepath.Join(stageDir, "bundle.yaml"))
	if err != nil {
		return nil, nil, fmt.Errorf("pkgimport: read bundle.yaml: %w", err)
	}
	bundle, bundleName, bundleVersion, err := parseBundleManifest(manifest)
	if err != nil {
		return nil, nil, err
	}

	// Store artifacts first so the packages' lock checks find them.
	if err := im.putBundleArtifacts(ctx, stageDir, entries); err != nil {
		return nil, nil, err
	}

	names, err := bundlePackageNames(stageDir)
	if err != nil {
		return nil, nil, err
	}
	type prepared struct {
		pkg pkgformat.Package
		rec store.PackageRecord
	}
	ready := make([]prepared, 0, len(names))
	for _, base := range names {
		archive, err := os.ReadFile(filepath.Join(stageDir, "packages", base))
		if err != nil {
			return nil, nil, fmt.Errorf("pkgimport: read package %s: %w", base, err)
		}
		sig, err := os.ReadFile(filepath.Join(stageDir, "packages", base+".sig"))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, fmt.Errorf("pkgimport: package %s has no .sig: bundle packages must be signed", base)
			}
			return nil, nil, fmt.Errorf("pkgimport: read signature for %s: %w", base, err)
		}
		if len(sig) == 0 {
			return nil, nil, fmt.Errorf("pkgimport: package %s has an empty .sig: bundle packages must be signed", base)
		}
		p, rec, err := im.preparePackage(ctx, archive, sig)
		if err != nil {
			return nil, nil, fmt.Errorf("pkgimport: package %s: %w", base, err)
		}
		ready = append(ready, prepared{pkg: p, rec: rec})
	}

	pkgs := make([]pkgformat.Package, 0, len(ready))
	for _, r := range ready {
		if err := im.st.PutPackage(ctx, r.rec); err != nil {
			return nil, nil, err
		}
		pkgs = append(pkgs, r.pkg)
	}
	// Register the product version after its component packages so the
	// component check can resolve batch packages from the store too.
	if bundle != nil {
		if err := im.registerProductBundle(ctx, bundle, manifest, pkgs); err != nil {
			return nil, nil, err
		}
	}
	slog.Info("pkgimport: bundle imported", "bundle", bundleName, "version", bundleVersion, "packages", len(pkgs))
	return bundle, pkgs, nil
}

// registerProductBundle records a parsed product bundle version after its
// component packages have been imported. Every component's package must
// exist at the declared version, either among the packages imported from
// this bundle or already in the package store; otherwise the bundle is
// rejected without registration. The bundle.yaml bytes are stored
// verbatim. Re-importing the same (name, version) upserts the manifest.
func (im *Importer) registerProductBundle(ctx context.Context, b *pkgformat.Bundle, manifest []byte, imported []pkgformat.Package) error {
	// Package ids embed the revision, which is unknown for packages
	// imported earlier, so resolve components by name+version over the
	// package list instead of GetPackage(id).
	have := make(map[string]bool, len(imported))
	for _, p := range imported {
		have[p.Metadata.Name+"@"+p.Metadata.Version] = true
	}
	var unresolved []string
	for _, name := range sortedKeys(b.Components) {
		comp := b.Components[name]
		if !have[comp.Package+"@"+comp.Version] {
			unresolved = append(unresolved, name)
		}
	}
	if len(unresolved) > 0 {
		recs, err := im.st.ListPackages(ctx)
		if err != nil {
			return err
		}
		stored := make(map[string]bool, len(recs))
		for _, rec := range recs {
			stored[rec.Name+"@"+rec.Version] = true
		}
		var missing []string
		for _, name := range unresolved {
			comp := b.Components[name]
			if !stored[comp.Package+"@"+comp.Version] {
				missing = append(missing, fmt.Sprintf("%s (package %s version %s)", name, comp.Package, comp.Version))
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("pkgimport: bundle %s: components missing from the bundle and package store: %s",
				b.Metadata.Name, strings.Join(missing, ", "))
		}
	}
	if err := im.st.PutProductBundle(ctx, store.ProductBundleRecord{
		Name:      b.Metadata.Name,
		Version:   b.Metadata.Version,
		Manifest:  string(manifest),
		CreatedAt: time.Now(),
	}); err != nil {
		return err
	}
	slog.Info("pkgimport: product bundle registered", "bundle", b.Metadata.Name, "version", b.Metadata.Version, "components", len(b.Components))
	return nil
}

// preparePackage runs the full single-package validation pipeline (extract,
// trust, parse, validate, artifact presence) and returns the parsed package
// plus its store record without writing anything. Both ImportPackage and
// ImportBundle use it so a bundle can validate every package before
// registering any.
func (im *Importer) preparePackage(ctx context.Context, archive, sigFile []byte) (pkgformat.Package, store.PackageRecord, error) {
	files, err := extractPackageFiles(ctx, archive)
	if err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}

	trust := pkgsign.TrustUnsigned
	signerKeyID := ""
	if len(sigFile) > 0 {
		keyID, err := im.verifyPackageSignature(ctx, archive, sigFile)
		if err != nil {
			return pkgformat.Package{}, store.PackageRecord{}, err
		}
		trust = pkgsign.TrustSigned
		signerKeyID = keyID
	} else {
		if !im.allowUnsignedFn(ctx) {
			return pkgformat.Package{}, store.PackageRecord{},
				fmt.Errorf("%w: provide a signature or enable allow_unsigned", ErrUnsignedRejected)
		}
		for _, name := range sortedKeys(files) {
			if strings.HasPrefix(name, "scripts/") {
				return pkgformat.Package{}, store.PackageRecord{},
					fmt.Errorf("%w: %s", ErrUnsignedScripts, name)
			}
		}
	}

	manifest, ok := files["package.yaml"]
	if !ok {
		return pkgformat.Package{}, store.PackageRecord{}, errors.New("pkgimport: package.yaml is required")
	}
	p, err := pkgformat.ParsePackage(manifest)
	if err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}
	lockBytes, ok := files["artifacts.lock"]
	if !ok {
		return pkgformat.Package{}, store.PackageRecord{}, errors.New("pkgimport: artifacts.lock is required")
	}
	lock, err := pkgformat.ParseLock(lockBytes)
	if err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}
	if err := pkgformat.Validate(p, lock); err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}

	templates := make(map[string]string)
	for name, b := range files {
		if strings.HasPrefix(name, "templates/") {
			templates[name] = string(b)
		}
	}
	if err := render.ValidateTemplates(p, templates); err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}
	// Keep the template contents with the record: the deployment API
	// renders them at deploy/preview time (the archive itself is not
	// stored). An empty map encodes as "{}", the store's no-templates
	// default.
	templatesJSON, err := json.Marshal(templates)
	if err != nil {
		return pkgformat.Package{}, store.PackageRecord{}, fmt.Errorf("pkgimport: encode templates: %w", err)
	}

	// Every lock artifact must already be in the store; list all missing
	// ones so the operator can supply them in one pass.
	missing := make(map[string]bool)
	for _, entry := range lock.Artifacts {
		has, err := im.st.HasArtifact(ctx, entry.SHA256)
		if err != nil {
			return pkgformat.Package{}, store.PackageRecord{}, err
		}
		if !has {
			missing[entry.SHA256] = true
		}
	}
	if len(missing) > 0 {
		shas := make([]string, 0, len(missing))
		for sha := range missing {
			shas = append(shas, sha)
		}
		sort.Strings(shas)
		return pkgformat.Package{}, store.PackageRecord{},
			fmt.Errorf("pkgimport: package %s requires artifacts missing from the store: %s", p.ID(), strings.Join(shas, ", "))
	}

	existing, err := im.st.GetPackage(ctx, p.ID())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return pkgformat.Package{}, store.PackageRecord{}, err
	}
	if err == nil {
		nextRevision := p.Metadata.Revision + 1
		if existing.Trust == "builtin" {
			return pkgformat.Package{}, store.PackageRecord{}, fmt.Errorf("%w: package %s has trust builtin; import revision %d instead", ErrPackageProtected, p.ID(), nextRevision)
		}
		usage, err := im.st.PackageUsage(ctx, p.ID())
		if err != nil {
			return pkgformat.Package{}, store.PackageRecord{}, err
		}
		if usage.InRuntimeUse() {
			refs := append(append([]string{}, usage.Deployments...), usage.Adoptions...)
			return pkgformat.Package{}, store.PackageRecord{}, fmt.Errorf("%w: package %s is referenced by %s; import revision %d instead", ErrPackageProtected, p.ID(), strings.Join(refs, ", "), nextRevision)
		}
	}

	rec := store.PackageRecord{
		ID:          p.ID(),
		Name:        p.Metadata.Name,
		Version:     p.Metadata.Version,
		Revision:    p.Metadata.Revision,
		Manifest:    manifest,
		Lock:        lockBytes,
		Templates:   templatesJSON,
		Trust:       string(trust),
		SignerKeyID: signerKeyID,
		CreatedAt:   time.Now(),
	}
	return *p, rec, nil
}

// verifyPackageSignature checks sigFile against archive using the trusted
// key named by the signature's key_id, returning that key id on success.
func (im *Importer) verifyPackageSignature(ctx context.Context, archive, sigFile []byte) (string, error) {
	keyID, err := signatureKeyID(sigFile)
	if err != nil {
		return "", err
	}
	_, pub, err := im.st.GetTrustedKey(ctx, keyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: %s", ErrUntrustedKey, keyID)
		}
		return "", err
	}
	if err := pkgsign.Verify(archive, sigFile, pub); err != nil {
		return "", fmt.Errorf("pkgimport: verify package signature: %w", err)
	}
	return keyID, nil
}

// verifySumsSignature verifies SHA256SUMS.sig against sums. The key named by
// the signature's key_id is tried first; any other trusted key is accepted as
// a fallback (the sums may be signed by a different trusted publisher key
// than the packages). Failure returns ErrBundleTampered.
func (im *Importer) verifySumsSignature(ctx context.Context, sums, sig []byte) error {
	keyID, err := signatureKeyID(sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleTampered, err)
	}
	if _, pub, err := im.st.GetTrustedKey(ctx, keyID); err == nil {
		if pkgsign.Verify(sums, sig, pub) == nil {
			return nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	keys, err := im.st.ListTrustedKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if pkgsign.Verify(sums, sig, k.PubKey) == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: no trusted key verifies SHA256SUMS.sig (key_id %s)", ErrBundleTampered, keyID)
}

// signatureKeyID extracts key_id from a JSON signature file.
func signatureKeyID(sigFile []byte) (string, error) {
	var f struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(sigFile, &f); err != nil {
		return "", fmt.Errorf("pkgimport: parse signature file: %w: %v", pkgsign.ErrBadSignature, err)
	}
	if f.KeyID == "" {
		return "", fmt.Errorf("pkgimport: signature file has no key_id: %w", pkgsign.ErrBadSignature)
	}
	return f.KeyID, nil
}

// extractPackageFiles extracts a .opsx tar.gz archive into memory, keyed by
// cleaned relative slash path. Only regular files and directories are
// accepted; unsafe names, links, duplicates and more than maxEntries entries
// are rejected with ErrUnsafeArchive.
func extractPackageFiles(ctx context.Context, archive []byte) (map[string][]byte, error) {
	tr, closer, err := openTar(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("pkgimport: open package archive: %w", err)
	}
	defer closer.Close()

	files := make(map[string][]byte)
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("pkgimport: read package tar: %w", err)
		}
		count++
		if count > maxEntries {
			return nil, fmt.Errorf("%w: more than %d entries", ErrUnsafeArchive, maxEntries)
		}
		name, err := cleanEntryName(hdr.Name)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %q (%v)", ErrUnsafeArchive, hdr.Name, err)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			return nil, fmt.Errorf("%w: entry %q has unsupported type %d", ErrUnsafeArchive, hdr.Name, hdr.Typeflag)
		}
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrUnsafeArchive, name)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("pkgimport: read entry %q: %w", name, err)
		}
		files[name] = b
	}
	return files, nil
}

// extractBundleToDir extracts a bundle tar (optionally gzip-compressed) into
// destDir with the same safety rules as extractPackageFiles.
func extractBundleToDir(ctx context.Context, r io.Reader, destDir string) error {
	tr, closer, err := openTar(r)
	if err != nil {
		return fmt.Errorf("pkgimport: open bundle archive: %w", err)
	}
	defer closer.Close()

	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("pkgimport: read bundle tar: %w", err)
		}
		count++
		if count > maxEntries {
			return fmt.Errorf("%w: more than %d entries", ErrUnsafeArchive, maxEntries)
		}
		name, err := cleanEntryName(hdr.Name)
		if err != nil {
			return fmt.Errorf("%w: entry %q (%v)", ErrUnsafeArchive, hdr.Name, err)
		}
		target := filepath.Join(destDir, filepath.FromSlash(name))
		// Defense in depth: the resolved target must stay inside destDir.
		rel, err := filepath.Rel(destDir, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: entry %q escapes extraction dir", ErrUnsafeArchive, hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("pkgimport: create dir %s: %w", target, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("pkgimport: create dir for %s: %w", target, err)
			}
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				return fmt.Errorf("pkgimport: create %s: %w", target, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return fmt.Errorf("pkgimport: extract %s: %w", target, err)
			}
			if err := out.Close(); err != nil {
				return fmt.Errorf("pkgimport: close %s: %w", target, err)
			}
		default:
			return fmt.Errorf("%w: entry %q has unsupported type %d", ErrUnsafeArchive, hdr.Name, hdr.Typeflag)
		}
	}
	return nil
}

// openTar returns a tar reader over r, transparently decompressing gzip when
// the stream starts with the gzip magic bytes. The returned closer must be
// closed when done (a no-op for uncompressed streams).
func openTar(r io.Reader) (*tar.Reader, io.Closer, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, nil, err
	}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return tar.NewReader(gr), gr, nil
	}
	return tar.NewReader(br), io.NopCloser(br), nil
}

// cleanEntryName validates an archive member name and returns its cleaned
// relative slash form. It rejects empty names, backslashes, POSIX or Windows
// absolute paths, and any ".." path element, so the result can never escape
// the extraction root.
func cleanEntryName(name string) (string, error) {
	if name == "" {
		return "", errors.New("empty name")
	}
	if strings.Contains(name, `\`) {
		return "", errors.New("backslash in name")
	}
	if strings.HasPrefix(name, "/") {
		return "", errors.New("absolute path")
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", errors.New("absolute path with volume")
	}
	for _, elem := range strings.Split(name, "/") {
		if elem == ".." {
			return "", errors.New("parent directory element")
		}
	}
	cleaned := path.Clean(name)
	if cleaned == "." || path.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("path escapes archive root")
	}
	return cleaned, nil
}

// parseSums parses SHA256SUMS content: one "<sha256>  <relative path>" entry
// per line (two spaces, sha256sum text-mode format). Blank lines are skipped;
// malformed lines, unsafe paths and duplicates are rejected.
func parseSums(b []byte) (map[string]string, error) {
	entries := make(map[string]string)
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lineNo := i + 1
		if len(line) < sha256.Size*2+2 {
			return nil, fmt.Errorf("pkgimport: SHA256SUMS line %d: too short", lineNo)
		}
		sha := line[:sha256.Size*2]
		if !isSHA256Hex(sha) {
			return nil, fmt.Errorf("pkgimport: SHA256SUMS line %d: invalid sha256 %q", lineNo, sha)
		}
		if line[sha256.Size*2:sha256.Size*2+2] != "  " {
			return nil, fmt.Errorf("pkgimport: SHA256SUMS line %d: expected two spaces after the hash", lineNo)
		}
		name, err := cleanEntryName(line[sha256.Size*2+2:])
		if err != nil {
			return nil, fmt.Errorf("pkgimport: SHA256SUMS line %d: unsafe path (%v)", lineNo, err)
		}
		if _, dup := entries[name]; dup {
			return nil, fmt.Errorf("pkgimport: SHA256SUMS line %d: duplicate path %q", lineNo, name)
		}
		entries[name] = sha
	}
	if len(entries) == 0 {
		return nil, errors.New("pkgimport: SHA256SUMS is empty")
	}
	return entries, nil
}

// verifyBundleFiles checks the extracted bundle against SHA256SUMS: every
// listed file must exist as a regular file with a matching hash, and every
// extracted file except SHA256SUMS and SHA256SUMS.sig must be listed, so no
// unverified content can ride along. Any violation returns ErrBundleTampered.
func verifyBundleFiles(stageDir string, entries map[string]string) error {
	for _, name := range sortedKeys(entries) {
		p := filepath.Join(stageDir, filepath.FromSlash(name))
		info, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("%w: listed file %s is missing: %v", ErrBundleTampered, name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: listed file %s is not a regular file", ErrBundleTampered, name)
		}
		got, err := hashFile(p)
		if err != nil {
			return err
		}
		if got != entries[name] {
			return fmt.Errorf("%w: checksum mismatch for %s", ErrBundleTampered, name)
		}
	}
	walkErr := filepath.WalkDir(stageDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(stageDir, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if name == "SHA256SUMS" || name == "SHA256SUMS.sig" {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: unexpected non-regular file %s", ErrBundleTampered, name)
		}
		if _, ok := entries[name]; !ok {
			return fmt.Errorf("%w: file %s is not listed in SHA256SUMS", ErrBundleTampered, name)
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	return nil
}

// putBundleArtifacts stores every file under artifacts/ into the artifact
// service. File names must be the content's sha256 (verified against
// SHA256SUMS); Service.Put recomputes the hash as a second check. A bundle
// without an artifacts/ directory is accepted (its packages' artifacts must
// then already be in the store).
func (im *Importer) putBundleArtifacts(ctx context.Context, stageDir string, entries map[string]string) error {
	artDir := filepath.Join(stageDir, "artifacts")
	des, err := os.ReadDir(artDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pkgimport: read artifacts dir: %w", err)
	}
	for _, de := range des {
		name := de.Name()
		if !de.Type().IsRegular() {
			return fmt.Errorf("pkgimport: artifacts/%s is not a regular file", name)
		}
		if !isSHA256Hex(name) {
			return fmt.Errorf("pkgimport: artifact file %q must be named by its sha256", name)
		}
		if entries["artifacts/"+name] != name {
			return fmt.Errorf("%w: artifact %s hash does not match its file name", ErrBundleTampered, name)
		}
		f, err := os.Open(filepath.Join(artDir, name))
		if err != nil {
			return fmt.Errorf("pkgimport: open artifact %s: %w", name, err)
		}
		_, err = im.arts.Put(ctx, name, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("pkgimport: store artifact %s: %w", name, err)
		}
	}
	return nil
}

// bundlePackageNames returns the sorted base names of the .opsx packages
// under packages/. The directory must exist and hold at least one package.
func bundlePackageNames(stageDir string) ([]string, error) {
	pkgDir := filepath.Join(stageDir, "packages")
	des, err := os.ReadDir(pkgDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("pkgimport: bundle has no packages/ directory")
	}
	if err != nil {
		return nil, fmt.Errorf("pkgimport: read packages dir: %w", err)
	}
	names := make([]string, 0, len(des))
	for _, de := range des {
		if !de.Type().IsRegular() {
			return nil, fmt.Errorf("pkgimport: packages/%s is not a regular file", de.Name())
		}
		if strings.HasSuffix(de.Name(), ".opsx") {
			names = append(names, de.Name())
		}
	}
	if len(names) == 0 {
		return nil, errors.New("pkgimport: bundle contains no packages")
	}
	sort.Strings(names)
	return names, nil
}

// parseBundleManifest interprets bundle.yaml bytes. A manifest declaring
// a kind is a product version manifest and must be kind: Bundle, fully
// validated by pkgformat.ParseBundle; a legacy metadata-only manifest
// (no kind) yields a nil bundle with just its name and version for
// logging, keeping M2-era bundles importable.
func parseBundleManifest(b []byte) (*pkgformat.Bundle, string, string, error) {
	var probe struct {
		Kind string `yaml:"kind"`
	}
	if err := yaml.Unmarshal(b, &probe); err != nil {
		return nil, "", "", fmt.Errorf("pkgimport: parse bundle.yaml: %w", err)
	}
	if probe.Kind == "" {
		name, version, err := readBundleMeta(b)
		return nil, name, version, err
	}
	bundle, err := pkgformat.ParseBundle(b)
	if err != nil {
		return nil, "", "", err
	}
	return bundle, bundle.Metadata.Name, bundle.Metadata.Version, nil
}

// readBundleMeta parses metadata.name and metadata.version from a legacy
// metadata-only bundle.yaml.
func readBundleMeta(b []byte) (name, version string, err error) {
	var meta struct {
		Metadata struct {
			Name    string `yaml:"name"`
			Version string `yaml:"version"`
		} `yaml:"metadata"`
	}
	if err := yaml.Unmarshal(b, &meta); err != nil {
		return "", "", fmt.Errorf("pkgimport: parse bundle.yaml: %w", err)
	}
	return meta.Metadata.Name, meta.Metadata.Version, nil
}

// hashFile returns the lowercase hex SHA-256 of the file at p.
func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("pkgimport: open %s: %w", p, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("pkgimport: hash %s: %w", p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// isSHA256Hex reports whether s is a 64-character lowercase hex string, the
// canonical encoding produced by hex.EncodeToString.
func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// sortedKeys returns the keys of m in sorted order, for deterministic
// iteration and error messages.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
