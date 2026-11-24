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

// Package pkgbuild validates installation-package sources and builds
// deterministic .opsx archives. HTTP and CLI package commands share this
// engine; it does not register routes or write to the store.
package pkgbuild

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// maxArchiveBytes is the largest .opsx archive BuildArchive will return.
const maxArchiveBytes = 256 << 20

// Input is the package source a builder validates and packs. Manifest and
// Lock are the package.yaml and artifacts.lock documents. Templates and
// Scripts are archive members keyed by their package-relative paths.
type Input struct {
	Manifest  string
	Lock      string
	Templates map[string]string
	Scripts   map[string]string
}

// ExistingStatus is how the target package id already sits in the store.
type ExistingStatus string

const (
	// ExistingNone means the package id is not in the store. A nil store
	// also reports none, because no lookup is performed.
	ExistingNone ExistingStatus = "none"
	// ExistingReplaceable means a row exists, it is not builtin, and no
	// deployment or adoption references it. A bundle reference alone stays
	// replaceable.
	ExistingReplaceable ExistingStatus = "replaceable"
	// ExistingInUse means a deployment or adoption references the package.
	ExistingInUse ExistingStatus = "in_use"
	// ExistingBuiltin means the stored row has trust "builtin". Builtin
	// wins even when a deployment or adoption also references the package.
	ExistingBuiltin ExistingStatus = "builtin"
)

// ValidationResult is the preview of one package build. Valid is false
// when the manifest, lock, template render, or path check fails; those
// failures are listed in Errors and ValidateAndPreview still returns a
// nil error. A missing artifact is listed in MissingArtifacts and does
// not by itself clear Valid.
type ValidationResult struct {
	Valid             bool
	TargetID          string
	Errors            []string
	MissingArtifacts  []string
	RenderedTemplates map[string]string
	HasScripts        bool
	ExistingStatus    ExistingStatus
	UsedBy            store.PackageUsage
}

type checkedInput struct {
	pkg      *pkgformat.Package
	lock     *pkgformat.Lock
	rendered map[string]string
	problems []string
}

// ValidateAndPreview parses and checks in. st may be nil for offline
// validation; artifact presence and the existing package row are skipped,
// ExistingStatus is none, and UsedBy and MissingArtifacts are empty.
// Store failures are returned. Manifest, lock, template, and path
// failures are reported on the result with a nil error.
func ValidateAndPreview(ctx context.Context, st *store.Store, in Input) (ValidationResult, error) {
	if err := ctx.Err(); err != nil {
		return ValidationResult{}, err
	}
	checked := checkInput(in)
	res := ValidationResult{
		Valid:             len(checked.problems) == 0,
		Errors:            checked.problems,
		RenderedTemplates: checked.rendered,
		HasScripts:        hasScripts(in.Scripts),
		ExistingStatus:    ExistingNone,
	}
	if checked.pkg != nil {
		res.TargetID = checked.pkg.ID()
	}
	if st == nil {
		return res, nil
	}
	missing, err := missingArtifacts(ctx, st, checked.lock)
	if err != nil {
		return ValidationResult{}, err
	}
	res.MissingArtifacts = missing
	if checked.pkg == nil {
		return res, nil
	}
	status, usage, err := lookupExisting(ctx, st, checked.pkg.ID())
	if err != nil {
		return ValidationResult{}, err
	}
	res.ExistingStatus = status
	res.UsedBy = usage
	return res, nil
}

// BuildArchive validates in and returns a deterministic .opsx tar.gz.
// Members are written in sorted path order with ModTime at the Unix epoch.
// scripts/* are mode 0755; every other member is mode 0644. The same path,
// manifest, lock, and template failures as ValidateAndPreview are errors.
// An archive larger than 256 MiB is rejected.
func BuildArchive(in Input) ([]byte, error) {
	checked := checkInput(in)
	if len(checked.problems) > 0 {
		return nil, errors.New(strings.Join(checked.problems, "; "))
	}
	files := map[string][]byte{
		"package.yaml":   []byte(in.Manifest),
		"artifacts.lock": []byte(in.Lock),
	}
	for name, body := range in.Templates {
		files[name] = []byte(body)
	}
	for name, body := range in.Scripts {
		files[name] = []byte(body)
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.ModTime = time.Unix(0, 0)
	tw := tar.NewWriter(gw)
	for _, name := range sortedKeys(files) {
		data := files[name]
		mode := int64(0o644)
		if strings.HasPrefix(name, "scripts/") {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("pkgbuild: tar header %q: %w", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			return nil, fmt.Errorf("pkgbuild: tar write %q: %w", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("pkgbuild: close tar: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("pkgbuild: close gzip: %w", err)
	}
	if buf.Len() > maxArchiveBytes {
		return nil, fmt.Errorf("pkgbuild: archive is %d bytes, limit is %d", buf.Len(), maxArchiveBytes)
	}
	return buf.Bytes(), nil
}

// RejectUnsafeFileID reports an error when id is empty or cannot be used
// as a single file name. Package ids are not paths: a name containing a
// separator or ".." would write the archive outside the working directory
// and would name a zip entry the same way.
func RejectUnsafeFileID(id string) error {
	if id == "" {
		return errors.New("pkgbuild: package id is required")
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("pkgbuild: package id %q cannot be used as a file name", id)
	}
	return nil
}

// BuildSignedZip packs archive and sig as <pkgID>.opsx and <pkgID>.opsx.sig.
// pkgID must be a single file name; separators and ".." are rejected.
func BuildSignedZip(pkgID string, archive, sig []byte) ([]byte, error) {
	if err := RejectUnsafeFileID(pkgID); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := []struct {
		name string
		data []byte
	}{
		{name: pkgID + ".opsx", data: archive},
		{name: pkgID + ".opsx.sig", data: sig},
	}
	for _, entry := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{
			Name:     entry.name,
			Method:   zip.Deflate,
			Modified: time.Unix(0, 0).UTC(),
		})
		if err != nil {
			return nil, fmt.Errorf("pkgbuild: zip %q: %w", entry.name, err)
		}
		if _, err := w.Write(entry.data); err != nil {
			return nil, fmt.Errorf("pkgbuild: zip %q: %w", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("pkgbuild: close zip: %w", err)
	}
	return buf.Bytes(), nil
}

func checkInput(in Input) checkedInput {
	var checked checkedInput
	checked.problems = append(checked.problems, pathProblems(in.Templates, "templates/")...)
	checked.problems = append(checked.problems, pathProblems(in.Scripts, "scripts/")...)

	pkg, err := pkgformat.ParsePackage([]byte(in.Manifest))
	if err != nil {
		checked.problems = append(checked.problems, err.Error())
	} else {
		checked.pkg = pkg
	}
	lock, err := pkgformat.ParseLock([]byte(in.Lock))
	if err != nil {
		checked.problems = append(checked.problems, err.Error())
	} else {
		checked.lock = lock
	}
	if checked.pkg != nil && checked.lock != nil {
		if err := pkgformat.Validate(checked.pkg, checked.lock); err != nil {
			checked.problems = append(checked.problems, err.Error())
		}
	}
	if checked.pkg != nil {
		rendered, err := render.RenderValidateTemplates(checked.pkg, in.Templates)
		if err != nil {
			checked.problems = append(checked.problems, err.Error())
		} else {
			checked.rendered = rendered
		}
	}
	return checked
}

func pathProblems(members map[string]string, prefix string) []string {
	names := sortedKeys(members)
	var problems []string
	for _, name := range names {
		if err := validateMember(name, prefix); err != nil {
			problems = append(problems, err.Error())
		}
	}
	return problems
}

// validateMember applies the archive path rules: reject an empty path, a
// leading slash, a backslash, a ".." segment, and any path whose clean
// form differs from the original. prefix is "templates/" or "scripts/"
// and the remainder must be non-empty.
func validateMember(p, prefix string) error {
	if p == "" {
		return errors.New("pkgbuild: empty path")
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("pkgbuild: path %q is absolute", p)
	}
	if strings.Contains(p, `\`) {
		return fmt.Errorf("pkgbuild: path %q contains a backslash", p)
	}
	if cleaned := path.Clean(p); cleaned != p {
		return fmt.Errorf("pkgbuild: path %q is not clean: path.Clean is %q", p, cleaned)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("pkgbuild: path %q contains a .. segment", p)
		}
	}
	if !strings.HasPrefix(p, prefix) {
		return fmt.Errorf("pkgbuild: path %q must start with %q", p, prefix)
	}
	if strings.TrimPrefix(p, prefix) == "" {
		return fmt.Errorf("pkgbuild: path %q has an empty relative path", p)
	}
	return nil
}

func hasScripts(scripts map[string]string) bool {
	for name := range scripts {
		if validateMember(name, "scripts/") == nil {
			return true
		}
	}
	return false
}

func missingArtifacts(ctx context.Context, st *store.Store, lock *pkgformat.Lock) ([]string, error) {
	if lock == nil || len(lock.Artifacts) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(lock.Artifacts))
	for name := range lock.Artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := make(map[string]struct{}, len(names))
	var missing []string
	for _, name := range names {
		sha := lock.Artifacts[name].SHA256
		if sha == "" {
			continue
		}
		if _, ok := seen[sha]; ok {
			continue
		}
		seen[sha] = struct{}{}
		has, err := st.HasArtifact(ctx, sha)
		if err != nil {
			return nil, err
		}
		if !has {
			missing = append(missing, sha)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

func lookupExisting(ctx context.Context, st *store.Store, id string) (ExistingStatus, store.PackageUsage, error) {
	rec, err := st.GetPackage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ExistingNone, store.PackageUsage{}, nil
	}
	if err != nil {
		return "", store.PackageUsage{}, err
	}
	usage, err := st.PackageUsage(ctx, id)
	if err != nil {
		return "", store.PackageUsage{}, err
	}
	if rec.Trust == "builtin" {
		return ExistingBuiltin, usage, nil
	}
	if usage.InRuntimeUse() {
		return ExistingInUse, usage, nil
	}
	return ExistingReplaceable, usage, nil
}

func sortedKeys[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
