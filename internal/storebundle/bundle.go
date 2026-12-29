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

package storebundle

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
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	// FormatVersion is the current schema version of bundle-meta.json.
	FormatVersion = 1

	// OfflineBundleExt is the canonical filename suffix for store offline bundles.
	OfflineBundleExt = ".opsx-store.tar.gz"

	maxMetadataFileBytes = 16 << 20        // 16 MiB cap for YAML/JSON/SUMS
	maxTotalExtractBytes = 32 << 30        // 32 GiB cap for multi-image offline bundles
	preloadSettingPrefix = "preload_done:" // persisted per-bundle SHA-256 marker
)

// BundleMeta is stored as bundle-meta.json at the root of an offline store bundle.
type BundleMeta struct {
	FormatVersion       int          `json:"format_version"`
	Arch                string       `json:"arch"`
	ExportedAt          time.Time    `json:"exported_at"`
	ExportedBy          string       `json:"exported_by,omitempty"`
	OpsxVersion         string       `json:"opsx_version,omitempty"`
	IncludeImages       bool         `json:"include_images"`
	IncludeOpsxBinaries bool         `json:"include_opsx_binaries,omitempty"`
	Packages            []BundlePkg  `json:"packages"`
	Artifacts           []BundleBlob `json:"artifacts"`
}

// BundlePkg describes one application package inside an offline store bundle.
type BundlePkg struct {
	PackageID   string   `json:"package_id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Revision    int      `json:"revision"`
	Title       string   `json:"title,omitempty"`
	Category    string   `json:"category,omitempty"`
	Description string   `json:"description,omitempty"`
	Readme      string   `json:"readme,omitempty"`
	Trust       string   `json:"trust,omitempty"`
	SignerKeyID string   `json:"signer_key_id,omitempty"`
	Images      []string `json:"images,omitempty"`
}

// BundleBlob describes one content-addressed artifact blob inside artifacts/<sha256>.
type BundleBlob struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Name   string `json:"name,omitempty"`
}

// ExportOptions configures cloud-side offline store bundle generation.
type ExportOptions struct {
	Store               *store.Store
	Artifacts           *artifact.Service
	Puller              *OCIPuller
	PackageIDs          []string
	Arch                string
	IncludeImages       bool
	IncludeOpsxBinaries bool
	BinDir              string
	Registries          []deploy.RegistryCredential
	ExportedBy          string
	OpsxVersion         string
}

// ImportResult summarizes what ImportFromReader installed into the local store.
type ImportResult struct {
	BundleMeta        BundleMeta `json:"bundle_meta"`
	ImportedPackages  []string   `json:"imported_packages"`
	ImportedArtifacts int        `json:"imported_artifacts"`
	SkippedArtifacts  int        `json:"skipped_artifacts"`
}

type stagedBlob struct {
	sha       string
	size      int64
	name      string
	localPath string // non-empty when pulled to a temp file; otherwise read from Artifacts.Open(sha)
}

type stagedPackage struct {
	id        string
	manifest  []byte
	lock      []byte
	templates []byte
	meta      BundlePkg
}

// ExportToWriter builds a self-contained offline App Store bundle (.opsx-store.tar.gz)
// or, when IncludeOpsxBinaries is true, an outer offline opsx installer archive containing
// opsx binaries + preload/<bundle>.opsx-store.tar.gz + install-offline.sh.
func ExportToWriter(ctx context.Context, opts ExportOptions, w io.Writer) (*BundleMeta, error) {
	if opts.Store == nil {
		return nil, errors.New("storebundle: store is required")
	}
	arch := normalizeArch(opts.Arch)
	if arch == "" {
		return nil, fmt.Errorf("不支持的目标架构 %q（仅支持 amd64 / arm64 / loong64）", opts.Arch)
	}
	pkgIDs := dedupStrings(opts.PackageIDs)
	if len(pkgIDs) == 0 {
		return nil, errors.New("请至少选择一个要导出的应用包")
	}

	var opsxBinPath, agentBinPath string
	if opts.IncludeOpsxBinaries {
		var err error
		opsxBinPath, agentBinPath, err = resolveOpsxBinaries(opts.BinDir, arch)
		if err != nil {
			return nil, err
		}
	}

	workDir, err := os.MkdirTemp("", "opsx-store-export-*")
	if err != nil {
		return nil, fmt.Errorf("storebundle: create work dir: %w", err)
	}
	defer os.RemoveAll(workDir)

	puller := opts.Puller
	if puller == nil {
		puller = &OCIPuller{}
	}

	// Collect approved submission metadata (title, category, description, readme)
	// so private sites receive the full App Store presentation.
	approvedMeta := map[string]store.StoreSubmission{}
	if subs, err := opts.Store.ListStoreSubmissions(ctx, store.SubmissionStatusApproved); err == nil {
		for _, sub := range subs {
			if _, exists := approvedMeta[sub.PackageID]; !exists {
				approvedMeta[sub.PackageID] = sub
			}
		}
	}

	blobs := map[string]*stagedBlob{}
	stagedPkgs := make([]stagedPackage, 0, len(pkgIDs))

	for _, pkgID := range pkgIDs {
		rec, err := opts.Store.GetPackage(ctx, pkgID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("应用包 %q 不存在", pkgID)
			}
			return nil, fmt.Errorf("storebundle: get package %q: %w", pkgID, err)
		}
		pkg, err := pkgformat.ParsePackage(rec.Manifest)
		if err != nil {
			return nil, fmt.Errorf("应用包 %q 清单解析失败: %w", pkgID, err)
		}
		lock, err := pkgformat.ParseLock(rec.Lock)
		if err != nil || lock == nil {
			lock = &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}}
		}
		if lock.Artifacts == nil {
			lock.Artifacts = map[string]pkgformat.LockEntry{}
		}

		manifestBytes := append([]byte(nil), rec.Manifest...)
		var pulledImages []string

		if composeNode, hasCompose := pkg.Runtimes["compose"]; hasCompose {
			crt, err := pkgformat.ParseCompose(composeNode)
			if err != nil {
				return nil, fmt.Errorf("应用包 %q compose 定义解析失败: %w", pkgID, err)
			}
			rctx := render.NewValidateContext(pkg, arch)
			overrides := map[int]string{}

			for i, img := range crt.Images {
				ref, rerr := render.Render(img.Ref, rctx)
				if rerr != nil {
					return nil, fmt.Errorf("应用包 %q 镜像 %d ref 渲染失败: %w", pkgID, i, rerr)
				}
				ref = strings.TrimSpace(ref)

				artTemplate := strings.TrimSpace(img.Artifact)
				artKey := ""
				if artTemplate != "" {
					artKey, rerr = render.Render(artTemplate, rctx)
					if rerr != nil {
						return nil, fmt.Errorf("应用包 %q 镜像 %d artifact 渲染失败: %w", pkgID, i, rerr)
					}
					artKey = strings.TrimSpace(artKey)
				} else if opts.IncludeImages && ref != "" {
					safe := sanitizeArtifactName(ref)
					artTemplate = fmt.Sprintf("images/%s-{{ .Node.Arch }}.tar", safe)
					artKey = fmt.Sprintf("images/%s-%s.tar", safe, arch)
					overrides[i] = artTemplate
				}

				if artKey == "" {
					continue
				}

				// Check whether the artifact blob already exists locally.
				entry, locked := lock.Artifacts[artKey]
				if !locked && artTemplate != "" {
					entry, locked = lock.Artifacts[artTemplate]
				}
				if locked && entry.SHA256 != "" && opts.Artifacts != nil {
					if f, ameta, oerr := opts.Artifacts.Open(entry.SHA256); oerr == nil {
						f.Close()
						if _, seen := blobs[entry.SHA256]; !seen {
							blobs[entry.SHA256] = &stagedBlob{
								sha:  entry.SHA256,
								size: ameta.Size,
								name: path.Base(artKey),
							}
						}
						if ref != "" {
							pulledImages = append(pulledImages, ref)
						}
						continue
					}
				}

				// Pull on-demand from external OCI registry when requested.
				if opts.IncludeImages && ref != "" {
					tmpTar := filepath.Join(workDir, fmt.Sprintf("img-%d-%s.tar", len(blobs)+1, sanitizeArtifactName(ref)))
					sha, size, perr := puller.PullToDockerTar(ctx, ref, arch, opts.Registries, tmpTar)
					if perr != nil {
						return nil, fmt.Errorf("导出应用 %s 失败（拉取镜像 %s [%s]）: %w", pkgID, ref, arch, perr)
					}
					lock.Artifacts[artKey] = pkgformat.LockEntry{
						SHA256: sha,
						Size:   size,
						Arch:   arch,
					}
					if _, seen := blobs[sha]; !seen {
						blobs[sha] = &stagedBlob{
							sha:       sha,
							size:      size,
							name:      path.Base(artKey),
							localPath: tmpTar,
						}
					} else {
						_ = os.Remove(tmpTar)
					}
					pulledImages = append(pulledImages, ref)
				}
			}

			if len(overrides) > 0 {
				manifestBytes, err = injectComposeImageArtifacts(manifestBytes, overrides)
				if err != nil {
					return nil, fmt.Errorf("应用包 %q 注入离线镜像映射失败: %w", pkgID, err)
				}
			}
		}

		// Also include any already-stored artifacts referenced by lock for target arch
		// (e.g. systemd binary tarballs, docker-engine offline packages).
		if opts.Artifacts != nil {
			for k, entry := range lock.Artifacts {
				if entry.SHA256 == "" {
					continue
				}
				if entry.Arch != "" && entry.Arch != arch {
					continue
				}
				if _, seen := blobs[entry.SHA256]; seen {
					continue
				}
				if f, ameta, oerr := opts.Artifacts.Open(entry.SHA256); oerr == nil {
					f.Close()
					blobs[entry.SHA256] = &stagedBlob{
						sha:  entry.SHA256,
						size: ameta.Size,
						name: path.Base(k),
					}
				}
			}
		}

		lockBytes, err := yaml.Marshal(lock)
		if err != nil {
			return nil, fmt.Errorf("storebundle: marshal lock %q: %w", pkgID, err)
		}

		// Verify exported manifest & lock remain valid opsx package specs.
		checkPkg, err := pkgformat.ParsePackage(manifestBytes)
		if err != nil {
			return nil, fmt.Errorf("storebundle: validate exported manifest %q: %w", pkgID, err)
		}
		checkLock, err := pkgformat.ParseLock(lockBytes)
		if err != nil {
			return nil, fmt.Errorf("storebundle: validate exported lock %q: %w", pkgID, err)
		}
		if err := pkgformat.Validate(checkPkg, checkLock); err != nil {
			return nil, fmt.Errorf("storebundle: exported package %q validation failed: %w", pkgID, err)
		}

		templatesBytes := rec.Templates
		if (len(templatesBytes) == 0 || string(templatesBytes) == "{}") && rec.Trust == builtin.TrustBuiltin {
			if tmpls := builtin.TemplatesFor(rec.ID); len(tmpls) > 0 {
				if raw, merr := json.Marshal(tmpls); merr == nil {
					templatesBytes = raw
				}
			}
		}
		if len(templatesBytes) == 0 {
			templatesBytes = []byte("{}")
		}

		pkgMeta := BundlePkg{
			PackageID:   rec.ID,
			Name:        rec.Name,
			Version:     rec.Version,
			Revision:    rec.Revision,
			Trust:       rec.Trust,
			SignerKeyID: rec.SignerKeyID,
			Images:      pulledImages,
		}
		if sub, ok := approvedMeta[rec.ID]; ok {
			pkgMeta.Title = sub.Title
			pkgMeta.Category = sub.Category
			pkgMeta.Description = sub.Description
			pkgMeta.Readme = sub.Readme
		}

		stagedPkgs = append(stagedPkgs, stagedPackage{
			id:        rec.ID,
			manifest:  manifestBytes,
			lock:      lockBytes,
			templates: templatesBytes,
			meta:      pkgMeta,
		})
	}

	blobList := make([]*stagedBlob, 0, len(blobs))
	for _, b := range blobs {
		blobList = append(blobList, b)
	}
	sort.Slice(blobList, func(i, j int) bool { return blobList[i].sha < blobList[j].sha })

	meta := &BundleMeta{
		FormatVersion:       FormatVersion,
		Arch:                arch,
		ExportedAt:          time.Now().UTC(),
		ExportedBy:          opts.ExportedBy,
		OpsxVersion:         opts.OpsxVersion,
		IncludeImages:       opts.IncludeImages,
		IncludeOpsxBinaries: opts.IncludeOpsxBinaries,
		Packages:            make([]BundlePkg, 0, len(stagedPkgs)),
		Artifacts:           make([]BundleBlob, 0, len(blobList)),
	}
	for _, sp := range stagedPkgs {
		meta.Packages = append(meta.Packages, sp.meta)
	}
	for _, b := range blobList {
		meta.Artifacts = append(meta.Artifacts, BundleBlob{
			SHA256: b.sha,
			Size:   b.size,
			Name:   b.name,
		})
	}

	if !opts.IncludeOpsxBinaries {
		if err := writeStoreTarGz(w, meta, stagedPkgs, blobList, opts.Artifacts); err != nil {
			return nil, err
		}
		return meta, nil
	}

	// Build inner .opsx-store.tar.gz first, then wrap into offline opsx distribution archive.
	innerName := fmt.Sprintf("store-%s%s", arch, OfflineBundleExt)
	innerPath := filepath.Join(workDir, innerName)
	innerFile, err := os.Create(innerPath)
	if err != nil {
		return nil, fmt.Errorf("storebundle: create inner bundle: %w", err)
	}
	if err := writeStoreTarGz(innerFile, meta, stagedPkgs, blobList, opts.Artifacts); err != nil {
		innerFile.Close()
		return nil, err
	}
	if err := innerFile.Close(); err != nil {
		return nil, err
	}

	if err := writeOfflineInstallerArchive(w, arch, meta, opsxBinPath, agentBinPath, innerPath, innerName); err != nil {
		return nil, err
	}
	return meta, nil
}

func writeStoreTarGz(
	w io.Writer,
	meta *BundleMeta,
	pkgs []stagedPackage,
	blobs []*stagedBlob,
	artifacts *artifact.Service,
) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	now := meta.ExportedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sums := map[string]string{}
	writeBytes := func(relPath string, data []byte) error {
		h := sha256.Sum256(data)
		sums[relPath] = hex.EncodeToString(h[:])
		if err := tw.WriteHeader(&tar.Header{
			Name:     relPath,
			Mode:     0o644,
			Size:     int64(len(data)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := writeBytes("bundle-meta.json", append(metaJSON, '\n')); err != nil {
		return err
	}

	for _, sp := range pkgs {
		base := path.Join("packages", sp.id)
		if err := writeBytes(path.Join(base, "package.yaml"), sp.manifest); err != nil {
			return err
		}
		if err := writeBytes(path.Join(base, "artifacts.lock"), sp.lock); err != nil {
			return err
		}
		if err := writeBytes(path.Join(base, "templates.json"), sp.templates); err != nil {
			return err
		}
		pm, err := json.MarshalIndent(sp.meta, "", "  ")
		if err != nil {
			return err
		}
		if err := writeBytes(path.Join(base, "meta.json"), append(pm, '\n')); err != nil {
			return err
		}
	}

	for _, b := range blobs {
		relPath := path.Join("artifacts", b.sha)
		var (
			f    *os.File
			size int64
			err  error
		)
		if b.localPath != "" {
			f, err = os.Open(b.localPath)
			if err != nil {
				return fmt.Errorf("storebundle: open pulled blob %s: %w", b.sha, err)
			}
			fi, serr := f.Stat()
			if serr != nil {
				f.Close()
				return serr
			}
			size = fi.Size()
		} else {
			if artifacts == nil {
				return fmt.Errorf("storebundle: artifact service required for blob %s", b.sha)
			}
			var ameta artifact.ArtifactMeta
			f, ameta, err = artifacts.Open(b.sha)
			if err != nil {
				return fmt.Errorf("storebundle: open artifact %s: %w", b.sha, err)
			}
			size = ameta.Size
		}

		if err := tw.WriteHeader(&tar.Header{
			Name:     relPath,
			Mode:     0o644,
			Size:     size,
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}); err != nil {
			f.Close()
			return err
		}
		h := sha256.New()
		n, cerr := io.Copy(io.MultiWriter(tw, h), f)
		f.Close()
		if cerr != nil {
			return fmt.Errorf("storebundle: stream blob %s: %w", b.sha, cerr)
		}
		if n != size {
			return fmt.Errorf("storebundle: blob %s size mismatch (%d != %d)", b.sha, n, size)
		}
		gotSHA := hex.EncodeToString(h.Sum(nil))
		if gotSHA != b.sha {
			return fmt.Errorf("storebundle: blob %s checksum mismatch (got %s)", b.sha, gotSHA)
		}
		sums[relPath] = gotSHA
	}

	// Write SHA256SUMS deterministically sorted by path.
	paths := make([]string, 0, len(sums))
	for p := range sums {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var sumBuf bytes.Buffer
	for _, p := range paths {
		fmt.Fprintf(&sumBuf, "%s  %s\n", sums[p], p)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     "SHA256SUMS",
		Mode:     0o644,
		Size:     int64(sumBuf.Len()),
		ModTime:  now,
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	if _, err := tw.Write(sumBuf.Bytes()); err != nil {
		return err
	}

	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func writeOfflineInstallerArchive(
	w io.Writer,
	arch string,
	meta *BundleMeta,
	opsxBinPath, agentBinPath, innerPath, innerName string,
) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	now := meta.ExportedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	root := "opsx-offline-" + arch

	addFile := func(relPath, srcPath string, mode int64) error {
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     path.Join(root, relPath),
			Mode:     mode,
			Size:     fi.Size(),
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}

	addBytes := func(relPath string, data []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{
			Name:     path.Join(root, relPath),
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := addFile("opsx", opsxBinPath, 0o755); err != nil {
		return err
	}
	if agentBinPath != "" {
		if err := addFile("opsx-agent", agentBinPath, 0o755); err != nil {
			return err
		}
	}
	if err := addFile(path.Join("preload", innerName), innerPath, 0o644); err != nil {
		return err
	}
	if err := addBytes("install-offline.sh", []byte(renderInstallOfflineScript(arch, innerName)), 0o755); err != nil {
		return err
	}
	if err := addBytes("README-OFFLINE.txt", []byte(renderOfflineReadme(meta, innerName)), 0o644); err != nil {
		return err
	}

	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// ImportFromReader verifies and imports a .opsx-store.tar.gz bundle into the
// local control-plane store and content-addressed artifact repository.
func ImportFromReader(
	ctx context.Context,
	st *store.Store,
	artifacts *artifact.Service,
	r io.Reader,
	actor string,
) (*ImportResult, error) {
	if st == nil || artifacts == nil {
		return nil, errors.New("storebundle: store and artifacts service are required")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "offline-import"
	}

	tmpDir, err := os.MkdirTemp("", "opsx-store-import-*")
	if err != nil {
		return nil, fmt.Errorf("storebundle: create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	extracted, err := extractTarGzSafely(r, tmpDir)
	if err != nil {
		return nil, err
	}

	// Detect accidental upload of outer opsx-offline-<arch>.tar.gz wrapper.
	if !extracted["bundle-meta.json"] {
		for rel := range extracted {
			if strings.HasSuffix(rel, OfflineBundleExt) {
				return nil, errors.New("检测到上传的是「离线版 opsx 安装器」归档；请先解压，然后上传其中 preload/ 目录下的 .opsx-store.tar.gz 文件")
			}
		}
		return nil, errors.New("离线包缺少 bundle-meta.json，不是有效的 .opsx-store.tar.gz 文件")
	}
	if !extracted["SHA256SUMS"] {
		return nil, errors.New("离线包缺少 SHA256SUMS 校验清单，拒绝导入")
	}

	if err := verifyChecksums(tmpDir, extracted); err != nil {
		return nil, err
	}

	metaRaw, err := os.ReadFile(filepath.Join(tmpDir, "bundle-meta.json"))
	if err != nil {
		return nil, fmt.Errorf("读取 bundle-meta.json 失败: %w", err)
	}
	var meta BundleMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("解析 bundle-meta.json 失败: %w", err)
	}
	if meta.FormatVersion != FormatVersion {
		return nil, fmt.Errorf("不支持的离线包格式版本 %d（当前支持版本 %d）", meta.FormatVersion, FormatVersion)
	}

	blobNames := map[string]string{}
	for _, b := range meta.Artifacts {
		if b.SHA256 != "" && b.Name != "" {
			blobNames[b.SHA256] = b.Name
		}
	}

	res := &ImportResult{
		BundleMeta:       meta,
		ImportedPackages: make([]string, 0, len(meta.Packages)),
	}

	// 1. Import all content-addressed artifact blobs first so packages never
	// reference missing artifacts.
	artifactFiles := make([]string, 0)
	for rel := range extracted {
		if strings.HasPrefix(rel, "artifacts/") && strings.Count(rel, "/") == 1 {
			artifactFiles = append(artifactFiles, rel)
		}
	}
	sort.Strings(artifactFiles)

	for _, rel := range artifactFiles {
		sha := strings.TrimPrefix(rel, "artifacts/")
		if !isHexSHA256(sha) {
			return nil, fmt.Errorf("离线包内包含非法的制品文件名: %s", rel)
		}
		// Check both DB metadata and on-disk file presence.
		if f, _, oerr := artifacts.Open(sha); oerr == nil {
			f.Close()
			res.SkippedArtifacts++
			continue
		}
		f, err := os.Open(filepath.Join(tmpDir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, fmt.Errorf("读取离线制品 %s 失败: %w", sha, err)
		}
		name := blobNames[sha]
		if name == "" {
			name = sha[:12] + ".bin"
		}
		stored, existed, perr := artifacts.PutDedup(ctx, name, f)
		f.Close()
		if perr != nil {
			return nil, fmt.Errorf("写入本地制品库 %s 失败: %w", sha, perr)
		}
		if stored.SHA256 != sha {
			return nil, fmt.Errorf("制品 %s 摘要校验不一致（计算得到 %s）", sha, stored.SHA256)
		}
		if existed {
			res.SkippedArtifacts++
		} else {
			res.ImportedArtifacts++
		}
	}

	// 2. Import packages and merge locks across architectures.
	existingApproved := map[string]bool{}
	if subs, err := st.ListStoreSubmissions(ctx, store.SubmissionStatusApproved); err == nil {
		for _, sub := range subs {
			existingApproved[sub.PackageID] = true
		}
	}

	pkgDirs := map[string]bool{}
	for rel := range extracted {
		if strings.HasPrefix(rel, "packages/") {
			parts := strings.Split(rel, "/")
			if len(parts) == 3 {
				pkgDirs[parts[1]] = true
			}
		}
	}
	pkgIDs := make([]string, 0, len(pkgDirs))
	for id := range pkgDirs {
		pkgIDs = append(pkgIDs, id)
	}
	sort.Strings(pkgIDs)

	for _, pkgID := range pkgIDs {
		base := filepath.Join(tmpDir, "packages", pkgID)
		manifestBytes, err := os.ReadFile(filepath.Join(base, "package.yaml"))
		if err != nil {
			return nil, fmt.Errorf("离线包缺少 %s/package.yaml: %w", pkgID, err)
		}
		lockBytes, err := os.ReadFile(filepath.Join(base, "artifacts.lock"))
		if err != nil {
			return nil, fmt.Errorf("离线包缺少 %s/artifacts.lock: %w", pkgID, err)
		}
		templatesBytes, err := os.ReadFile(filepath.Join(base, "templates.json"))
		if err != nil {
			templatesBytes = []byte("{}")
		}
		var pkgMeta BundlePkg
		if metaBytes, merr := os.ReadFile(filepath.Join(base, "meta.json")); merr == nil {
			_ = json.Unmarshal(metaBytes, &pkgMeta)
		}

		pkg, err := pkgformat.ParsePackage(manifestBytes)
		if err != nil {
			return nil, fmt.Errorf("解析应用包 %s 清单失败: %w", pkgID, err)
		}
		if pkg.ID() != pkgID {
			return nil, fmt.Errorf("应用包目录 %q 与清单 ID %q 不一致", pkgID, pkg.ID())
		}
		inLock, err := pkgformat.ParseLock(lockBytes)
		if err != nil {
			return nil, fmt.Errorf("解析应用包 %s artifacts.lock 失败: %w", pkgID, err)
		}
		if inLock == nil {
			inLock = &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{}}
		}
		if inLock.Artifacts == nil {
			inLock.Artifacts = map[string]pkgformat.LockEntry{}
		}

		createdAt := time.Now()
		trust := pkgMeta.Trust
		if trust == "" {
			trust = string(pkgsign.TrustSigned)
		}
		signerKeyID := "offline-bundle"

		if existing, gerr := st.GetPackage(ctx, pkgID); gerr == nil {
			createdAt = existing.CreatedAt
			if existing.Trust == builtin.TrustBuiltin {
				trust = builtin.TrustBuiltin
			}
			// Merge locks so importing amd64 + arm64 bundles keeps both arches ready.
			if oldLock, lerr := pkgformat.ParseLock(existing.Lock); lerr == nil && oldLock != nil {
				for k, v := range oldLock.Artifacts {
					if _, exists := inLock.Artifacts[k]; !exists {
						inLock.Artifacts[k] = v
					}
				}
			}
			if (len(templatesBytes) == 0 || string(templatesBytes) == "{}") && len(existing.Templates) > 0 {
				templatesBytes = existing.Templates
			}
		}

		mergedLockBytes, err := yaml.Marshal(inLock)
		if err != nil {
			return nil, fmt.Errorf("序列化应用包 %s artifacts.lock 失败: %w", pkgID, err)
		}
		if err := pkgformat.Validate(pkg, inLock); err != nil {
			return nil, fmt.Errorf("应用包 %s 校验失败: %w", pkgID, err)
		}

		rec := store.PackageRecord{
			ID:          pkg.ID(),
			Name:        pkg.Metadata.Name,
			Version:     pkg.Metadata.Version,
			Revision:    pkg.Metadata.Revision,
			Manifest:    manifestBytes,
			Lock:        mergedLockBytes,
			Templates:   templatesBytes,
			Trust:       trust,
			SignerKeyID: signerKeyID,
			CreatedAt:   createdAt,
		}
		if err := st.PutPackage(ctx, rec); err != nil {
			return nil, fmt.Errorf("保存应用包 %s 失败: %w", pkgID, err)
		}
		res.ImportedPackages = append(res.ImportedPackages, pkg.ID())

		// Carry over App Store presentation metadata (title/category/description/readme)
		// into an approved submission record if none exists yet.
		if !existingApproved[pkg.ID()] && (pkgMeta.Title != "" || pkgMeta.Description != "" || pkgMeta.Readme != "") {
			now := time.Now()
			title := pkgMeta.Title
			if title == "" {
				title = pkg.Metadata.Name
			}
			cat := pkgMeta.Category
			if cat == "" {
				cat = "app"
			}
			_ = st.PutStoreSubmission(ctx, store.StoreSubmission{
				ID:            "sub_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16],
				PackageID:     pkg.ID(),
				Name:          pkg.Metadata.Name,
				Version:       pkg.Metadata.Version,
				Title:         title,
				Category:      cat,
				Description:   pkgMeta.Description,
				Readme:        pkgMeta.Readme,
				Manifest:      manifestBytes,
				Lock:          mergedLockBytes,
				Templates:     templatesBytes,
				Status:        store.SubmissionStatusApproved,
				SubmittedBy:   actor,
				Source:        "offline_import",
				ReviewedBy:    actor,
				ReviewComment: "离线包导入自动上架",
				ReviewedAt:    now,
				CreatedAt:     now,
			})
			existingApproved[pkg.ID()] = true
		}
	}

	return res, nil
}

// ImportPreloadDir scans dir for *.opsx-store.tar.gz bundles and imports any
// that have not yet been recorded under preload_done:<sha256>. Missing dir is a no-op.
func ImportPreloadDir(
	ctx context.Context,
	st *store.Store,
	artifacts *artifact.Service,
	dir string,
	logger *slog.Logger,
) (int, error) {
	if strings.TrimSpace(dir) == "" {
		return 0, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("storebundle: read preload dir %q: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), OfflineBundleExt) {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	importedBundles := 0
	for _, name := range files {
		fullPath := filepath.Join(dir, name)
		fileSHA, err := sha256File(fullPath)
		if err != nil {
			return importedBundles, fmt.Errorf("storebundle: hash preload %q: %w", fullPath, err)
		}
		settingKey := preloadSettingPrefix + fileSHA
		if _, err := st.GetSetting(ctx, settingKey); err == nil {
			continue
		}

		f, err := os.Open(fullPath)
		if err != nil {
			return importedBundles, fmt.Errorf("storebundle: open preload %q: %w", fullPath, err)
		}
		res, ierr := ImportFromReader(ctx, st, artifacts, f, "preload")
		f.Close()
		if ierr != nil {
			return importedBundles, fmt.Errorf("storebundle: import preload %q: %w", fullPath, ierr)
		}
		if err := st.PutSetting(ctx, settingKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return importedBundles, fmt.Errorf("storebundle: record preload marker: %w", err)
		}
		importedBundles++
		if logger != nil {
			logger.Info("preloaded offline app store bundle",
				"file", name,
				"packages", len(res.ImportedPackages),
				"artifacts_imported", res.ImportedArtifacts,
				"artifacts_skipped", res.SkippedArtifacts,
			)
		}
	}
	return importedBundles, nil
}

func extractTarGzSafely(r io.Reader, dstDir string) (map[string]bool, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("解压 gzip 失败（请确认上传的是 .opsx-store.tar.gz）: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	extracted := map[string]bool{}
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("读取 tar 归档失败: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("离线包包含不支持的条目类型 %q（%s）", hdr.Typeflag, hdr.Name)
		}
		clean := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		clean = strings.TrimPrefix(clean, "./")
		if clean == "" || clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("离线包包含非法路径 %q", hdr.Name)
		}

		isArtifact := strings.HasPrefix(clean, "artifacts/")
		if !isArtifact && hdr.Size > maxMetadataFileBytes {
			return nil, fmt.Errorf("元数据文件 %s 体积过大 (%d bytes)", clean, hdr.Size)
		}
		if hdr.Size < 0 || totalBytes+hdr.Size > maxTotalExtractBytes {
			return nil, fmt.Errorf("离线包解压总大小超出安全上限")
		}

		target := filepath.Join(dstDir, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		limit := maxTotalExtractBytes - totalBytes
		if !isArtifact && limit > maxMetadataFileBytes {
			limit = maxMetadataFileBytes
		}
		n, cerr := io.Copy(out, io.LimitReader(tr, limit+1))
		closeErr := out.Close()
		if cerr != nil {
			return nil, cerr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if n > limit {
			return nil, fmt.Errorf("文件 %s 实际大小超出安全上限", clean)
		}
		totalBytes += n
		extracted[clean] = true
	}
	return extracted, nil
}

func verifyChecksums(rootDir string, extracted map[string]bool) error {
	f, err := os.Open(filepath.Join(rootDir, "SHA256SUMS"))
	if err != nil {
		return fmt.Errorf("读取 SHA256SUMS 失败: %w", err)
	}
	defer f.Close()

	listed := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return fmt.Errorf("SHA256SUMS 格式非法: %q", line)
		}
		wantSHA := strings.ToLower(fields[0])
		rel := strings.TrimPrefix(fields[1], "./")
		if !isHexSHA256(wantSHA) {
			return fmt.Errorf("SHA256SUMS 包含非法哈希: %q", wantSHA)
		}
		listed[rel] = wantSHA
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("读取 SHA256SUMS 失败: %w", err)
	}
	if len(listed) == 0 {
		return errors.New("SHA256SUMS 为空，拒绝导入")
	}
	if _, ok := listed["bundle-meta.json"]; !ok {
		return errors.New("SHA256SUMS 未覆盖 bundle-meta.json，拒绝导入")
	}

	// Ensure every extracted file (except SHA256SUMS itself) is covered.
	for rel := range extracted {
		if rel == "SHA256SUMS" {
			continue
		}
		if _, ok := listed[rel]; !ok {
			return fmt.Errorf("离线包包含未在 SHA256SUMS 登记的文件: %s", rel)
		}
	}

	// Verify every listed file exists and matches its SHA-256.
	for rel, wantSHA := range listed {
		if !extracted[rel] {
			return fmt.Errorf("离线包缺少 SHA256SUMS 声明的文件: %s", rel)
		}
		gotSHA, err := sha256File(filepath.Join(rootDir, filepath.FromSlash(rel)))
		if err != nil {
			return fmt.Errorf("校验文件 %s 失败: %w", rel, err)
		}
		if gotSHA != wantSHA {
			return fmt.Errorf("文件 %s 完整性校验失败（期望 %s，实际 %s），离线包可能已损坏或被篡改", rel, wantSHA[:12], gotSHA[:12])
		}
	}
	return nil
}

// injectComposeImageArtifacts writes artifact: <template> into runtimes.compose.images[idx]
// using yaml.Node so all other manifest sections and formatting remain intact.
func injectComposeImageArtifacts(manifestBytes []byte, overrides map[int]string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(manifestBytes, &doc); err != nil {
		return nil, err
	}
	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	runtimesNode := yamlMapGet(root, "runtimes")
	if runtimesNode == nil {
		return nil, errors.New("manifest missing runtimes")
	}
	composeNode := yamlMapGet(runtimesNode, "compose")
	if composeNode == nil {
		return nil, errors.New("manifest missing runtimes.compose")
	}
	imagesNode := yamlMapGet(composeNode, "images")
	if imagesNode == nil || imagesNode.Kind != yaml.SequenceNode {
		return nil, errors.New("manifest missing runtimes.compose.images")
	}
	for idx, artVal := range overrides {
		if idx < 0 || idx >= len(imagesNode.Content) {
			continue
		}
		item := imagesNode.Content[idx]
		if item.Kind != yaml.MappingNode {
			continue
		}
		yamlMapSetScalar(item, "artifact", artVal)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func yamlMapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func yamlMapSetScalar(m *yaml.Node, key, val string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = "!!str"
			m.Content[i+1].Value = val
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val},
	)
}

func resolveOpsxBinaries(binDir, arch string) (string, string, error) {
	candidates := []string{}
	for _, dir := range []string{binDir, os.Getenv("OPSX_BIN_DIR"), os.Getenv("OPSX_AGENT_BIN_DIR")} {
		if strings.TrimSpace(dir) != "" {
			candidates = append(candidates, strings.TrimSpace(dir))
		}
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Dir(exe))
	}
	candidates = append(candidates, "bin", ".")

	opsxRelPaths := []string{
		"opsx-linux-" + arch,
		filepath.Join("linux-"+arch, "opsx"),
	}
	agentRelPaths := []string{
		"opsx-agent-linux-" + arch,
		filepath.Join("linux-"+arch, "opsx-agent"),
	}

	for _, dir := range candidates {
		for i, rel := range opsxRelPaths {
			p := filepath.Join(dir, rel)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				agentPath := ""
				for _, aRel := range []string{agentRelPaths[i], agentRelPaths[1-i]} {
					ap := filepath.Join(dir, aRel)
					if afi, aerr := os.Stat(ap); aerr == nil && !afi.IsDir() {
						agentPath = ap
						break
					}
				}
				return p, agentPath, nil
			}
		}
	}
	return "", "", fmt.Errorf("未找到目标架构的离线 opsx 二进制文件 opsx-linux-%s（请在控制面 --bin-dir 或 bin 目录准备 opsx-linux-%s 后再勾选「附带离线版 opsx 安装器」）", arch, arch)
}

func renderInstallOfflineScript(arch, bundleName string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${OPSX_DATA_DIR:-/var/lib/opsx/server}"
BIN_DST="${OPSX_BIN_DIR:-/opt/opsx/bin}"
MASTER_KEY_FILE="${OPSX_MASTER_KEY_FILE:-/etc/opsx/server/master.key}"
LISTEN_ADDR="${OPSX_LISTEN:-0.0.0.0:8443}"
ADVERTISE_ADDR="${OPSX_ADVERTISE:-$(hostname -I | awk '{print $1}'):8443}"

echo "==> 安装 opsx 离线控制面 (%s)"
install -d -m 0755 "${BIN_DST}"
install -m 0755 "${SCRIPT_DIR}/opsx" "${BIN_DST}/opsx"
install -d -m 0700 "${DATA_DIR}"
install -d -m 0755 "${DATA_DIR}/agent-binaries"
if [ -f "${SCRIPT_DIR}/opsx-agent" ]; then
  install -m 0755 "${SCRIPT_DIR}/opsx-agent" "${BIN_DST}/opsx-agent"
  install -m 0755 "${SCRIPT_DIR}/opsx-agent" "${DATA_DIR}/agent-binaries/opsx-agent-linux-%s"
fi

echo "==> 复制离线应用商店预载包到 ${DATA_DIR}/preload/"
install -d -m 0755 "${DATA_DIR}/preload"
install -m 0644 "${SCRIPT_DIR}/preload/%s" "${DATA_DIR}/preload/%s"

echo ""
echo "安装完成！推荐注册 systemd 服务："
echo "  ${BIN_DST}/opsx install \\"
echo "    --listen ${LISTEN_ADDR} \\"
echo "    --advertise ${ADVERTISE_ADDR} \\"
echo "    --data-dir ${DATA_DIR} \\"
echo "    --master-key-file ${MASTER_KEY_FILE}"
echo "  systemctl start opsx"
echo ""
echo "或直接前台启动："
echo "  ${BIN_DST}/opsx server \\"
echo "    --listen ${LISTEN_ADDR} \\"
echo "    --advertise ${ADVERTISE_ADDR} \\"
echo "    --data-dir ${DATA_DIR} \\"
echo "    --master-key-file ${MASTER_KEY_FILE}"
echo ""
echo "首次启动时 opsx 会自动导入 ${DATA_DIR}/preload/ 下的所有离线应用与容器镜像。"
`, arch, arch, bundleName, bundleName)
}

func renderOfflineReadme(meta *BundleMeta, bundleName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "OPSX 离线交付包 (%s)\n", meta.Arch)
	fmt.Fprintf(&b, "导出时间: %s\n", meta.ExportedAt.Format(time.RFC3339))
	if meta.ExportedBy != "" {
		fmt.Fprintf(&b, "导出人: %s\n", meta.ExportedBy)
	}
	fmt.Fprintf(&b, "包含容器镜像: %v\n", meta.IncludeImages)
	fmt.Fprintf(&b, "预载应用商店包: preload/%s\n\n", bundleName)
	b.WriteString("包含的应用清单:\n")
	for _, p := range meta.Packages {
		title := p.Title
		if title == "" {
			title = p.Name
		}
		fmt.Fprintf(&b, "  - %s (%s)\n", title, p.PackageID)
		for _, img := range p.Images {
			fmt.Fprintf(&b, "      image: %s\n", img)
		}
	}
	b.WriteString("\n私有化现场安装步骤:\n")
	b.WriteString("  1. 全新部署 opsx：执行 sudo bash install-offline.sh 并启动 opsx server，启动后将自动预载上述应用。\n")
	b.WriteString("  2. 已有 opsx 增量导入：打开私有化 opsx Web 控制台 -> 应用商店 -> 离线导出/导入 -> 上传 preload/" + bundleName + "。\n")
	return b.String()
}

var nonSafeNameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeArtifactName(ref string) string {
	s := strings.ToLower(strings.TrimSpace(ref))
	s = nonSafeNameRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-.")
	if len(s) > 80 {
		h := sha256.Sum256([]byte(ref))
		s = s[:64] + "-" + hex.EncodeToString(h[:6])
	}
	if s == "" {
		return "image"
	}
	return s
}

func normalizeArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "", "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "loong64", "loongarch64":
		return "loong64"
	default:
		return ""
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
