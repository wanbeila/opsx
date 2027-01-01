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

// Package deliver builds self-contained single-application delivery bundles
// (docker-compose.yml, rendered configs, optional offline OCI image tarballs,
// idempotent lifecycle shell scripts, README.txt, and SHA256SUMS) and
// distributes them to remote SSH hosts in push-only mode without executing any
// installation or Docker commands remotely.
package deliver

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/storebundle"
)

// ImagePuller fetches an OCI/Docker image for a target Linux architecture and
// writes a `docker load`-compatible tarball to destPath. *storebundle.OCIPuller
// satisfies this interface directly.
type ImagePuller interface {
	PullToDockerTar(
		ctx context.Context,
		imageRef string,
		targetArch string,
		creds []deploy.RegistryCredential,
		destPath string,
	) (shaHex string, size int64, err error)
}

var _ ImagePuller = (*storebundle.OCIPuller)(nil)

// BundleOptions configures standalone delivery bundle generation.
type BundleOptions struct {
	Package        *pkgformat.Package
	Lock           *pkgformat.Lock
	Templates      map[string]string
	Instance       string
	Arch           string
	Params         map[string]any
	IncludeImages  bool
	Registries     []deploy.RegistryCredential
	Puller         ImagePuller
	ArtifactOpener func(sha256 string) (io.ReadCloser, error)
}

// BundleFile describes one file generated inside a delivery bundle.
type BundleFile struct {
	RelPath string      `json:"rel_path"`
	Mode    os.FileMode `json:"mode"`
	SHA256  string      `json:"sha256"`
	Size    int64       `json:"size"`
}

// BundleSummary summarizes the contents of a generated delivery bundle.
type BundleSummary struct {
	Instance  string       `json:"instance"`
	PackageID string       `json:"package_id"`
	Arch      string       `json:"arch"`
	Files     []BundleFile `json:"files"`
	Images    []string     `json:"images"`
}

var reservedBundlePaths = map[string]bool{
	"install.sh":        true,
	"upgrade.sh":        true,
	"rollback.sh":       true,
	"status.sh":         true,
	".opsx-compose.env": true,
	"README.txt":        true,
	"SHA256SUMS":        true,
}

var composeFileNames = map[string]bool{
	"docker-compose.yml":  true,
	"docker-compose.yaml": true,
	"compose.yml":         true,
	"compose.yaml":        true,
}

type readinessProbe struct {
	Type     string // "http" or "tcp"
	URL      string
	Addr     string
	Failures int
}

// BuildDeliveryBundle builds a self-contained single-app delivery bundle and
// streams it as a deterministic .tar.gz archive to w.
func BuildDeliveryBundle(ctx context.Context, opts BundleOptions, w io.Writer) (BundleSummary, error) {
	if w == nil {
		return BundleSummary{}, errors.New("deliver: output writer is nil")
	}
	tmpDir, err := os.MkdirTemp("", "opsx-deliver-bundle-*")
	if err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: create staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	summary, err := BuildDeliveryDir(ctx, opts, tmpDir)
	if err != nil {
		return BundleSummary{}, err
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	now := time.Now().UTC()

	for _, bf := range summary.Files {
		srcPath := filepath.Join(tmpDir, filepath.FromSlash(bf.RelPath))
		f, err := os.Open(srcPath)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return BundleSummary{}, fmt.Errorf("deliver: open staged file %s: %w", bf.RelPath, err)
		}
		hdr := &tar.Header{
			Name:     bf.RelPath,
			Mode:     int64(bf.Mode.Perm()),
			Size:     bf.Size,
			ModTime:  now,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			_ = tw.Close()
			_ = gz.Close()
			return BundleSummary{}, fmt.Errorf("deliver: write tar header %s: %w", bf.RelPath, err)
		}
		n, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			return BundleSummary{}, fmt.Errorf("deliver: stream %s into tar: %w", bf.RelPath, copyErr)
		}
		if closeErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			return BundleSummary{}, fmt.Errorf("deliver: close staged file %s: %w", bf.RelPath, closeErr)
		}
		if n != bf.Size {
			_ = tw.Close()
			_ = gz.Close()
			return BundleSummary{}, fmt.Errorf("deliver: size mismatch streaming %s (%d != %d)", bf.RelPath, n, bf.Size)
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return BundleSummary{}, fmt.Errorf("deliver: close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: close gzip writer: %w", err)
	}
	return summary, nil
}

// BuildDeliveryDir writes the complete self-contained single-app delivery
// bundle (compose file, rendered configs, optional offline image tarballs,
// lifecycle shell scripts, README.txt, and SHA256SUMS) into dir.
func BuildDeliveryDir(ctx context.Context, opts BundleOptions, dir string) (BundleSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BundleSummary{}, err
	}
	if opts.Package == nil {
		return BundleSummary{}, errors.New("deliver: package is required")
	}
	if strings.TrimSpace(dir) == "" {
		return BundleSummary{}, errors.New("deliver: staging dir is required")
	}
	arch := normalizeArch(opts.Arch)
	if arch == "" {
		return BundleSummary{}, fmt.Errorf("deliver: unsupported target arch %q (want amd64, arm64, or loong64)", opts.Arch)
	}

	composeNode, hasCompose := opts.Package.Runtimes["compose"]
	if !hasCompose {
		return BundleSummary{}, fmt.Errorf("deliver: package %s has no compose runtime", opts.Package.ID())
	}
	crt, err := pkgformat.ParseCompose(composeNode)
	if err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: parse runtimes.compose: %w", err)
	}

	layout := deploy.NewLayout(opts.Package, opts.Instance)
	if err := validateInstanceName(layout.Instance); err != nil {
		return BundleSummary{}, err
	}

	// Render with portable bundle-relative instance directories so the resulting
	// docker-compose.yml works in any directory the operator chooses.
	rctx := render.NewValidateContext(opts.Package, arch)
	for k, v := range opts.Params {
		rctx.Params[k] = v
	}
	rctx.Instance = render.InstanceInfo{
		Name:    layout.Instance,
		Release: ".",
		Shared:  "./shared",
		Current: ".",
	}

	// Intentionally pass Registries: nil so credentials are never threaded into
	// rendered compose steps or files.
	steps, renderedFiles, err := deploy.BuildComposeSteps(opts.Package, opts.Lock, opts.Templates, deploy.BuildOptions{
		Arch:            arch,
		Instance:        layout.Instance,
		Params:          opts.Params,
		Context:         &rctx,
		AllowOnlinePull: true,
	})
	if err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: render compose files: %w", err)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: create dir %s: %w", dir, err)
	}

	filesByRel := make(map[string]BundleFile)
	composeFile := "docker-compose.yml"

	for _, rf := range renderedFiles {
		relPath, err := toBundleRelPath(layout, rf.Path)
		if err != nil {
			return BundleSummary{}, err
		}
		if reservedBundlePaths[relPath] || strings.HasPrefix(relPath, "images/") {
			return BundleSummary{}, fmt.Errorf("deliver: rendered file %q conflicts with reserved bundle path", relPath)
		}
		defaultMode := os.FileMode(0o644)
		if composeFileNames[path.Base(relPath)] {
			composeFile = relPath
			defaultMode = 0o600
		}
		mode := parseFileMode(rf.Mode, defaultMode)
		bf, err := writeBundleBytes(dir, relPath, []byte(rf.Content), mode)
		if err != nil {
			return BundleSummary{}, err
		}
		filesByRel[relPath] = bf
	}

	bundledImages := make([]string, 0)
	if opts.IncludeImages {
		puller := opts.Puller
		if puller == nil {
			puller = &storebundle.OCIPuller{}
		}
		var lockEntries map[string]pkgformat.LockEntry
		if opts.Lock != nil {
			lockEntries = opts.Lock.Artifacts
		}
		usedImagePaths := map[string]bool{}

		for i, img := range crt.Images {
			if err := ctx.Err(); err != nil {
				return BundleSummary{}, err
			}
			ref, err := render.Render(img.Ref, rctx)
			if err != nil {
				return BundleSummary{}, fmt.Errorf("deliver: render images[%d].ref: %w", i, err)
			}
			ref = strings.TrimSpace(ref)

			var artKey string
			if strings.TrimSpace(img.Artifact) != "" {
				artKey, err = render.Render(img.Artifact, rctx)
				if err != nil {
					return BundleSummary{}, fmt.Errorf("deliver: render images[%d].artifact: %w", i, err)
				}
				artKey = strings.TrimSpace(artKey)
			}

			baseName := ""
			if artKey != "" {
				baseName = path.Base(strings.ReplaceAll(artKey, "\\", "/"))
			}
			if baseName == "" || baseName == "." || baseName == "/" {
				baseName = fmt.Sprintf("%s-%s.tar", sanitizeArtifactName(ref), arch)
			}
			relPath := uniqueImageRelPath(baseName, usedImagePaths)
			destPath := filepath.Join(dir, filepath.FromSlash(relPath))
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return BundleSummary{}, fmt.Errorf("deliver: create images dir: %w", err)
			}

			// Prefer offline locked artifact when present and readable.
			var (
				entry  pkgformat.LockEntry
				locked bool
			)
			if artKey != "" {
				entry, locked = lockEntries[artKey]
				if !locked && img.Artifact != "" {
					entry, locked = lockEntries[img.Artifact]
				}
			}

			loadedOffline := false
			if locked && entry.SHA256 != "" && opts.ArtifactOpener != nil {
				rc, openErr := opts.ArtifactOpener(entry.SHA256)
				if openErr == nil {
					gotSHA, size, copyErr := copyStreamToFile(destPath, rc, 0o644)
					closeErr := rc.Close()
					if copyErr != nil {
						_ = os.Remove(destPath)
						return BundleSummary{}, fmt.Errorf("deliver: copy offline image %s: %w", relPath, copyErr)
					}
					if closeErr != nil {
						_ = os.Remove(destPath)
						return BundleSummary{}, fmt.Errorf("deliver: close offline image %s: %w", relPath, closeErr)
					}
					if !strings.EqualFold(gotSHA, entry.SHA256) {
						_ = os.Remove(destPath)
						return BundleSummary{}, fmt.Errorf("deliver: offline image %s sha256 mismatch (want %s, got %s)", relPath, entry.SHA256, gotSHA)
					}
					filesByRel[relPath] = BundleFile{
						RelPath: relPath,
						Mode:    0o644,
						SHA256:  strings.ToLower(gotSHA),
						Size:    size,
					}
					if ref != "" {
						bundledImages = append(bundledImages, ref)
					}
					loadedOffline = true
				}
			}
			if loadedOffline {
				continue
			}

			if ref == "" {
				return BundleSummary{}, fmt.Errorf("deliver: images[%d] has neither an available offline artifact nor an image ref", i)
			}

			pulledSHA, _, pullErr := puller.PullToDockerTar(ctx, ref, arch, opts.Registries, destPath)
			if pullErr != nil {
				_ = os.Remove(destPath)
				return BundleSummary{}, redactRegistryError(fmt.Errorf("deliver: pull image %s (%s): %w", ref, arch, pullErr), opts.Registries)
			}
			actualSHA, actualSize, hashErr := hashAndStatFile(destPath)
			if hashErr != nil {
				_ = os.Remove(destPath)
				return BundleSummary{}, fmt.Errorf("deliver: verify pulled image %s: %w", relPath, hashErr)
			}
			if pulledSHA != "" && !strings.EqualFold(pulledSHA, actualSHA) {
				_ = os.Remove(destPath)
				return BundleSummary{}, fmt.Errorf("deliver: pulled image %s sha256 mismatch (reported %s, actual %s)", relPath, pulledSHA, actualSHA)
			}

			filesByRel[relPath] = BundleFile{
				RelPath: relPath,
				Mode:    0o644,
				SHA256:  actualSHA,
				Size:    actualSize,
			}
			bundledImages = append(bundledImages, ref)
		}
	}

	probe := extractReadinessProbe(steps)
	imageTars := listedImageTars(filesByRel)
	composeBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(composeFile)))
	if err != nil {
		return BundleSummary{}, fmt.Errorf("deliver: read compose file %s: %w", composeFile, err)
	}
	serviceImages := parseComposeServiceImages(string(composeBytes))
	releaseID := fmt.Sprintf("%s-%d", opts.Package.Metadata.Version, opts.Package.Metadata.Revision)
	rollback := strings.TrimSpace(opts.Package.Upgrade.Rollback)
	if rollback == "" {
		rollback = "switch"
	}
	renderOpts := scriptRenderOpts{
		Instance:      layout.Instance,
		PackageID:     opts.Package.ID(),
		Version:       opts.Package.Metadata.Version,
		ReleaseID:     releaseID,
		Arch:          arch,
		ComposeFile:   composeFile,
		Rollback:      rollback,
		ImageTars:     imageTars,
		ServiceImages: serviceImages,
		Probe:         probe,
	}

	metaContent := renderComposeEnv(renderOpts)
	if bf, err := writeBundleBytes(dir, ".opsx-compose.env", []byte(metaContent), 0o600); err != nil {
		return BundleSummary{}, err
	} else {
		filesByRel[".opsx-compose.env"] = bf
	}

	scripts := []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{
			name:    "install.sh",
			content: renderInstallScript(renderOpts),
			mode:    0o755,
		},
		{
			name:    "upgrade.sh",
			content: renderUpgradeScript(renderOpts),
			mode:    0o755,
		},
		{
			name:    "rollback.sh",
			content: renderRollbackScript(renderOpts),
			mode:    0o755,
		},
		{
			name:    "status.sh",
			content: renderStatusScript(layout.Instance, opts.Package.ID(), composeFile),
			mode:    0o755,
		},
		{
			name:    "README.txt",
			content: renderDeliveryReadme(opts.Package, layout.Instance, arch, composeFile, opts.IncludeImages, bundledImages),
			mode:    0o644,
		},
	}

	for _, sc := range scripts {
		bf, err := writeBundleBytes(dir, sc.name, []byte(sc.content), sc.mode)
		if err != nil {
			return BundleSummary{}, err
		}
		filesByRel[sc.name] = bf
	}

	// Build SHA256SUMS covering every other file in deterministic sorted order.
	sumPaths := make([]string, 0, len(filesByRel))
	for rel := range filesByRel {
		sumPaths = append(sumPaths, rel)
	}
	sort.Strings(sumPaths)

	var sumBuf bytes.Buffer
	for _, rel := range sumPaths {
		fmt.Fprintf(&sumBuf, "%s  %s\n", filesByRel[rel].SHA256, rel)
	}
	sumsFile, err := writeBundleBytes(dir, "SHA256SUMS", sumBuf.Bytes(), 0o644)
	if err != nil {
		return BundleSummary{}, err
	}
	filesByRel["SHA256SUMS"] = sumsFile

	allPaths := make([]string, 0, len(filesByRel))
	for rel := range filesByRel {
		allPaths = append(allPaths, rel)
	}
	sort.Strings(allPaths)

	fileList := make([]BundleFile, 0, len(allPaths))
	for _, rel := range allPaths {
		fileList = append(fileList, filesByRel[rel])
	}

	return BundleSummary{
		Instance:  layout.Instance,
		PackageID: opts.Package.ID(),
		Arch:      arch,
		Files:     fileList,
		Images:    bundledImages,
	}, nil
}

func toBundleRelPath(layout deploy.Layout, renderedPath string) (string, error) {
	p := strings.ReplaceAll(strings.TrimSpace(renderedPath), "\\", "/")
	var rel string
	switch {
	case strings.HasPrefix(p, layout.Shared+"/"):
		rel = "shared/" + strings.TrimPrefix(p, layout.Shared+"/")
	case strings.HasPrefix(p, layout.Release+"/"):
		rel = strings.TrimPrefix(p, layout.Release+"/")
	case strings.HasPrefix(p, layout.Base+"/"):
		rel = strings.TrimPrefix(p, layout.Base+"/")
	default:
		rel = strings.TrimPrefix(p, "./")
	}
	rel = path.Clean(rel)
	rel = strings.TrimPrefix(rel, "./")
	if rel == "" || rel == "." || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
		return "", fmt.Errorf("deliver: invalid bundle relative path %q (from %q)", rel, renderedPath)
	}
	return rel, nil
}

func validateInstanceName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("deliver: instance name must not be empty")
	}
	if strings.ContainsAny(name, "/\\\r\n\x00") || strings.Contains(name, "..") {
		return fmt.Errorf("deliver: invalid instance name %q", name)
	}
	return nil
}

func parseFileMode(modeStr string, fallback os.FileMode) os.FileMode {
	s := strings.TrimSpace(modeStr)
	if s == "" {
		return fallback
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v == 0 {
		return fallback
	}
	return os.FileMode(v).Perm()
}

func writeBundleBytes(rootDir, relPath string, data []byte, mode os.FileMode) (BundleFile, error) {
	target := filepath.Join(rootDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return BundleFile{}, fmt.Errorf("deliver: mkdir for %s: %w", relPath, err)
	}
	if err := os.WriteFile(target, data, mode); err != nil {
		return BundleFile{}, fmt.Errorf("deliver: write %s: %w", relPath, err)
	}
	sum := sha256.Sum256(data)
	return BundleFile{
		RelPath: relPath,
		Mode:    mode.Perm(),
		SHA256:  hex.EncodeToString(sum[:]),
		Size:    int64(len(data)),
	}, nil
}

func copyStreamToFile(destPath string, r io.Reader, mode os.FileMode) (string, int64, error) {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), r)
	closeErr := f.Close()
	if copyErr != nil {
		return "", 0, copyErr
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func hashAndStatFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func uniqueImageRelPath(baseName string, used map[string]bool) string {
	clean := path.Base(strings.ReplaceAll(strings.TrimSpace(baseName), "\\", "/"))
	if clean == "" || clean == "." || clean == "/" {
		clean = "image.tar"
	}
	if !strings.HasSuffix(clean, ".tar") {
		clean += ".tar"
	}
	candidate := path.Join("images", clean)
	if !used[candidate] {
		used[candidate] = true
		return candidate
	}
	stem := strings.TrimSuffix(clean, ".tar")
	for idx := 2; ; idx++ {
		candidate = path.Join("images", fmt.Sprintf("%s-%d.tar", stem, idx))
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

func extractReadinessProbe(steps []*agentv1.Step) *readinessProbe {
	for _, s := range steps {
		if s.GetModule() != "health.wait" {
			continue
		}
		var args struct {
			Type     string `json:"type"`
			URL      string `json:"url"`
			Addr     string `json:"addr"`
			Failures int    `json:"failures"`
		}
		if err := json.Unmarshal(s.GetArgs(), &args); err != nil {
			return nil
		}
		failures := args.Failures
		if failures <= 0 {
			failures = 12
		}
		switch args.Type {
		case "http":
			if strings.TrimSpace(args.URL) != "" {
				return &readinessProbe{Type: "http", URL: strings.TrimSpace(args.URL), Failures: failures}
			}
		case "tcp":
			if strings.TrimSpace(args.Addr) != "" {
				return &readinessProbe{Type: "tcp", Addr: strings.TrimSpace(args.Addr), Failures: failures}
			}
		}
	}
	return nil
}

func renderHealthCheckFunc(probe *readinessProbe) string {
	healthType := "compose"
	healthURL := ""
	healthHost := ""
	healthPort := ""
	failures := 12
	if probe != nil {
		failures = probe.Failures
		if failures <= 0 {
			failures = 12
		}
		switch probe.Type {
		case "http":
			healthType = "http"
			healthURL = probe.URL
		case "tcp":
			host, port, err := net.SplitHostPort(probe.Addr)
			if err == nil && host != "" && port != "" {
				healthType = "tcp"
				healthHost = host
				healthPort = port
			}
		}
	}
	return fmt.Sprintf(`check_health() {
  local health_type="${OPSX_HEALTH_TYPE:-%s}"
  local url="${OPSX_HEALTH_URL:-%s}"
  local host="${OPSX_HEALTH_HOST:-%s}"
  local port="${OPSX_HEALTH_PORT:-%s}"
  local retries="${OPSX_HEALTH_FAILURES:-%d}"
  local compose_file="${RUNTIME_COMPOSE:-${SCRIPT_DIR}/${COMPOSE_FILE}}"
  if [ "${health_type}" = "http" ] && [ -n "${url}" ]; then
    if ! command -v curl >/dev/null 2>&1; then
      echo "ERROR: curl not available; HTTP readiness probe cannot run (${url})." >&2
      return 1
    fi
    echo "==> Waiting for HTTP readiness: ${url}"
    for ((i=1; i<=retries; i++)); do
      if curl -fsS --max-time 3 "${url}" >/dev/null 2>&1; then
        echo "==> Readiness check passed."
        return 0
      fi
      sleep 2
    done
    if [ "${OPSX_SKIP_HEALTH:-0}" = "1" ]; then
      echo "WARNING: HTTP readiness check timed out for ${url} (OPSX_SKIP_HEALTH=1); inspect with ./status.sh" >&2
      return 0
    fi
    echo "ERROR: HTTP readiness check timed out for ${url}; inspect with ./status.sh" >&2
    return 1
  fi
  if [ "${health_type}" = "tcp" ] && [ -n "${host}" ] && [ -n "${port}" ]; then
    echo "==> Waiting for TCP readiness: ${host}:${port}"
    for ((i=1; i<=retries; i++)); do
      if command -v timeout >/dev/null 2>&1; then
        if timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "${host}" "${port}" >/dev/null 2>&1; then
          echo "==> Readiness check passed."
          return 0
        fi
      elif (exec 3<>"/dev/tcp/${host}/${port}") >/dev/null 2>&1; then
        exec 3>&- 2>/dev/null || true
        echo "==> Readiness check passed."
        return 0
      fi
      sleep 2
    done
    if [ "${OPSX_SKIP_HEALTH:-0}" = "1" ]; then
      echo "WARNING: TCP readiness check timed out for ${host}:${port} (OPSX_SKIP_HEALTH=1); inspect with ./status.sh" >&2
      return 0
    fi
    echo "ERROR: TCP readiness check timed out for ${host}:${port}; inspect with ./status.sh" >&2
    return 1
  fi
  "${COMPOSE_CMD[@]}" -p "${INSTANCE_NAME}" -f "${compose_file}" ps
}
`, healthType, healthURL, healthHost, healthPort, failures)
}

const commonScriptHelpers = `require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is not installed or not in PATH." >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "ERROR: docker daemon is not reachable (try running with sudo)." >&2
    exit 1
  fi
}

detect_compose() {
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD=(docker-compose)
  else
    echo "ERROR: neither 'docker compose' plugin nor 'docker-compose' was found." >&2
    exit 1
  fi
}

resolve_instance_dir() {
  if [ -n "${OPSX_INSTANCE_DIR:-}" ]; then
    INSTANCE_DIR="${OPSX_INSTANCE_DIR}"
  else
    INSTANCE_DIR="${SCRIPT_DIR}"
  fi
  mkdir -p "${INSTANCE_DIR}/.opsx" "${INSTANCE_DIR}/releases" "${INSTANCE_DIR}/shared"
}

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    loongarch64|loong64) echo loong64 ;;
    *) echo unknown ;;
  esac
}

verify_arch() {
  local host
  host="$(host_arch)"
  if [ "${host}" != "${TARGET_ARCH}" ]; then
    echo "ERROR: bundle architecture ${TARGET_ARCH} does not match host ${host}." >&2
    exit 1
  fi
}

verify_checksums() {
  local root="${1:-$SCRIPT_DIR}"
  if [ ! -f "${root}/SHA256SUMS" ]; then
    echo "ERROR: SHA256SUMS not found in ${root}." >&2
    return 1
  fi
  echo "==> Verifying SHA256SUMS / 校验文件完整性..."
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${root}" && sha256sum -c SHA256SUMS) || return 1
  elif command -v shasum >/dev/null 2>&1; then
    (cd "${root}" && shasum -a 256 -c SHA256SUMS) || return 1
  else
    echo "ERROR: neither sha256sum nor shasum is installed." >&2
    return 1
  fi
}

verify_listed_images() {
  local root="${1:-$SCRIPT_DIR}"
  local leftover_root="${2:-}"
  local listed tarfile base found leftover preserved
  if [ -d "${root}/images" ]; then
    shopt -s nullglob
    for tarfile in "${root}/images"/*.tar; do
      base="$(basename "${tarfile}")"
      found=0
      if [ "${#IMAGE_TARS[@]}" -gt 0 ]; then
        for listed in "${IMAGE_TARS[@]}"; do
          if [ "$(basename "${listed}")" = "${base}" ]; then
            found=1
            break
          fi
        done
      fi
      if [ "${found}" -eq 0 ]; then
        leftover=0
        if [ -n "${leftover_root}" ] && [ -d "${leftover_root}/releases" ]; then
          for preserved in "${leftover_root}/releases/"*; do
            if [ -f "${preserved}/images/${base}" ]; then
              leftover=1
              break
            fi
          done
        fi
        if [ "${leftover}" -eq 1 ]; then
          continue
        fi
        echo "ERROR: extra image tarball ${base} is not listed in the bundle manifest." >&2
        return 1
      fi
    done
    shopt -u nullglob
  fi
  if [ "${#IMAGE_TARS[@]}" -gt 0 ]; then
    for listed in "${IMAGE_TARS[@]}"; do
      if [ ! -f "${root}/${listed}" ]; then
        echo "ERROR: listed image tarball ${listed} is missing." >&2
        return 1
      fi
    done
  fi
}

load_images() {
  local root="${1:-$SCRIPT_DIR}"
  local loaded=0
  local listed
  if [ "${#IMAGE_TARS[@]}" -gt 0 ]; then
    for listed in "${IMAGE_TARS[@]}"; do
      echo "==> Loading offline image / 导入离线镜像: $(basename "${listed}")"
      docker load -i "${root}/${listed}" || return 1
      loaded=$((loaded + 1))
    done
  fi
  if [ "${loaded}" -eq 0 ]; then
    echo "==> No offline image tarballs in ./images; skipping docker load."
  fi
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${path}" | awk '{print $1}'
  else
    shasum -a 256 "${path}" | awk '{print $1}'
  fi
}

stage_release() {
  local src="$1"
  local dest="$2"
  local file
  rm -rf "${dest}.tmp"
  mkdir -p "${dest}.tmp"
  while IFS= read -r line || [ -n "${line}" ]; do
    [ -n "${line}" ] || continue
    file="${line#*  }"
    mkdir -p "${dest}.tmp/$(dirname "${file}")"
    cp -p "${src}/${file}" "${dest}.tmp/${file}"
  done < "${src}/SHA256SUMS"
  cp -p "${src}/SHA256SUMS" "${dest}.tmp/SHA256SUMS"
  rm -rf "${dest}"
  mv "${dest}.tmp" "${dest}"
}

copy_managed_shared() {
  local rel="$1"
  local src relpath live
  mkdir -p "${INSTANCE_DIR}/shared" "${INSTANCE_DIR}/shared/data"
  if [ -d "${rel}/shared" ]; then
    find "${rel}/shared" -type f | while IFS= read -r src; do
      relpath="${src#${rel}/shared/}"
      case "${relpath}" in
        data|data/*) continue ;;
      esac
      mkdir -p "${INSTANCE_DIR}/shared/$(dirname "${relpath}")"
      cp -p "${src}" "${INSTANCE_DIR}/shared/${relpath}"
    done
  fi
  if [ -d "${INSTANCE_DIR}/shared" ]; then
    find "${INSTANCE_DIR}/shared" -mindepth 1 | while IFS= read -r live; do
      relpath="${live#${INSTANCE_DIR}/shared/}"
      case "${relpath}" in
        data|data/*) continue ;;
      esac
      if [ ! -d "${rel}/shared" ] || [ ! -e "${rel}/shared/${relpath}" ]; then
        rm -rf "${live}"
      fi
    done
  fi
}

write_runtime_compose() {
  local rel="$1"
  mkdir -p "${INSTANCE_DIR}/.opsx"
  RUNTIME_COMPOSE="${INSTANCE_DIR}/.opsx/runtime-compose.yml"
  sed "s|\\./shared|${INSTANCE_DIR}/shared|g" "${rel}/${COMPOSE_FILE}" > "${RUNTIME_COMPOSE}"
}

compose_up() {
  local compose_file="${RUNTIME_COMPOSE}"
  "${COMPOSE_CMD[@]}" -p "${INSTANCE_NAME}" -f "${compose_file}" up -d --remove-orphans --pull never || return 1
}

source_release_env() {
  local rel="$1"
  if [ -f "${rel}/.opsx-compose.env" ]; then
    # shellcheck disable=SC1090
    . "${rel}/.opsx-compose.env"
  fi
}

activate_release() {
  local rel="$1"
  source_release_env "${rel}" || return 1
  copy_managed_shared "${rel}" || return 1
  write_runtime_compose "${rel}" || return 1
  load_images "${rel}" || return 1
  echo "==> Starting containers / 启动容器服务..."
  compose_up || return 1
}

write_active_json() {
  local rel="$1"
  local version="$2"
  local package_id="$3"
  local tmp="${INSTANCE_DIR}/.opsx/active.json.tmp"
  local manifest pair svc ref img_id images_json=""
  manifest="$(sha256_file "${rel}/SHA256SUMS")"
  if [ "${#SERVICE_IMAGES[@]}" -gt 0 ]; then
    for pair in "${SERVICE_IMAGES[@]}"; do
      svc="${pair%%=*}"
      ref="${pair#*=}"
      img_id="$(docker image inspect -f '{{.Id}}' "${ref}" | tr -d '\r\n')"
      if [ -n "${images_json}" ]; then
        images_json="${images_json},"
      fi
      images_json="${images_json}
    \"${svc}\": \"${img_id}\""
    done
  fi
  cat > "${tmp}" <<EOF
{
  "instance": "${INSTANCE_NAME}",
  "package_id": "${package_id}",
  "version": "${version}",
  "manifest_sha256": "${manifest}",
  "images": {${images_json}
  }
}
EOF
  mv -f "${tmp}" "${INSTANCE_DIR}/.opsx/active.json"
}

read_state_file() {
  local path="$1"
  if [ -f "${path}" ]; then
    tr -d '\r\n' < "${path}"
  fi
}

restore_previous_release() {
  local prev_id="$1"
  local prev_dir="${INSTANCE_DIR}/releases/${prev_id}"
  if [ -z "${prev_id}" ] || [ ! -d "${prev_dir}" ]; then
    echo "ERROR: previous healthy release is missing; cannot restore." >&2
    return 1
  fi
  echo "==> Restoring previous healthy release ${prev_id}"
  verify_checksums "${prev_dir}" || return 1
  source_release_env "${prev_dir}" || return 1
  IMAGE_TARS=()
  if [ -n "${OPSX_IMAGE_TARS:-}" ]; then
    set -f
    # shellcheck disable=SC2206
    IMAGE_TARS=(${OPSX_IMAGE_TARS})
    set +f
  fi
  SERVICE_IMAGES=()
  if [ -n "${OPSX_SERVICE_IMAGES:-}" ]; then
    set -f
    # shellcheck disable=SC2206
    SERVICE_IMAGES=(${OPSX_SERVICE_IMAGES})
    set +f
  fi
  COMPOSE_FILE="${OPSX_COMPOSE_FILE:-${COMPOSE_FILE}}"
  verify_listed_images "${prev_dir}" || return 1
  copy_managed_shared "${prev_dir}" || return 1
  write_runtime_compose "${prev_dir}" || return 1
  load_images "${prev_dir}" || return 1
  compose_up || return 1
  if ! check_health; then
    echo "ERROR: previous release ${prev_id} failed readiness after restore." >&2
    return 1
  fi
  write_active_json "${prev_dir}" "${OPSX_PACKAGE_VERSION}" "${OPSX_PACKAGE_ID}" || return 1
  printf '%s\n' "${prev_id}" > "${INSTANCE_DIR}/.opsx/current" || return 1
}
`

func renderInstallScript(opts scriptRenderOpts) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTANCE_NAME=%s
PACKAGE_ID=%s
PACKAGE_VERSION=%s
RELEASE_ID=%s
TARGET_ARCH=%s
COMPOSE_FILE=%s
%s
%s

%s
%s
echo "==> Installing ${PACKAGE_ID} (instance: ${INSTANCE_NAME}, arch: ${TARGET_ARCH})"
require_docker
detect_compose
verify_arch
verify_checksums "${SCRIPT_DIR}"
verify_listed_images "${SCRIPT_DIR}"
resolve_instance_dir

RELEASE_DIR="${INSTANCE_DIR}/releases/${RELEASE_ID}"
stage_release "${SCRIPT_DIR}" "${RELEASE_DIR}"
verify_checksums "${RELEASE_DIR}"
verify_listed_images "${RELEASE_DIR}"
activate_release "${RELEASE_DIR}"
if ! check_health; then
  echo "ERROR: install health verification failed; active release was not updated." >&2
  exit 1
fi
write_active_json "${RELEASE_DIR}" "${PACKAGE_VERSION}" "${PACKAGE_ID}"
printf '%%s\n' "${RELEASE_ID}" > "${INSTANCE_DIR}/.opsx/current"

echo ""
echo "==> Install complete / 安装完成 (instance: ${INSTANCE_NAME})."
echo "    Check status: ./status.sh"
`, shellQuote(opts.Instance), shellQuote(opts.PackageID), shellQuote(opts.Version), shellQuote(opts.ReleaseID), shellQuote(opts.Arch), shellQuote(opts.ComposeFile), renderBashArray("IMAGE_TARS", opts.ImageTars), renderBashArray("SERVICE_IMAGES", flattenServiceImages(opts.ServiceImages)), commonScriptHelpers, renderHealthCheckFunc(opts.Probe))
}

func renderUpgradeScript(opts scriptRenderOpts) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTANCE_NAME=%s
PACKAGE_ID=%s
PACKAGE_VERSION=%s
RELEASE_ID=%s
TARGET_ARCH=%s
COMPOSE_FILE=%s
ROLLBACK_POLICY=%s
ROLLBACK_BOUNDARY=0
%s
%s

%s
%s
echo "==> Upgrading ${PACKAGE_ID} (instance: ${INSTANCE_NAME}, arch: ${TARGET_ARCH})"
require_docker
detect_compose
verify_arch
resolve_instance_dir

CURRENT_ID="$(read_state_file "${INSTANCE_DIR}/.opsx/current")"
if [ -z "${CURRENT_ID}" ] || [ ! -d "${INSTANCE_DIR}/releases/${CURRENT_ID}" ]; then
  echo "ERROR: no healthy release is available to upgrade from; refusing to write candidate files." >&2
  echo "       In-place: copy the new bundle files into the instance directory, then run ./upgrade.sh." >&2
  echo "       Clean candidate: extract the new bundle elsewhere and set OPSX_INSTANCE_DIR to the instance directory." >&2
  exit 1
fi
if [ ! -f "${INSTANCE_DIR}/.opsx/active.json" ]; then
  echo "ERROR: active release record is missing; refusing to upgrade." >&2
  exit 1
fi
if [ "${ROLLBACK_POLICY}" != "switch" ] && [ "${ROLLBACK_POLICY}" != "restore_required" ] && [ "${ROLLBACK_POLICY}" != "none" ]; then
  echo "ERROR: unsupported rollback policy ${ROLLBACK_POLICY}." >&2
  exit 1
fi
if [ "${RELEASE_ID}" = "${CURRENT_ID}" ]; then
  echo "ERROR: candidate release ${RELEASE_ID} is already the healthy current release; refusing to replace it before readiness." >&2
  exit 1
fi

verify_checksums "${SCRIPT_DIR}"
if [ "${SCRIPT_DIR}" = "${INSTANCE_DIR}" ]; then
  verify_listed_images "${SCRIPT_DIR}" "${INSTANCE_DIR}"
else
  verify_listed_images "${SCRIPT_DIR}"
fi

PREVIOUS_ID="${CURRENT_ID}"
printf '%%s\n' "${PREVIOUS_ID}" > "${INSTANCE_DIR}/.opsx/previous"
RELEASE_DIR="${INSTANCE_DIR}/releases/${RELEASE_ID}"
if [ "${RELEASE_DIR}" = "${INSTANCE_DIR}/releases/${CURRENT_ID}" ]; then
  echo "ERROR: refusing to stage over the healthy release ${CURRENT_ID}." >&2
  exit 1
fi
stage_release "${SCRIPT_DIR}" "${RELEASE_DIR}"
verify_checksums "${RELEASE_DIR}"
verify_listed_images "${RELEASE_DIR}"

fail_upgrade() {
  local reason="$1"
  echo "ERROR: ${reason}" >&2
  if [ "${ROLLBACK_BOUNDARY}" = "1" ] || [ "${ROLLBACK_POLICY}" = "restore_required" ]; then
    echo "ERROR: rollback policy requires manual restore; previous release ${PREVIOUS_ID} was kept and active.json was not updated." >&2
    exit 1
  fi
  if [ "${ROLLBACK_POLICY}" = "none" ]; then
    echo "ERROR: rollback policy is none; fix the candidate and continue. Previous release ${PREVIOUS_ID} was kept." >&2
    exit 1
  fi
  echo "==> switch policy: restoring previous healthy release ${PREVIOUS_ID}"
  if ! restore_previous_release "${PREVIOUS_ID}"; then
    echo "ERROR: automatic rollback failed; previous recovery material was kept." >&2
    exit 1
  fi
  echo "ERROR: upgrade failed and previous release ${PREVIOUS_ID} was restored." >&2
  exit 1
}

if ! activate_release "${RELEASE_DIR}"; then
  fail_upgrade "upgrade activation failed for ${PACKAGE_ID}."
fi
if check_health; then
  write_active_json "${RELEASE_DIR}" "${PACKAGE_VERSION}" "${PACKAGE_ID}"
  printf '%%s\n' "${RELEASE_ID}" > "${INSTANCE_DIR}/.opsx/current"
  echo ""
  echo "==> Upgrade complete / 升级完成 (instance: ${INSTANCE_NAME})."
  echo "    Rollback if needed: ./rollback.sh"
  exit 0
fi
fail_upgrade "upgrade health verification failed for ${PACKAGE_ID}."
`, shellQuote(opts.Instance), shellQuote(opts.PackageID), shellQuote(opts.Version), shellQuote(opts.ReleaseID), shellQuote(opts.Arch), shellQuote(opts.ComposeFile), shellQuote(opts.Rollback), renderBashArray("IMAGE_TARS", opts.ImageTars), renderBashArray("SERVICE_IMAGES", flattenServiceImages(opts.ServiceImages)), commonScriptHelpers, renderHealthCheckFunc(opts.Probe))
}

func renderRollbackScript(opts scriptRenderOpts) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTANCE_NAME=%s
PACKAGE_ID=%s
PACKAGE_VERSION=%s
RELEASE_ID=%s
TARGET_ARCH=%s
COMPOSE_FILE=%s
%s
%s

%s
%s
echo "==> Rolling back ${PACKAGE_ID} (instance: ${INSTANCE_NAME})"
require_docker
detect_compose
resolve_instance_dir

PREVIOUS_ID="$(read_state_file "${INSTANCE_DIR}/.opsx/previous")"
CURRENT_ID="$(read_state_file "${INSTANCE_DIR}/.opsx/current")"
if [ -z "${PREVIOUS_ID}" ]; then
  echo "ERROR: no previous healthy release is recorded; nothing to roll back." >&2
  exit 1
fi
if [ ! -d "${INSTANCE_DIR}/releases/${PREVIOUS_ID}" ]; then
  echo "ERROR: previous release directory releases/${PREVIOUS_ID} is missing." >&2
  exit 1
fi

if ! restore_previous_release "${PREVIOUS_ID}"; then
  echo "ERROR: rollback failed; original previous manifest was not rewritten." >&2
  exit 1
fi
if [ -n "${CURRENT_ID}" ]; then
  printf '%%s\n' "${CURRENT_ID}" > "${INSTANCE_DIR}/.opsx/previous"
fi
echo "==> Rollback complete / 回滚完成."
`, shellQuote(opts.Instance), shellQuote(opts.PackageID), shellQuote(opts.Version), shellQuote(opts.ReleaseID), shellQuote(opts.Arch), shellQuote(opts.ComposeFile), renderBashArray("IMAGE_TARS", opts.ImageTars), renderBashArray("SERVICE_IMAGES", flattenServiceImages(opts.ServiceImages)), commonScriptHelpers, renderHealthCheckFunc(opts.Probe))
}

func renderStatusScript(instance, pkgID, composeFile string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTANCE_NAME=%s
PACKAGE_ID=%s
COMPOSE_FILE=%s
INSTANCE_DIR="${OPSX_INSTANCE_DIR:-$SCRIPT_DIR}"
COMPOSE_PATH="${INSTANCE_DIR}/.opsx/runtime-compose.yml"
if [ ! -f "${COMPOSE_PATH}" ]; then
  COMPOSE_PATH="${SCRIPT_DIR}/${COMPOSE_FILE}"
fi

detect_compose() {
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD=(docker-compose)
  else
    echo "ERROR: neither 'docker compose' plugin nor 'docker-compose' was found." >&2
    exit 1
  fi
}

detect_compose

echo "=== OPSX Delivery Status ==="
echo "Instance: ${INSTANCE_NAME}"
echo "Package:  ${PACKAGE_ID}"
echo "Compose:  ${COMPOSE_PATH}"
echo ""
"${COMPOSE_CMD[@]}" -p "${INSTANCE_NAME}" -f "${COMPOSE_PATH}" ps
echo ""
echo "=== Recent Logs (tail 50) ==="
"${COMPOSE_CMD[@]}" -p "${INSTANCE_NAME}" -f "${COMPOSE_PATH}" logs --tail=50 --no-color || true
`, shellQuote(instance), shellQuote(pkgID), shellQuote(composeFile))
}

func renderDeliveryReadme(pkg *pkgformat.Package, instance, arch, composeFile string, includeImages bool, images []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "OPSX Standalone Application Delivery Bundle / 应用离线交付包\n")
	fmt.Fprintf(&b, "===========================================================\n")
	fmt.Fprintf(&b, "Package:  %s\n", pkg.ID())
	fmt.Fprintf(&b, "Instance: %s\n", instance)
	fmt.Fprintf(&b, "Arch:     linux/%s\n", arch)
	fmt.Fprintf(&b, "Compose:  %s\n", composeFile)
	fmt.Fprintf(&b, "Images:   %v\n", includeImages)
	if len(images) > 0 {
		b.WriteString("\nBundled Images / 随包容器镜像:\n")
		for _, img := range images {
			fmt.Fprintf(&b, "  - %s\n", img)
		}
	}
	b.WriteString("\nContents / 包含文件:\n")
	fmt.Fprintf(&b, "  - %s : Portable Docker Compose definition\n", composeFile)
	b.WriteString("  - install.sh  : Verify SHA256SUMS, load listed images, start stack, record active release after health checks\n")
	b.WriteString("  - upgrade.sh  : Verify candidate, keep previous release, load listed images, activate only after health checks\n")
	b.WriteString("  - rollback.sh : Restore the previous verified release manifest, config, and images\n")
	b.WriteString("  - status.sh   : Show container status and recent logs\n")
	b.WriteString("  - SHA256SUMS  : SHA-256 integrity manifest\n")
	b.WriteString("\nUsage / 使用说明:\n")
	b.WriteString("  1. Install / 安装启动:\n")
	b.WriteString("       sudo ./install.sh\n")
	b.WriteString("  2. Upgrade / 备份并升级:\n")
	b.WriteString("       In-place: copy the new bundle files into the instance directory used for install, then:\n")
	b.WriteString("       sudo ./upgrade.sh\n")
	b.WriteString("       Clean candidate: extract the new bundle to a new directory, then:\n")
	b.WriteString("       sudo OPSX_INSTANCE_DIR=/path/to/instance ./upgrade.sh\n")
	b.WriteString("  3. Rollback / 回滚上一版本:\n")
	b.WriteString("       sudo ./rollback.sh\n")
	b.WriteString("  4. Status & Logs / 查看状态与日志:\n")
	b.WriteString("       ./status.sh\n")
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

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type scriptRenderOpts struct {
	Instance      string
	PackageID     string
	Version       string
	ReleaseID     string
	Arch          string
	ComposeFile   string
	Rollback      string
	ImageTars     []string
	ServiceImages [][2]string
	Probe         *readinessProbe
}

func listedImageTars(files map[string]BundleFile) []string {
	out := make([]string, 0)
	for rel := range files {
		if strings.HasPrefix(rel, "images/") && strings.HasSuffix(rel, ".tar") {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func parseComposeServiceImages(content string) [][2]string {
	var out [][2]string
	inServices := false
	current := ""
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "services:" {
			inServices = true
			current = ""
			continue
		}
		if !inServices {
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			break
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed, " ") {
			current = strings.TrimSuffix(trimmed, ":")
			continue
		}
		if current != "" && strings.HasPrefix(trimmed, "image:") {
			ref := strings.TrimSpace(strings.TrimPrefix(trimmed, "image:"))
			ref = strings.Trim(ref, `"'`)
			if ref != "" {
				out = append(out, [2]string{current, ref})
			}
		}
	}
	return out
}

func flattenServiceImages(pairs [][2]string) []string {
	out := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		out = append(out, pair[0]+"="+pair[1])
	}
	return out
}

func renderBashArray(name string, values []string) string {
	if len(values) == 0 {
		return name + "=()"
	}
	quoted := make([]string, 0, len(values))
	for _, v := range values {
		quoted = append(quoted, shellQuote(v))
	}
	return name + "=(" + strings.Join(quoted, " ") + ")"
}

func renderComposeEnv(opts scriptRenderOpts) string {
	healthType := "compose"
	healthURL := ""
	healthHost := ""
	healthPort := ""
	failures := 12
	if opts.Probe != nil {
		if opts.Probe.Failures > 0 {
			failures = opts.Probe.Failures
		}
		switch opts.Probe.Type {
		case "http":
			healthType = "http"
			healthURL = opts.Probe.URL
		case "tcp":
			host, port, err := net.SplitHostPort(opts.Probe.Addr)
			if err == nil {
				healthType = "tcp"
				healthHost = host
				healthPort = port
			}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "OPSX_COMPOSE_PROJECT=%s\n", shellQuote(opts.Instance))
	fmt.Fprintf(&b, "OPSX_COMPOSE_FILE=%s\n", shellQuote(opts.ComposeFile))
	fmt.Fprintf(&b, "OPSX_PACKAGE_ID=%s\n", shellQuote(opts.PackageID))
	fmt.Fprintf(&b, "OPSX_PACKAGE_VERSION=%s\n", shellQuote(opts.Version))
	fmt.Fprintf(&b, "OPSX_RELEASE_ID=%s\n", shellQuote(opts.ReleaseID))
	fmt.Fprintf(&b, "OPSX_TARGET_ARCH=%s\n", shellQuote(opts.Arch))
	fmt.Fprintf(&b, "OPSX_IMAGE_TARS=%s\n", shellQuote(strings.Join(opts.ImageTars, " ")))
	fmt.Fprintf(&b, "OPSX_SERVICE_IMAGES=%s\n", shellQuote(strings.Join(flattenServiceImages(opts.ServiceImages), " ")))
	fmt.Fprintf(&b, "OPSX_HEALTH_TYPE=%s\n", shellQuote(healthType))
	fmt.Fprintf(&b, "OPSX_HEALTH_URL=%s\n", shellQuote(healthURL))
	fmt.Fprintf(&b, "OPSX_HEALTH_HOST=%s\n", shellQuote(healthHost))
	fmt.Fprintf(&b, "OPSX_HEALTH_PORT=%s\n", shellQuote(healthPort))
	fmt.Fprintf(&b, "OPSX_HEALTH_FAILURES=%s\n", shellQuote(strconv.Itoa(failures)))
	fmt.Fprintf(&b, "OPSX_ROLLBACK=%s\n", shellQuote(opts.Rollback))
	return b.String()
}

func redactRegistryError(err error, creds []deploy.RegistryCredential) error {
	if err == nil || len(creds) == 0 {
		return err
	}
	msg := err.Error()
	redacted := msg
	for _, c := range creds {
		if c.Password != "" {
			redacted = strings.ReplaceAll(redacted, c.Password, "***")
		}
		if c.Username != "" || c.Password != "" {
			b64 := base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Password))
			if b64 != "" {
				redacted = strings.ReplaceAll(redacted, b64, "***")
			}
		}
	}
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}
