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

package deliver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
)

// PushResult summarizes a push-only bundle transfer to a remote SSH host.
type PushResult struct {
	RemoteDir     string   `json:"remote_dir"`
	CandidateDir  string   `json:"candidate_dir,omitempty"`
	UploadedFiles []string `json:"uploaded_files"`
	SkippedFiles  []string `json:"skipped_files"`
	SkippedImages int      `json:"skipped_images"`
	RunCommand    string   `json:"run_command"`
}

// IncomingBundleDir is the incomplete transfer directory for one candidate.
func IncomingBundleDir(remoteDir, packageID string) string {
	return path.Join(remoteDir, ".opsx", "incoming", sanitizeBundleToken(packageID))
}

// CandidateBundleDir is the published candidate directory for one package.
func CandidateBundleDir(remoteDir, packageID string) string {
	return path.Join(remoteDir, ".opsx", "candidates", sanitizeBundleToken(packageID))
}

func sanitizeBundleToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "bundle"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "bundle"
	}
	return out
}

// ManifestSHA256 returns the SHA-256 of the bundle SHA256SUMS file.
func ManifestSHA256(summary BundleSummary) string {
	for _, f := range summary.Files {
		if f.RelPath == "SHA256SUMS" {
			return strings.ToLower(strings.TrimSpace(f.SHA256))
		}
	}
	return ""
}

// PushBundleToHost builds the delivery bundle into a temporary staging
// directory and uploads every file (compose file, configs, optional image
// tarballs, scripts, README.txt, and SHA256SUMS) to a candidate directory
// beside the live instance using sshdeploy.Client.UploadFile with SHA-256
// hash-skip so unchanged multi-GB offline images are skipped automatically.
//
// PushBundleToHost NEVER executes install.sh, upgrade.sh, rollback.sh,
// status.sh, or docker on the remote host; it returns the exact operator
// command in PushResult.RunCommand.
func PushBundleToHost(ctx context.Context, client *sshdeploy.Client, remoteDir string, opts BundleOptions) (PushResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PushResult{}, err
	}
	if client == nil {
		return PushResult{}, errors.New("deliver: ssh client is required")
	}
	cleanRemoteDir, err := validateRemoteDir(remoteDir)
	if err != nil {
		return PushResult{}, err
	}

	tmpDir, err := os.MkdirTemp("", "opsx-deliver-push-*")
	if err != nil {
		return PushResult{}, fmt.Errorf("deliver: create push staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	summary, err := BuildDeliveryDir(ctx, opts, tmpDir)
	if err != nil {
		return PushResult{}, err
	}
	return PushStagedBundleToHost(ctx, client, cleanRemoteDir, tmpDir, summary, opts.Registries)
}

// PushStagedBundleToHost uploads an already-built delivery bundle directory
// (produced by BuildDeliveryDir) to a candidate directory on the target SSH
// host, avoiding redundant staging and image hashing across multi-node
// pushes. Files land in an incoming directory first and are published as the
// candidate only after the transfer completes, so an interrupted push leaves
// the live instance directory unchanged.
func PushStagedBundleToHost(ctx context.Context, client *sshdeploy.Client, remoteDir, stagedDir string, summary BundleSummary, registries []deploy.RegistryCredential) (PushResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PushResult{}, err
	}
	if client == nil {
		return PushResult{}, errors.New("deliver: ssh client is required")
	}
	cleanRemoteDir, err := validateRemoteDir(remoteDir)
	if err != nil {
		return PushResult{}, err
	}

	packageID := strings.TrimSpace(summary.PackageID)
	if packageID == "" {
		packageID = "bundle"
	}
	incomingDir := IncomingBundleDir(cleanRemoteDir, packageID)
	candidateDir := CandidateBundleDir(cleanRemoteDir, packageID)

	// Upload all payload files first and SHA256SUMS last so SHA256SUMS only
	// appears on the target host once every referenced file has been verified.
	ordered := make([]BundleFile, 0, len(summary.Files))
	var sumsEntry *BundleFile
	keepImages := make(map[string]bool)
	for i := range summary.Files {
		if strings.HasPrefix(summary.Files[i].RelPath, "images/") {
			keepImages[path.Base(summary.Files[i].RelPath)] = true
		}
		if summary.Files[i].RelPath == "SHA256SUMS" {
			cp := summary.Files[i]
			sumsEntry = &cp
			continue
		}
		ordered = append(ordered, summary.Files[i])
	}
	if sumsEntry != nil {
		ordered = append(ordered, *sumsEntry)
	}

	res := PushResult{
		RemoteDir:     cleanRemoteDir,
		CandidateDir:  candidateDir,
		UploadedFiles: make([]string, 0, len(ordered)),
		SkippedFiles:  make([]string, 0),
		RunCommand: fmt.Sprintf(
			"cd %s && sudo OPSX_INSTANCE_DIR=%s ./install.sh",
			shellQuote(candidateDir), shellQuote(cleanRemoteDir),
		),
	}

	if _, err := client.RunPriv(ctx, "mkdir -p "+shellQuote(incomingDir)); err != nil {
		return PushResult{}, redactRegistryError(fmt.Errorf("deliver: create incoming dir: %w", err), registries)
	}

	uploadedAny := false
	for _, bf := range ordered {
		if err := ctx.Err(); err != nil {
			return PushResult{}, err
		}
		candidatePath := path.Join(candidateDir, bf.RelPath)
		incomingPath := path.Join(incomingDir, bf.RelPath)
		if remoteFileMatches(ctx, client, candidatePath, bf.SHA256) {
			res.SkippedFiles = append(res.SkippedFiles, bf.RelPath)
			if strings.HasPrefix(bf.RelPath, "images/") {
				res.SkippedImages++
			}
			continue
		}
		localPath := filepath.Join(stagedDir, filepath.FromSlash(bf.RelPath))
		f, err := os.Open(localPath)
		if err != nil {
			return PushResult{}, fmt.Errorf("deliver: open staged file %s: %w", bf.RelPath, err)
		}
		skipped, uploadErr := client.UploadFile(ctx, incomingPath, f, bf.SHA256, bf.Mode)
		_ = f.Close()
		if uploadErr != nil {
			return PushResult{}, redactRegistryError(fmt.Errorf("deliver: upload %s: %w", bf.RelPath, uploadErr), registries)
		}
		if skipped {
			res.SkippedFiles = append(res.SkippedFiles, bf.RelPath)
			if strings.HasPrefix(bf.RelPath, "images/") {
				res.SkippedImages++
			}
		} else {
			uploadedAny = true
			res.UploadedFiles = append(res.UploadedFiles, bf.RelPath)
		}
	}

	if uploadedAny || !remoteDirComplete(ctx, client, candidateDir, ordered) {
		if err := fillIncomingFromCandidate(ctx, client, incomingDir, candidateDir, ordered); err != nil {
			return PushResult{}, redactRegistryError(err, registries)
		}
		if err := publishCandidateDir(ctx, client, incomingDir, candidateDir); err != nil {
			return PushResult{}, redactRegistryError(err, registries)
		}
	}

	// Best-effort cleanup of stale candidate images/*.tar from previous
	// versions so a later upgrade does not reload obsolete tarballs.
	if len(keepImages) > 0 {
		var keepChecks []string
		for name := range keepImages {
			keepChecks = append(keepChecks, shellQuote(name))
		}
		pruneCmd := fmt.Sprintf(
			`if [ -d %s/images ]; then for f in %s/images/*.tar; do [ -f "$f" ] || continue; b=$(basename "$f"); keep=0; for k in %s; do [ "$b" = "$k" ] && keep=1 && break; done; [ "$keep" = "0" ] && rm -f "$f"; done; fi`,
			shellQuote(candidateDir), shellQuote(candidateDir), strings.Join(keepChecks, " "),
		)
		_, _ = client.RunPriv(ctx, pruneCmd)
	}

	return res, nil
}

func remoteFileMatches(ctx context.Context, client *sshdeploy.Client, remotePath, wantSHA string) bool {
	want := strings.ToLower(strings.TrimSpace(wantSHA))
	if want == "" {
		return false
	}
	cmd := fmt.Sprintf(
		"if [ -f %s ]; then sha256sum %s 2>/dev/null || shasum -a 256 %s 2>/dev/null; fi",
		shellQuote(remotePath), shellQuote(remotePath), shellQuote(remotePath),
	)
	out, err := client.RunPriv(ctx, cmd)
	if err != nil {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(out))
	return len(fields) > 0 && strings.EqualFold(fields[0], want)
}

func remoteDirComplete(ctx context.Context, client *sshdeploy.Client, dir string, files []BundleFile) bool {
	for _, bf := range files {
		if !remoteFileMatches(ctx, client, path.Join(dir, bf.RelPath), bf.SHA256) {
			return false
		}
	}
	return len(files) > 0
}

func fillIncomingFromCandidate(ctx context.Context, client *sshdeploy.Client, incomingDir, candidateDir string, files []BundleFile) error {
	for _, bf := range files {
		incomingPath := path.Join(incomingDir, bf.RelPath)
		if remoteFileMatches(ctx, client, incomingPath, bf.SHA256) {
			continue
		}
		candidatePath := path.Join(candidateDir, bf.RelPath)
		if !remoteFileMatches(ctx, client, candidatePath, bf.SHA256) {
			return fmt.Errorf("deliver: candidate file %s is incomplete", bf.RelPath)
		}
		cmd := fmt.Sprintf("mkdir -p %s && cp -p %s %s",
			shellQuote(path.Dir(incomingPath)), shellQuote(candidatePath), shellQuote(incomingPath))
		if _, err := client.RunPriv(ctx, cmd); err != nil {
			return fmt.Errorf("deliver: copy candidate file %s: %w", bf.RelPath, err)
		}
	}
	return nil
}

func publishCandidateDir(ctx context.Context, client *sshdeploy.Client, incomingDir, candidateDir string) error {
	parent := path.Dir(candidateDir)
	cmd := fmt.Sprintf("mkdir -p %s && rm -rf %s && mv %s %s",
		shellQuote(parent), shellQuote(candidateDir), shellQuote(incomingDir), shellQuote(candidateDir))
	if _, err := client.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("deliver: publish candidate: %w", err)
	}
	return nil
}

func validateRemoteDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", errors.New("deliver: remote directory must not be empty")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("deliver: remote directory must not contain newlines or NUL bytes")
	}
	if strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("deliver: remote directory %q must not contain '..'", dir)
	}
	clean := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if clean == "." || clean == "" {
		return "", fmt.Errorf("deliver: invalid remote directory %q", dir)
	}
	return clean, nil
}
