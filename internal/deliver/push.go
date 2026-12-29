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
	UploadedFiles []string `json:"uploaded_files"`
	SkippedFiles  []string `json:"skipped_files"`
	SkippedImages int      `json:"skipped_images"`
	RunCommand    string   `json:"run_command"`
}

// PushBundleToHost builds the delivery bundle into a temporary staging
// directory and uploads every file (compose file, configs, optional image
// tarballs, scripts, README.txt, and SHA256SUMS) to remoteDir using
// sshdeploy.Client.UploadFile with SHA-256 hash-skip so unchanged multi-GB
// offline images are skipped automatically.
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
// (produced by BuildDeliveryDir) to remoteDir on the target SSH host, avoiding
// redundant staging and image hashing across multi-node pushes. It also prunes
// obsolete remote images/*.tar files not referenced by the new bundle.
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
		UploadedFiles: make([]string, 0, len(ordered)),
		SkippedFiles:  make([]string, 0),
		RunCommand:    fmt.Sprintf("cd %s && sudo ./install.sh", shellQuote(cleanRemoteDir)),
	}

	for _, bf := range ordered {
		if err := ctx.Err(); err != nil {
			return PushResult{}, err
		}
		remotePath := path.Join(cleanRemoteDir, bf.RelPath)
		localPath := filepath.Join(stagedDir, filepath.FromSlash(bf.RelPath))
		f, err := os.Open(localPath)
		if err != nil {
			return PushResult{}, fmt.Errorf("deliver: open staged file %s: %w", bf.RelPath, err)
		}
		skipped, uploadErr := client.UploadFile(ctx, remotePath, f, bf.SHA256, bf.Mode)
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
			res.UploadedFiles = append(res.UploadedFiles, bf.RelPath)
		}
	}

	// Best-effort cleanup of stale remote images/*.tar from previous versions
	// so upgrade.sh does not reload obsolete tarballs.
	if len(keepImages) > 0 {
		var keepChecks []string
		for name := range keepImages {
			keepChecks = append(keepChecks, shellQuote(name))
		}
		pruneCmd := fmt.Sprintf(
			`if [ -d %s/images ]; then for f in %s/images/*.tar; do [ -f "$f" ] || continue; b=$(basename "$f"); keep=0; for k in %s; do [ "$b" = "$k" ] && keep=1 && break; done; [ "$keep" = "0" ] && rm -f "$f"; done; fi`,
			shellQuote(cleanRemoteDir), shellQuote(cleanRemoteDir), strings.Join(keepChecks, " "),
		)
		_, _ = client.RunPriv(ctx, pruneCmd)
	}

	return res, nil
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
