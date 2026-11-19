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

package deployment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// recordExpectedFiles stores the sha256 of every file.write step under the
// stable path drift.check will read later. A file inside the release
// directory is recorded at layout.Current plus its path relative to the
// release, so an upgrade that changes the release directory does not
// change the expected path. A file under Shared keeps its path. The hash
// is of the step content, which is the patch content when applyPatches
// has already replaced it.
func recordExpectedFiles(ctx context.Context, st *store.Store, depID, nodeID string, steps []*agentv1.Step, layout deploy.Layout) error {
	now := time.Now()
	for _, step := range steps {
		writePath, content, ok := fileWritePathContent(step)
		if !ok {
			continue
		}
		stable, ok := stableWritePath(layout, writePath)
		if !ok {
			continue
		}
		if err := st.UpsertExpectedFile(ctx, store.ExpectedFile{
			DeploymentID: depID,
			NodeID:       nodeID,
			Path:         stable,
			SHA256:       hashContent(content),
			UpdatedAt:    now,
		}); err != nil {
			return err
		}
	}
	return nil
}

// applyPatches replaces the content of file.write steps whose stable path
// matches an accepted file patch for the deployment. The idempotency key
// is recomputed from the new args (same formula as deploy.idempotencyKey)
// so the key still describes the bytes that will be written. The returned
// paths are the stable paths, in step order. A patch whose path is not
// written by these steps is left unused.
func applyPatches(ctx context.Context, st *store.Store, depID string, steps []*agentv1.Step, layout deploy.Layout) ([]string, error) {
	patches, err := st.ListFilePatches(ctx, depID)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string]string, len(patches))
	for _, p := range patches {
		byPath[p.Path] = p.Content
	}
	applied := make([]string, 0)
	if len(byPath) == 0 {
		return applied, nil
	}
	for _, step := range steps {
		writePath, _, ok := fileWritePathContent(step)
		if !ok {
			continue
		}
		stable, ok := stableWritePath(layout, writePath)
		if !ok {
			continue
		}
		content, ok := byPath[stable]
		if !ok {
			continue
		}
		if err := replaceFileWriteContent(step, content); err != nil {
			return nil, err
		}
		applied = append(applied, stable)
	}
	return applied, nil
}

// overwrittenDriftForTargets unions the open drift paths this plan writes
// on every target node. An empty target list lists every node.
func overwrittenDriftForTargets(ctx context.Context, st *store.Store, depID string, targets []string, steps []*agentv1.Step, layout deploy.Layout, applied []string) ([]string, error) {
	nodes := targets
	if len(nodes) == 0 {
		nodes = []string{""}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, nodeID := range nodes {
		part, err := listOverwrittenDrift(ctx, st, depID, nodeID, steps, layout, applied)
		if err != nil {
			return nil, err
		}
		for _, p := range part {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// listOverwrittenDrift returns the open drift paths of nodeID (every node
// of the deployment when nodeID is empty) that this step list writes and
// that are not covered by an applied patch. Those are the manual edits the
// next deploy will replace.
func listOverwrittenDrift(ctx context.Context, st *store.Store, depID, nodeID string, steps []*agentv1.Step, layout deploy.Layout, applied []string) ([]string, error) {
	records, err := st.ListDriftRecords(ctx, store.DriftFilter{
		DeploymentID: depID,
		NodeID:       nodeID,
		Status:       store.DriftStatusOpen,
	})
	if err != nil {
		return nil, err
	}
	written := make(map[string]struct{})
	for _, step := range steps {
		writePath, _, ok := fileWritePathContent(step)
		if !ok {
			continue
		}
		stable, ok := stableWritePath(layout, writePath)
		if !ok {
			continue
		}
		written[stable] = struct{}{}
	}
	kept := make(map[string]struct{}, len(applied))
	for _, p := range applied {
		kept[p] = struct{}{}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, r := range records {
		if _, ok := written[r.Path]; !ok {
			continue
		}
		if _, ok := kept[r.Path]; ok {
			continue
		}
		if _, ok := seen[r.Path]; ok {
			continue
		}
		seen[r.Path] = struct{}{}
		out = append(out, r.Path)
	}
	sort.Strings(out)
	return out, nil
}

// syncRenderedFiles copies patched file.write content onto the preview
// file list, which is built from the pre-patch render.
func syncRenderedFiles(files []deploy.RenderedFile, steps []*agentv1.Step) {
	byPath := make(map[string]string)
	for _, step := range steps {
		writePath, content, ok := fileWritePathContent(step)
		if ok {
			byPath[writePath] = content
		}
	}
	for i := range files {
		if content, ok := byPath[files[i].Path]; ok {
			files[i].Content = content
		}
	}
}

// stableWritePath maps a file.write destination onto the path drift
// detection stores. Release files move to the current symlink; shared
// files stay put. Anything else is not a managed config file.
func stableWritePath(layout deploy.Layout, writePath string) (string, bool) {
	writePath = path.Clean(writePath)
	if rel, ok := relWithin(layout.Release, writePath); ok {
		return path.Join(layout.Current, rel), true
	}
	if _, ok := relWithin(layout.Shared, writePath); ok {
		return writePath, true
	}
	return "", false
}

func relWithin(root, target string) (string, bool) {
	root = path.Clean(root)
	target = path.Clean(target)
	prefix := root + "/"
	if !strings.HasPrefix(target, prefix) {
		return "", false
	}
	rel := target[len(prefix):]
	if rel == "" || rel == "." || strings.HasPrefix(rel, "../") || rel == ".." {
		return "", false
	}
	return rel, true
}

func fileWritePathContent(step *agentv1.Step) (string, string, bool) {
	if step == nil || step.GetModule() != "file.write" {
		return "", "", false
	}
	var args map[string]any
	if err := json.Unmarshal(step.GetArgs(), &args); err != nil {
		return "", "", false
	}
	writePath, _ := args["path"].(string)
	content, _ := args["content"].(string)
	if writePath == "" {
		return "", "", false
	}
	return writePath, content, true
}

func replaceFileWriteContent(step *agentv1.Step, content string) error {
	var args map[string]any
	if err := json.Unmarshal(step.GetArgs(), &args); err != nil {
		return err
	}
	args["content"] = content
	blob, err := json.Marshal(args)
	if err != nil {
		return err
	}
	step.Args = blob
	step.IdempotencyKey = fileWriteIdempotencyKey(step.GetModule(), blob)
	return nil
}

// fileWriteIdempotencyKey matches deploy.idempotencyKey:
// hex(sha256(module + NUL + args))[:16].
func fileWriteIdempotencyKey(module string, args []byte) string {
	h := sha256.New()
	h.Write([]byte(module))
	h.Write([]byte{0})
	h.Write(args)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ExpectedFileContent re-renders one managed file from the deployment's
// current package and values, before accepted patches are applied. The
// path is the stable current/shared path stored on drift records. A
// render failure is returned so the API can show an empty expected side
// with a hint instead of a guessed diff.
func (s *Service) ExpectedFileContent(ctx context.Context, depID, stablePath string) (string, error) {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return "", err
	}
	steps, layout, err := s.unpatchedSteps(ctx, rec)
	if err != nil {
		return "", err
	}
	for _, step := range steps {
		writePath, content, ok := fileWritePathContent(step)
		if !ok {
			continue
		}
		got, ok := stableWritePath(layout, writePath)
		if ok && got == stablePath {
			return content, nil
		}
	}
	return "", fmt.Errorf("deployment %s: %s is not a rendered file", rec.Name, stablePath)
}

// unpatchedSteps builds the file.write steps of a deployment the same way
// Preview does, and does not apply accepted patches.
func (s *Service) unpatchedSteps(ctx context.Context, rec store.DeploymentRecord) ([]*agentv1.Step, deploy.Layout, error) {
	dp, err := s.loadPackage(ctx, rec.PackageID, rec.Runtime)
	if err != nil {
		return nil, deploy.Layout{}, err
	}
	group, nodeIDs, err := parseTargets(rec.Targets)
	if err != nil {
		return nil, deploy.Layout{}, err
	}
	targets, err := s.expandTargets(ctx, group, nodeIDs)
	if err != nil {
		return nil, deploy.Layout{}, err
	}
	platform := defaultPlatform
	if len(targets) > 0 {
		platform, _ = s.nodePlatform(ctx, targets[0])
	}
	arch := platformArch(platform)
	var rctx render.ValidateContext
	if len(targets) > 0 {
		node, nerr := s.store.GetNode(ctx, targets[0])
		if nerr != nil {
			return nil, deploy.Layout{}, nerr
		}
		rctx, _, err = s.resolveContext(ctx, rec, node, dp.pkg)
		if err != nil {
			return nil, deploy.Layout{}, err
		}
	} else {
		values, verr := parseValues(rec.Values)
		if verr != nil {
			return nil, deploy.Layout{}, verr
		}
		rctx = renderContext(dp.pkg, arch, mergeParams(dp.pkg, arch, values), rec.Name)
	}
	opts := deploy.BuildOptions{Arch: arch, Instance: rec.Name, Context: &rctx}
	var steps []*agentv1.Step
	switch rec.Runtime {
	case "compose":
		steps, _, err = deploy.BuildComposeSteps(dp.pkg, dp.lock, dp.templates, opts)
	default:
		steps, _, err = deploy.BuildSystemdSteps(dp.pkg, dp.lock, dp.templates, opts)
	}
	if err != nil {
		return nil, deploy.Layout{}, err
	}
	return steps, deploy.NewLayout(dp.pkg, rec.Name), nil
}

func hashContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}
