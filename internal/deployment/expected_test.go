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
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	expectedSharedPath = "/opt/opsx/apps/myapp/shared/app.conf"
	expectedUnitV1     = "/opt/opsx/apps/myapp/releases/1.0.0-1/units/opsx-testapp.service"
	expectedUnitV2     = "/opt/opsx/apps/myapp/releases/2.0.0-1/units/opsx-testapp.service"
	expectedUnitStable = "/opt/opsx/apps/myapp/current/units/opsx-testapp.service"
)

func expectedByPath(t *testing.T, st *store.Store, depID, nodeID string) map[string]store.ExpectedFile {
	t.Helper()
	files, err := st.ListExpectedFiles(context.Background(), depID, nodeID)
	require.NoError(t, err)
	out := make(map[string]store.ExpectedFile, len(files))
	for _, f := range files {
		out[f.Path] = f
	}
	return out
}

func contentSHA(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func TestExpectedFilesUseCurrentPath(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putSystemdPackage(t, st, arts, "testapp")
	agent := &fakeAgent{}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: v1, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	got := expectedByPath(t, st, "dep-1", "node-1")
	require.ElementsMatch(t, []string{expectedUnitStable, expectedSharedPath}, keysOf(got))
	for path := range got {
		require.NotContains(t, path, "/releases/")
	}
	unitContent := fileWriteContent(agent.allSpecs()[0].GetSteps(), expectedUnitV1)
	require.NotEmpty(t, unitContent)
	require.Equal(t, contentSHA(unitContent), got[expectedUnitStable].SHA256)
	require.Equal(t, contentSHA(fileWriteContent(agent.allSpecs()[0].GetSteps(), expectedSharedPath)), got[expectedSharedPath].SHA256)

	v2 := putSystemdPackageOpts(t, st, arts, "testapp", "2.0.0", "switch", "true")
	require.NoError(t, svc.Upgrade(ctx, "dep-1", v2))

	after := expectedByPath(t, st, "dep-1", "node-1")
	require.ElementsMatch(t, []string{expectedUnitStable, expectedSharedPath}, keysOf(after))
	for path := range after {
		require.NotContains(t, path, "/releases/")
	}
	// The release directory changed; the stored path did not.
	require.NotEmpty(t, fileWriteContent(agent.allSpecs()[len(agent.allSpecs())-1].GetSteps(), expectedUnitV2))
	require.Equal(t, contentSHA(fileWriteContent(agent.allSpecs()[len(agent.allSpecs())-1].GetSteps(), expectedUnitV2)), after[expectedUnitStable].SHA256)
}

func TestSharedFilesExpected(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	got := expectedByPath(t, st, "dep-1", "node-1")
	shared, ok := got[expectedSharedPath]
	require.True(t, ok, "shared file keeps its on-node path")
	require.Equal(t, expectedSharedPath, shared.Path)
	require.NotContains(t, shared.Path, "/current/")
}

func TestPatchAppliedOnRedeploy(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	agent := &fakeAgent{}
	svc, _ := newTestService(t, st, fakeSessions{"node-1": agent})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	const patched = "greeting=kept-by-hand\nversion=1.0.0\n"
	require.NoError(t, st.UpsertFilePatch(ctx, store.FilePatch{
		DeploymentID: "dep-1",
		Path:         expectedSharedPath,
		Content:      patched,
		AcceptedBy:   "op",
		CreatedAt:    time.Now(),
	}))
	require.NoError(t, svc.Deploy(ctx, "dep-1"))

	specs := agent.allSpecs()
	require.GreaterOrEqual(t, len(specs), 2)
	require.Equal(t, patched, fileWriteContent(specs[len(specs)-1].GetSteps(), expectedSharedPath))
	got := expectedByPath(t, st, "dep-1", "node-1")
	require.Equal(t, contentSHA(patched), got[expectedSharedPath].SHA256)
}

func TestPreviewListsOverwrittenDrift(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	now := time.Now()
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-open", DeploymentID: "dep-1", NodeID: "node-1", Path: expectedUnitStable,
		ExpectedSHA: "aa", ActualSHA: "bb", ActualContent: "edited", Status: store.DriftStatusOpen, DetectedAt: now,
	}))
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-accepted", DeploymentID: "dep-1", NodeID: "node-1", Path: expectedSharedPath,
		ExpectedSHA: "aa", ActualSHA: "cc", ActualContent: "kept", Status: store.DriftStatusAccepted, DetectedAt: now,
	}))
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-other-node", DeploymentID: "dep-1", NodeID: "node-2", Path: expectedUnitStable,
		ExpectedSHA: "aa", ActualSHA: "dd", ActualContent: "other", Status: store.DriftStatusOpen, DetectedAt: now,
	}))
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-unrelated", DeploymentID: "dep-1", NodeID: "node-1", Path: "/opt/opsx/apps/myapp/current/gone.conf",
		ExpectedSHA: "aa", ActualSHA: "ee", ActualContent: "gone", Status: store.DriftStatusOpen, DetectedAt: now,
	}))

	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)
	require.Equal(t, []string{expectedUnitStable}, plan.OverwrittenDrift)
}

func TestPreviewListsDriftOnEveryTarget(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}, "node-2": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	createNode(t, st, "node-2", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	saveFacts(t, st, "node-2", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1","node-2"]}`,
	}))
	require.NoError(t, st.CreateDriftRecord(ctx, store.DriftRecord{
		ID: "d-node-2", DeploymentID: "dep-1", NodeID: "node-2", Path: expectedUnitStable,
		ExpectedSHA: "aa", ActualSHA: "dd", ActualContent: "other",
		Status: store.DriftStatusOpen, DetectedAt: time.Now(),
	}))

	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)
	require.Equal(t, []string{expectedUnitStable}, plan.OverwrittenDrift)
}

func TestPreviewListsAppliedPatches(t *testing.T) {
	st := openStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	pkgID := putSystemdPackage(t, st, arts, "testapp")
	svc, _ := newTestService(t, st, fakeSessions{"node-1": &fakeAgent{}})
	ctx := context.Background()
	createNode(t, st, "node-1", "prod")
	saveFacts(t, st, "node-1", "linux", "amd64")
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-1", Name: "myapp", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["node-1"]}`,
	}))
	const patched = "greeting=kept-by-hand\nversion=1.0.0\n"
	require.NoError(t, st.UpsertFilePatch(ctx, store.FilePatch{
		DeploymentID: "dep-1", Path: expectedSharedPath, Content: patched, AcceptedBy: "op", CreatedAt: time.Now(),
	}))
	require.NoError(t, st.UpsertFilePatch(ctx, store.FilePatch{
		DeploymentID: "dep-1", Path: "/opt/opsx/apps/myapp/current/not-in-package.conf",
		Content: "orphan", AcceptedBy: "op", CreatedAt: time.Now(),
	}))

	plan, err := svc.Preview(ctx, "dep-1", pkgID)
	require.NoError(t, err)
	require.Equal(t, []string{expectedSharedPath}, plan.AppliedPatches)
	require.Equal(t, patched, previewFile(plan, expectedSharedPath))
	var wrote string
	for _, s := range plan.Steps {
		if s.Module != "file.write" {
			continue
		}
		var args map[string]any
		require.NoError(t, json.Unmarshal(s.Args, &args))
		if args["path"] == expectedSharedPath {
			wrote, _ = args["content"].(string)
		}
	}
	require.Equal(t, patched, wrote)
}

func keysOf(files map[string]store.ExpectedFile) []string {
	out := make([]string, 0, len(files))
	for path := range files {
		out = append(out, path)
	}
	return out
}

func previewFile(plan *DeployPlan, path string) string {
	for _, f := range plan.Files {
		if f.Path == path {
			return f.Content
		}
	}
	return ""
}
