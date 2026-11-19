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

package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMigrationsCreateDriftTables(t *testing.T) {
	s := openTestStore(t)
	requireTable(t, s, "expected_files")
	requireTable(t, s, "drift_records")
	requireTable(t, s, "file_patches")

	cols := tableColumns(t, s, "expected_files")
	for _, name := range []string{"deployment_id", "node_id", "path", "sha256", "updated_at"} {
		require.Contains(t, cols, name, "expected_files must have column %s", name)
	}
	require.Equal(t, 1, cols["deployment_id"].pk, "deployment_id must be part of the composite primary key")
	require.Equal(t, 2, cols["node_id"].pk, "node_id must be part of the composite primary key")
	require.Equal(t, 3, cols["path"].pk, "path must be part of the composite primary key")
	require.Equal(t, "INTEGER", cols["updated_at"].typ, "updated_at must store Unix milliseconds")
	for _, name := range []string{"deployment_id", "node_id", "path", "sha256", "updated_at"} {
		require.True(t, cols[name].notNull, "expected_files.%s must be NOT NULL", name)
	}

	driftCols := tableColumns(t, s, "drift_records")
	for _, name := range []string{
		"id", "deployment_id", "node_id", "path", "expected_sha", "actual_sha",
		"actual_content", "truncated", "status", "detected_at", "resolved_at", "resolved_by",
	} {
		require.Contains(t, driftCols, name, "drift_records must have column %s", name)
	}
	require.Equal(t, 1, driftCols["id"].pk, "id must be the primary key")
	require.Equal(t, "INTEGER", driftCols["truncated"].typ)
	require.Equal(t, "INTEGER", driftCols["detected_at"].typ, "detected_at must store Unix milliseconds")
	require.Equal(t, "INTEGER", driftCols["resolved_at"].typ, "resolved_at must store Unix milliseconds")
	require.False(t, driftCols["resolved_at"].notNull, "resolved_at must be nullable until resolved")
	for _, name := range []string{"id", "deployment_id", "node_id", "path", "expected_sha", "status", "detected_at"} {
		require.True(t, driftCols[name].notNull, "drift_records.%s must be NOT NULL", name)
	}
	requireIndex(t, s, "idx_drift_records_lookup")

	patchCols := tableColumns(t, s, "file_patches")
	for _, name := range []string{"deployment_id", "path", "content", "accepted_by", "created_at"} {
		require.Contains(t, patchCols, name, "file_patches must have column %s", name)
	}
	require.Equal(t, 1, patchCols["deployment_id"].pk, "deployment_id must be part of the composite primary key")
	require.Equal(t, 2, patchCols["path"].pk, "path must be part of the composite primary key")
	require.Equal(t, "INTEGER", patchCols["created_at"].typ, "created_at must store Unix milliseconds")
	for _, name := range []string{"deployment_id", "path", "content", "accepted_by", "created_at"} {
		require.True(t, patchCols[name].notNull, "file_patches.%s must be NOT NULL", name)
	}
}

func TestExpectedFileUpsert(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	files, err := s.ListExpectedFiles(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Empty(t, files)

	f := ExpectedFile{
		DeploymentID: "dep-1",
		NodeID:       "n1",
		Path:         "/opt/opsx/apps/web/current/shared/env",
		SHA256:       "aaa",
		UpdatedAt:    now,
	}
	require.NoError(t, s.UpsertExpectedFile(ctx, f))
	got, err := s.ListExpectedFiles(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, f, got[0], "all expected file fields must round-trip")

	// Upserting the same (deployment, node, path) refreshes the hash in
	// place instead of inserting a second row.
	f.SHA256 = "bbb"
	f.UpdatedAt = now.Add(time.Second)
	require.NoError(t, s.UpsertExpectedFile(ctx, f))
	got, err = s.ListExpectedFiles(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, f, got[0])

	// A second path on the same node and a second node are independent;
	// listing is scoped and ordered by path.
	require.NoError(t, s.UpsertExpectedFile(ctx, ExpectedFile{
		DeploymentID: "dep-1", NodeID: "n1", Path: "/opt/opsx/apps/web/current/conf/app.yaml",
		SHA256: "ccc", UpdatedAt: now,
	}))
	require.NoError(t, s.UpsertExpectedFile(ctx, ExpectedFile{
		DeploymentID: "dep-1", NodeID: "n2", Path: "/opt/opsx/apps/web/current/shared/env",
		SHA256: "ddd", UpdatedAt: now,
	}))
	require.NoError(t, s.UpsertExpectedFile(ctx, ExpectedFile{
		DeploymentID: "dep-2", NodeID: "n1", Path: "/opt/opsx/apps/api/current/shared/env",
		SHA256: "eee", UpdatedAt: now,
	}))
	got, err = s.ListExpectedFiles(ctx, "dep-1", "n1")
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "/opt/opsx/apps/web/current/conf/app.yaml", got[0].Path, "list must be ordered by path")
	require.Equal(t, "/opt/opsx/apps/web/current/shared/env", got[1].Path)
	got, err = s.ListExpectedFiles(ctx, "dep-1", "n2")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "ddd", got[0].SHA256)

	// DeleteExpectedFiles cascades per deployment (used by deployment
	// deletion) and tolerates an absent deployment.
	require.NoError(t, s.DeleteExpectedFiles(ctx, "dep-1"))
	got, err = s.ListExpectedFiles(ctx, "dep-1", "")
	require.NoError(t, err)
	require.Empty(t, got, "all nodes of the deployment must be cleared")
	got, err = s.ListExpectedFiles(ctx, "dep-2", "n1")
	require.NoError(t, err)
	require.Len(t, got, 1, "other deployments must be untouched")
	require.NoError(t, s.DeleteExpectedFiles(ctx, "dep-1"), "deleting again must not error")
	require.NoError(t, s.DeleteExpectedFiles(ctx, "missing"))
}

func TestDriftUpsertKeepsSingleOpen(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	r := DriftRecord{
		ID:            "drift-1",
		DeploymentID:  "dep-1",
		NodeID:        "n1",
		Path:          "/opt/opsx/apps/web/current/shared/env",
		ExpectedSHA:   "aaa",
		ActualSHA:     "bbb",
		ActualContent: "PORT=9090\n",
		Status:        DriftStatusOpen,
		DetectedAt:    now,
	}
	require.NoError(t, s.UpsertDrift(ctx, r))
	got, err := s.GetDriftRecord(ctx, "drift-1")
	require.NoError(t, err)
	require.Equal(t, r, got, "all drift fields must round-trip")

	// A second detection of the same (deployment, node, path) updates the
	// open record in place: same id, refreshed actual/detected, no new row.
	r2 := DriftRecord{
		ID:            "drift-2",
		DeploymentID:  "dep-1",
		NodeID:        "n1",
		Path:          "/opt/opsx/apps/web/current/shared/env",
		ExpectedSHA:   "aaa-new",
		ActualSHA:     "ccc",
		ActualContent: "PORT=7070\n",
		Truncated:     true,
		Status:        DriftStatusOpen,
		DetectedAt:    now.Add(time.Minute),
	}
	require.NoError(t, s.UpsertDrift(ctx, r2))
	got, err = s.GetDriftRecord(ctx, "drift-1")
	require.NoError(t, err)
	require.Equal(t, "drift-1", got.ID, "the open record must keep its id")
	require.Equal(t, "ccc", got.ActualSHA)
	require.Equal(t, "PORT=7070\n", got.ActualContent)
	require.True(t, got.Truncated)
	require.Equal(t, now.Add(time.Minute), got.DetectedAt)
	require.Equal(t, DriftStatusOpen, got.Status)
	require.True(t, got.ResolvedAt.IsZero(), "an open record must stay unresolved")
	require.Empty(t, got.ResolvedBy)
	_, err = s.GetDriftRecord(ctx, "drift-2")
	require.ErrorIs(t, err, ErrDriftNotFound, "no second record may be created")
	all, err := s.ListDriftRecords(ctx, DriftFilter{})
	require.NoError(t, err)
	require.Len(t, all, 1)

	// A different node or path is a distinct drift.
	r3 := r2
	r3.ID = "drift-3"
	r3.NodeID = "n2"
	require.NoError(t, s.UpsertDrift(ctx, r3))
	r4 := r2
	r4.ID = "drift-4"
	r4.Path = "/opt/opsx/apps/web/current/conf/app.yaml"
	require.NoError(t, s.UpsertDrift(ctx, r4))
	all, err = s.ListDriftRecords(ctx, DriftFilter{})
	require.NoError(t, err)
	require.Len(t, all, 3)

	// Once resolved, the next detection opens a fresh record.
	require.NoError(t, s.UpdateDriftStatus(ctx, "drift-1", DriftStatusAccepted, "admin"))
	r5 := r2
	r5.ID = "drift-5"
	require.NoError(t, s.UpsertDrift(ctx, r5))
	got, err = s.GetDriftRecord(ctx, "drift-5")
	require.NoError(t, err)
	require.Equal(t, DriftStatusOpen, got.Status)
	all, err = s.ListDriftRecords(ctx, DriftFilter{DeploymentID: "dep-1", NodeID: "n1"})
	require.NoError(t, err)
	require.Len(t, all, 3, "the resolved record plus the two fresh open ones")
}

func TestDriftStatusTransitions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetDriftRecord(ctx, "missing")
	require.ErrorIs(t, err, ErrDriftNotFound)
	require.ErrorIs(t, s.UpdateDriftStatus(ctx, "missing", DriftStatusAccepted, "admin"), ErrDriftNotFound)

	// CreateDriftRecord defaults an empty status to open.
	r := DriftRecord{
		ID:            "drift-1",
		DeploymentID:  "dep-1",
		NodeID:        "n1",
		Path:          "/opt/opsx/apps/web/current/shared/env",
		ExpectedSHA:   "aaa",
		ActualSHA:     "bbb",
		ActualContent: "PORT=9090\n",
		DetectedAt:    now,
	}
	require.NoError(t, s.CreateDriftRecord(ctx, r))
	got, err := s.GetDriftRecord(ctx, "drift-1")
	require.NoError(t, err)
	r.Status = DriftStatusOpen
	require.Equal(t, r, got)
	require.True(t, got.ResolvedAt.IsZero(), "a fresh record must be unresolved")

	// Accepting stamps resolved_at/resolved_by.
	before := time.UnixMilli(time.Now().UnixMilli())
	require.NoError(t, s.UpdateDriftStatus(ctx, "drift-1", DriftStatusAccepted, "admin"))
	after := time.Now()
	got, err = s.GetDriftRecord(ctx, "drift-1")
	require.NoError(t, err)
	require.Equal(t, DriftStatusAccepted, got.Status)
	require.Equal(t, "admin", got.ResolvedBy)
	require.False(t, got.ResolvedAt.IsZero())
	require.False(t, got.ResolvedAt.Before(before), "resolved_at must be stamped at update time")
	require.False(t, got.ResolvedAt.After(after))
	require.Equal(t, "bbb", got.ActualSHA, "detection fields must be untouched")
	require.Equal(t, now, got.DetectedAt)

	// Overwriting is the other terminal transition.
	r2 := r
	r2.ID = "drift-2"
	r2.Status = DriftStatusOpen
	require.NoError(t, s.CreateDriftRecord(ctx, r2))
	require.NoError(t, s.UpdateDriftStatus(ctx, "drift-2", DriftStatusOverwritten, "system"))
	got, err = s.GetDriftRecord(ctx, "drift-2")
	require.NoError(t, err)
	require.Equal(t, DriftStatusOverwritten, got.Status)
	require.Equal(t, "system", got.ResolvedBy)
	require.False(t, got.ResolvedAt.IsZero())
}

func TestFilePatchCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	_, err := s.GetFilePatch(ctx, "dep-1", "/opt/opsx/apps/web/current/shared/env")
	require.ErrorIs(t, err, ErrNotFound)

	p := FilePatch{
		DeploymentID: "dep-1",
		Path:         "/opt/opsx/apps/web/current/shared/env",
		Content:      "PORT=9090\n",
		AcceptedBy:   "admin",
		CreatedAt:    now,
	}
	require.NoError(t, s.UpsertFilePatch(ctx, p))
	got, err := s.GetFilePatch(ctx, p.DeploymentID, p.Path)
	require.NoError(t, err)
	require.Equal(t, p, got, "all patch fields must round-trip")

	// Upserting the same (deployment, path) replaces the patch in place.
	p.Content = "PORT=7070\n"
	p.AcceptedBy = "ops"
	p.CreatedAt = now.Add(time.Second)
	require.NoError(t, s.UpsertFilePatch(ctx, p))
	got, err = s.GetFilePatch(ctx, p.DeploymentID, p.Path)
	require.NoError(t, err)
	require.Equal(t, p, got)
	patches, err := s.ListFilePatches(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, patches, 1)

	// Listing is per deployment, ordered by path.
	require.NoError(t, s.UpsertFilePatch(ctx, FilePatch{
		DeploymentID: "dep-1", Path: "/opt/opsx/apps/web/current/conf/app.yaml",
		Content: "level: debug\n", AcceptedBy: "admin", CreatedAt: now,
	}))
	require.NoError(t, s.UpsertFilePatch(ctx, FilePatch{
		DeploymentID: "dep-2", Path: "/opt/opsx/apps/api/current/shared/env",
		Content: "MODE=prod\n", AcceptedBy: "admin", CreatedAt: now,
	}))
	patches, err = s.ListFilePatches(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, patches, 2)
	require.Equal(t, "/opt/opsx/apps/web/current/conf/app.yaml", patches[0].Path, "list must be ordered by path")
	require.Equal(t, "/opt/opsx/apps/web/current/shared/env", patches[1].Path)
	patches, err = s.ListFilePatches(ctx, "missing")
	require.NoError(t, err)
	require.Empty(t, patches)

	// Deleting a patch is scoped to (deployment, path).
	require.NoError(t, s.DeleteFilePatch(ctx, "dep-1", "/opt/opsx/apps/web/current/shared/env"))
	_, err = s.GetFilePatch(ctx, "dep-1", "/opt/opsx/apps/web/current/shared/env")
	require.ErrorIs(t, err, ErrNotFound)
	patches, err = s.ListFilePatches(ctx, "dep-1")
	require.NoError(t, err)
	require.Len(t, patches, 1)
	require.ErrorIs(t, s.DeleteFilePatch(ctx, "dep-1", "/opt/opsx/apps/web/current/shared/env"), ErrNotFound)
	require.ErrorIs(t, s.DeleteFilePatch(ctx, "missing", "/x"), ErrNotFound)
}

func TestDriftListFilters(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	seed := []DriftRecord{
		{ID: "d1", DeploymentID: "dep-1", NodeID: "n1", Path: "/a", ExpectedSHA: "e1", ActualSHA: "a1", Status: DriftStatusOpen, DetectedAt: now},
		{ID: "d2", DeploymentID: "dep-1", NodeID: "n2", Path: "/a", ExpectedSHA: "e2", ActualSHA: "a2", Status: DriftStatusOpen, DetectedAt: now.Add(time.Second)},
		{ID: "d3", DeploymentID: "dep-1", NodeID: "n1", Path: "/b", ExpectedSHA: "e3", ActualSHA: "a3", Status: DriftStatusAccepted, DetectedAt: now.Add(2 * time.Second)},
		{ID: "d4", DeploymentID: "dep-2", NodeID: "n1", Path: "/a", ExpectedSHA: "e4", ActualSHA: "a4", Status: DriftStatusOverwritten, DetectedAt: now.Add(3 * time.Second)},
	}
	for _, r := range seed {
		require.NoError(t, s.CreateDriftRecord(ctx, r))
	}

	ids := func(filter DriftFilter) []string {
		t.Helper()
		list, err := s.ListDriftRecords(ctx, filter)
		require.NoError(t, err)
		out := make([]string, 0, len(list))
		for _, r := range list {
			out = append(out, r.ID)
		}
		return out
	}

	// Empty filter lists everything, newest detection first.
	require.Equal(t, []string{"d4", "d3", "d2", "d1"}, ids(DriftFilter{}))
	// Single-field filters.
	require.Equal(t, []string{"d3", "d2", "d1"}, ids(DriftFilter{DeploymentID: "dep-1"}))
	require.Equal(t, []string{"d4", "d3", "d1"}, ids(DriftFilter{NodeID: "n1"}))
	require.Equal(t, []string{"d2", "d1"}, ids(DriftFilter{Status: DriftStatusOpen}))
	// Combined filters.
	require.Equal(t, []string{"d2", "d1"}, ids(DriftFilter{DeploymentID: "dep-1", Status: DriftStatusOpen}))
	require.Equal(t, []string{"d3", "d1"}, ids(DriftFilter{DeploymentID: "dep-1", NodeID: "n1"}))
	require.Equal(t, []string{"d1"}, ids(DriftFilter{DeploymentID: "dep-1", NodeID: "n1", Status: DriftStatusOpen}))
	require.Equal(t, []string{"d4"}, ids(DriftFilter{NodeID: "n1", Status: DriftStatusOverwritten}))
	// No match yields an empty list, not an error.
	require.Empty(t, ids(DriftFilter{DeploymentID: "missing"}))
	require.Empty(t, ids(DriftFilter{DeploymentID: "dep-2", Status: DriftStatusOpen}))
}
