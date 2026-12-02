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

func TestStoreSubmissionsCRUD(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)

	sub := StoreSubmission{
		ID:           "sub-1",
		PackageID:    "order-api-1.0.0-1",
		Name:         "order-api",
		Version:      "1.0.0",
		Title:        "订单服务",
		Category:     "app",
		Description:  "核心订单 API",
		Readme:       "# order-api",
		ReleaseNotes: "首次上架",
		Manifest:     []byte("metadata:\n  name: order-api\n"),
		Lock:         []byte("artifacts: {}\n"),
		Templates:    []byte(`{"templates/docker-compose.yml.tmpl":"services:{}"}`),
		Status:       SubmissionStatusPending,
		LintReport:   `[]`,
		SubmittedBy:  "token:team-ci",
		Source:       "mcp",
		CreatedAt:    now,
	}
	require.NoError(t, st.PutStoreSubmission(ctx, sub))

	got, err := st.GetStoreSubmission(ctx, "sub-1")
	require.NoError(t, err)
	require.Equal(t, SubmissionStatusPending, got.Status)
	require.Equal(t, "mcp", got.Source)

	pending, err := st.ListStoreSubmissions(ctx, SubmissionStatusPending)
	require.NoError(t, err)
	require.Len(t, pending, 1)

	reviewedAt := now.Add(time.Minute)
	require.NoError(t, st.UpdateStoreSubmissionReview(ctx, "sub-1", SubmissionStatusApproved, "admin", "LGTM", reviewedAt))

	got2, err := st.GetStoreSubmission(ctx, "sub-1")
	require.NoError(t, err)
	require.Equal(t, SubmissionStatusApproved, got2.Status)
	require.Equal(t, "admin", got2.ReviewedBy)
	require.Equal(t, "LGTM", got2.ReviewComment)
	require.Equal(t, reviewedAt, got2.ReviewedAt)
}
