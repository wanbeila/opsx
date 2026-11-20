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

	"github.com/suaniao-tech/opsx/internal/approval"
)

func TestApprovalRoundTrip(t *testing.T) {
	payload, err := approval.BindPayload("package", "pkg-1", []byte(`{"a":1}`))
	require.NoError(t, err)
	require.Contains(t, payload, "package:pkg-1|sha256:")
	require.NotContains(t, payload, `{"a":1}`)

	ctx := context.Background()
	st := openTestStore(t)
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, st.CreateApproval(ctx, "a1", "deployment.delete", "/api/v1/deployments/dep-1", "admin", now))
	got, err := st.GetApproval(ctx, "a1")
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now.Add(30*time.Minute), got.ExpiresAt)
	require.Equal(t, "admin", got.Requester)
	require.Empty(t, got.Approver)

	open, err := st.FindOpenApproval(ctx, "admin", "deployment.delete", "/api/v1/deployments/dep-1", now)
	require.NoError(t, err)
	require.Equal(t, "a1", open.ID)

	listed, err := st.ListApprovals(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1)

	_, err = st.GetApproval(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, st.ApproveApproval(ctx, "a1", "release", now))
	got, err = st.GetApproval(ctx, "a1")
	require.NoError(t, err)
	require.Equal(t, "approved", got.Status)
	require.Equal(t, "release", got.Approver)
	open, err = st.FindOpenApproval(ctx, "admin", "deployment.delete", "/api/v1/deployments/dep-1", now)
	require.NoError(t, err)
	require.Equal(t, "a1", open.ID)

	require.NoError(t, st.ConsumeApproval(ctx, "a1", "admin", "deployment.delete", "/api/v1/deployments/dep-1", now))
	err = st.ConsumeApproval(ctx, "a1", "admin", "deployment.delete", "/api/v1/deployments/dep-1", now)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.FindOpenApproval(ctx, "admin", "deployment.delete", "/api/v1/deployments/dep-1", now)
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, st.CreateApproval(ctx, "expired", "deployment.delete", "path", "admin", now))
	err = st.ApproveApproval(ctx, "expired", "release", now.Add(31*time.Minute))
	require.ErrorIs(t, err, ErrNotFound)
	got, err = st.GetApproval(ctx, "expired")
	require.NoError(t, err)
	require.Equal(t, "pending", got.Status)

	require.NoError(t, st.CreateApproval(ctx, "rejected", "deployment.delete", "other", "admin", now))
	require.NoError(t, st.RejectApproval(ctx, "rejected", now))
	err = st.ApproveApproval(ctx, "rejected", "release", now)
	require.ErrorIs(t, err, ErrNotFound)
	got, err = st.GetApproval(ctx, "rejected")
	require.NoError(t, err)
	require.Equal(t, "rejected", got.Status)
	require.Equal(t, "approval_operations", ApprovalOperationsSetting)
}
