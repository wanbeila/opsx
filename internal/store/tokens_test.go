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

// testJoinToken builds a join token record with the given id and creation
// time.
func testJoinToken(id string, createdAt time.Time) JoinToken {
	return JoinToken{
		ID:         id,
		SecretHash: []byte("hash-" + id),
		Group:      "default",
		ExpiresAt:  createdAt.Add(time.Hour),
		CreatedAt:  createdAt,
	}
}

func TestListJoinTokensNewestFirst(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	tokens, err := s.ListJoinTokens(ctx)
	require.NoError(t, err)
	require.Empty(t, tokens)

	base := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, s.CreateJoinToken(ctx, testJoinToken("old", base)))
	require.NoError(t, s.CreateJoinToken(ctx, testJoinToken("new", base.Add(time.Second))))
	usedAt := base.Add(30 * time.Second)
	used := testJoinToken("used", base.Add(2*time.Second))
	used.UsedAt = &usedAt
	used.UsedBy = "node-1"
	require.NoError(t, s.CreateJoinToken(ctx, used))

	tokens, err = s.ListJoinTokens(ctx)
	require.NoError(t, err)
	require.Len(t, tokens, 3)
	require.Equal(t, "used", tokens[0].ID)
	require.Equal(t, "new", tokens[1].ID)
	require.Equal(t, "old", tokens[2].ID)
	require.NotNil(t, tokens[0].UsedAt)
	require.Equal(t, "node-1", tokens[0].UsedBy)
	require.Nil(t, tokens[1].UsedAt)
}

func TestDeleteJoinToken(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	base := time.UnixMilli(1_700_000_000_000)

	// Unused tokens are removed.
	require.NoError(t, s.CreateJoinToken(ctx, testJoinToken("unused", base)))
	require.NoError(t, s.DeleteJoinToken(ctx, "unused"))
	_, err := s.GetJoinToken(ctx, "unused")
	require.ErrorIs(t, err, ErrNotFound)

	// Consumed tokens are kept as enrollment history.
	usedAt := base.Add(time.Minute)
	used := testJoinToken("used", base)
	used.UsedAt = &usedAt
	used.UsedBy = "node-1"
	require.NoError(t, s.CreateJoinToken(ctx, used))
	err = s.DeleteJoinToken(ctx, "used")
	require.ErrorIs(t, err, ErrTokenUsed)
	got, err := s.GetJoinToken(ctx, "used")
	require.NoError(t, err)
	require.Equal(t, "node-1", got.UsedBy)

	// Unknown ids report ErrNotFound.
	err = s.DeleteJoinToken(ctx, "no-such-token")
	require.ErrorIs(t, err, ErrNotFound)
}
