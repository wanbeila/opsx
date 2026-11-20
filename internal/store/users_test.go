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

	"github.com/suaniao-tech/opsx/internal/authz"
)

func TestUserScopeRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, s.CreateUser(ctx, User{
		Username:     "reader",
		PasswordHash: []byte("hash"),
		Role:         "readonly",
		CreatedAt:    time.UnixMilli(1_700_000_000_000),
		Scope:        authz.Scope{Groups: []string{"edge"}},
	}))

	got, err := s.GetUser(ctx, "reader")
	require.NoError(t, err)
	require.Equal(t, "readonly", got.Role)
	require.Equal(t, []string{"edge"}, got.Scope.Groups)
	require.NotNil(t, got.Scope.Deployments)
	require.Empty(t, got.Scope.Deployments)
	require.NotNil(t, got.Scope.Envs)
	require.Empty(t, got.Scope.Envs)
}

func TestUserCreateGetRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	created := time.UnixMilli(1_700_000_000_000)
	u := User{
		Username:     "admin",
		PasswordHash: []byte("argon2id$v=19$encoded-hash"),
		Role:         "admin",
		CreatedAt:    created,
	}
	require.NoError(t, s.CreateUser(ctx, u))

	got, err := s.GetUser(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, u.Username, got.Username)
	require.Equal(t, u.PasswordHash, got.PasswordHash)
	require.Equal(t, u.Role, got.Role)
	require.Equal(t, created, got.CreatedAt)
	require.Nil(t, got.LastLoginAt, "last_login_at must be NULL until first login")

	// Duplicate usernames are rejected.
	require.Error(t, s.CreateUser(ctx, u))

	// Unknown users yield ErrNotFound.
	_, err = s.GetUser(ctx, "ghost")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestUpdateUserLastLogin(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, s.CreateUser(ctx, User{
		Username:     "admin",
		PasswordHash: []byte("hash"),
		Role:         "admin",
		CreatedAt:    time.UnixMilli(1_700_000_000_000),
	}))

	at := time.UnixMilli(1_700_000_060_000)
	require.NoError(t, s.UpdateUserLastLogin(ctx, "admin", at))
	got, err := s.GetUser(ctx, "admin")
	require.NoError(t, err)
	require.NotNil(t, got.LastLoginAt)
	require.Equal(t, at, *got.LastLoginAt)

	require.ErrorIs(t, s.UpdateUserLastLogin(ctx, "ghost", at), ErrNotFound)
}

func TestLoginFailureTracking(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// No counter yet.
	count, last, err := s.GetLoginFailures(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, 0, count)
	require.True(t, last.IsZero())

	// Failures accumulate and stamp the attempt time.
	before := time.Now().Add(-time.Second)
	for i := 1; i <= 3; i++ {
		require.NoError(t, s.RecordLoginFailure(ctx, "admin"))
		count, last, err = s.GetLoginFailures(ctx, "admin")
		require.NoError(t, err)
		require.Equal(t, i, count)
		require.False(t, last.Before(before), "last attempt must be recent")
		require.False(t, last.After(time.Now().Add(time.Second)))
	}

	// Counters are per username.
	count, _, err = s.GetLoginFailures(ctx, "other")
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// Clearing resets the streak; clearing again is not an error.
	require.NoError(t, s.ClearLoginFailures(ctx, "admin"))
	count, last, err = s.GetLoginFailures(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, 0, count)
	require.True(t, last.IsZero())
	require.NoError(t, s.ClearLoginFailures(ctx, "admin"))

	// Counting starts over after a clear.
	require.NoError(t, s.RecordLoginFailure(ctx, "admin"))
	count, _, err = s.GetLoginFailures(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
