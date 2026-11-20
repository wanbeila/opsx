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

func TestTotpRecordRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, s.CreateUser(ctx, User{
		Username:     "admin",
		PasswordHash: []byte("hash"),
		Role:         "admin",
		CreatedAt:    time.UnixMilli(1_700_000_000_000),
	}))

	pending := []byte("pending-blob")
	require.NoError(t, s.SetTotpPending(ctx, "admin", pending))
	got, err := s.GetTotp(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, pending, got.Pending)
	require.NotNil(t, got.Secret)
	require.Empty(t, got.Secret)
	require.False(t, got.Enabled)
	require.Equal(t, int64(0), got.LastStep)

	secret := []byte("secret-blob")
	require.NoError(t, s.ConfirmTotp(ctx, "admin", secret, 42))
	got, err = s.GetTotp(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, secret, got.Secret)
	require.NotNil(t, got.Pending)
	require.Empty(t, got.Pending)
	require.True(t, got.Enabled)
	require.Equal(t, int64(42), got.LastStep)

	advanced, err := s.AdvanceTotpStep(ctx, "admin", 42)
	require.NoError(t, err)
	require.False(t, advanced)
	advanced, err = s.AdvanceTotpStep(ctx, "admin", 99)
	require.NoError(t, err)
	require.True(t, advanced)
	advanced, err = s.AdvanceTotpStep(ctx, "admin", 99)
	require.NoError(t, err)
	require.False(t, advanced)
	require.NoError(t, s.SetTotpLastStep(ctx, "admin", 99))
	got, err = s.GetTotp(ctx, "admin")
	require.NoError(t, err)
	require.Equal(t, int64(99), got.LastStep)

	require.NoError(t, s.ClearTotp(ctx, "admin"))
	got, err = s.GetTotp(ctx, "admin")
	require.NoError(t, err)
	require.NotNil(t, got.Pending)
	require.Empty(t, got.Pending)
	require.NotNil(t, got.Secret)
	require.Empty(t, got.Secret)
	require.False(t, got.Enabled)
	require.Equal(t, int64(0), got.LastStep)
}

func TestLoginChallengeIsSingleUse(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Minute)
	require.NoError(t, s.CreateLoginChallenge(ctx, "abc", "admin", expires))

	username, err := s.ConsumeLoginChallenge(ctx, "abc", time.Now())
	require.NoError(t, err)
	require.Equal(t, "admin", username)

	_, err = s.ConsumeLoginChallenge(ctx, "abc", time.Now())
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.CreateLoginChallenge(ctx, "old", "admin", time.Now().Add(-time.Minute)))
	_, err = s.ConsumeLoginChallenge(ctx, "old", time.Now())
	require.ErrorIs(t, err, ErrNotFound)
}
