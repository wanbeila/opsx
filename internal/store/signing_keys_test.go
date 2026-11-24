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
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSigningKeysCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	requireTable(t, s, "signing_keys")
	cols := tableColumns(t, s, "signing_keys")
	for _, name := range []string{"key_id", "name", "pubkey", "privkey_sealed", "created_at"} {
		require.Contains(t, cols, name, "signing_keys must have column %s", name)
	}
	require.Equal(t, 1, cols["key_id"].pk, "key_id must be the primary key")
	require.Equal(t, "BLOB", cols["pubkey"].typ)
	require.Equal(t, "BLOB", cols["privkey_sealed"].typ)
	require.Equal(t, "INTEGER", cols["created_at"].typ, "created_at must store Unix milliseconds")
	for _, name := range []string{"name", "pubkey", "privkey_sealed", "created_at"} {
		require.True(t, cols[name].notNull, "signing_keys.%s must be NOT NULL", name)
	}

	_, err := s.GetSigningKey(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	pubZ, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubM, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	zeta := SigningKey{
		KeyID:         "key-z",
		Name:          "zeta",
		PubKey:        pubZ,
		PrivKeySealed: []byte("sealed-z"),
		CreatedAt:     now,
	}
	alphaM := SigningKey{
		KeyID:         "key-m",
		Name:          "alpha",
		PubKey:        pubM,
		PrivKeySealed: []byte("sealed-m"),
		CreatedAt:     now.Add(time.Millisecond),
	}
	alphaA := SigningKey{
		KeyID:         "key-a",
		Name:          "alpha",
		PubKey:        pubA,
		PrivKeySealed: []byte("sealed-a"),
		CreatedAt:     now.Add(2 * time.Millisecond),
	}

	require.NoError(t, s.PutSigningKey(ctx, zeta))
	got, err := s.GetSigningKey(ctx, zeta.KeyID)
	require.NoError(t, err)
	require.Equal(t, zeta, got, "all signing key fields must round-trip")

	// A duplicate key_id is a conflict; the original row must stay.
	dup := zeta
	dup.Name = "zeta-again"
	dup.PrivKeySealed = []byte("other")
	require.Error(t, s.PutSigningKey(ctx, dup))
	got, err = s.GetSigningKey(ctx, zeta.KeyID)
	require.NoError(t, err)
	require.Equal(t, zeta, got, "a conflicting put must not replace the stored key")

	require.NoError(t, s.PutSigningKey(ctx, alphaM))
	require.NoError(t, s.PutSigningKey(ctx, alphaA))

	keys, err := s.ListSigningKeys(ctx)
	require.NoError(t, err)
	require.Equal(t, []SigningKey{alphaA, alphaM, zeta}, keys, "list must be ordered by name, key_id")

	require.NoError(t, s.DeleteSigningKey(ctx, alphaA.KeyID))
	_, err = s.GetSigningKey(ctx, alphaA.KeyID)
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, s.DeleteSigningKey(ctx, alphaA.KeyID), ErrNotFound)
	require.ErrorIs(t, s.DeleteSigningKey(ctx, "missing"), ErrNotFound)

	keys, err = s.ListSigningKeys(ctx)
	require.NoError(t, err)
	require.Equal(t, []SigningKey{alphaM, zeta}, keys)
}
