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

package auth

import (
	"bytes"
	"encoding/base32"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

func TestRFC6238SHA1(t *testing.T) {
	secret := []byte("12345678901234567890")
	step := time.Date(1970, 1, 1, 0, 0, 59, 0, time.UTC).Unix() / 30
	require.Equal(t, int64(1), step)
	require.Equal(t, "94287082", Code(secret, step, 8))
	require.Equal(t, "287082", Code(secret, step, 6))
}

func TestVerifyAcceptsSkew(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0).UTC()
	current := now.Unix() / 30
	require.Equal(t, int64(37037036), current)

	step, ok := Verify(secret, "081804", now, 0)
	require.True(t, ok)
	require.Equal(t, current, step)

	step, ok = Verify(secret, "731029", now, 0)
	require.True(t, ok)
	require.Equal(t, current-1, step)

	step, ok = Verify(secret, "050471", now, 0)
	require.True(t, ok)
	require.Equal(t, current+1, step)
}

func TestVerifyRejectsOldStep(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0).UTC()
	_, ok := Verify(secret, "150727", now, 0)
	require.False(t, ok)
}

func TestVerifyRejectsReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111109, 0).UTC()
	step, ok := Verify(secret, "081804", now, 0)
	require.True(t, ok)
	_, ok = Verify(secret, "081804", now, step)
	require.False(t, ok)
}

func TestKeyURI(t *testing.T) {
	require.Equal(t,
		"otpauth://totp/opsx:admin?secret=SECRET&issuer=opsx&algorithm=SHA1&digits=6&period=30",
		KeyURI("admin", "SECRET"))
	require.Contains(t, KeyURI("a/b", "SECRET"), "opsx:a%2Fb")
}

func TestGenerateSecret(t *testing.T) {
	raw, encoded, err := GenerateSecret()
	require.NoError(t, err)
	require.Len(t, raw, 20)
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	require.NoError(t, err)
	require.Equal(t, raw, decoded)
}

func TestSealSecretBindsUser(t *testing.T) {
	var key seal.Key
	for i := range key {
		key[i] = byte(i + 1)
	}
	raw := []byte("0123456789abcdefghij")
	require.Len(t, raw, 20)

	blob, err := SealSecret(key, "admin", raw, true)
	require.NoError(t, err)
	require.False(t, bytes.Contains(blob, raw))

	opened, err := OpenSecret(key, "admin", blob, true)
	require.NoError(t, err)
	require.Equal(t, raw, opened)

	_, err = OpenSecret(key, "other", blob, true)
	require.Error(t, err)
	_, err = OpenSecret(key, "admin", blob, false)
	require.Error(t, err)
}
