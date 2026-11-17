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

package keyfile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

// randomKey generates a fresh master key at runtime so tests never
// depend on a fixed key value.
func randomKey(t *testing.T) seal.Key {
	t.Helper()
	var k seal.Key
	_, err := rand.Read(k[:])
	require.NoError(t, err)
	return k
}

func TestKeyExportImportRoundTrip(t *testing.T) {
	key := randomKey(t)
	for _, passphrase := range []string{
		"correct horse battery staple",
		"",
		"托管口令🔒",
		strings.Repeat("x", 1024),
	} {
		data, err := Export(key, passphrase)
		require.NoError(t, err)
		got, err := Import(data, passphrase)
		require.NoError(t, err)
		require.Equal(t, key, got, "passphrase %q should round-trip", passphrase)
	}
}

func TestKeyExportRejectsWrongPassphrase(t *testing.T) {
	key := randomKey(t)
	data, err := Export(key, "correct-passphrase")
	require.NoError(t, err)
	for _, wrong := range []string{
		"Correct-passphrase",
		"correct-passphrase ",
		"correct-passphras",
		"",
		"totally-different",
	} {
		_, err := Import(data, wrong)
		require.ErrorIs(t, err, ErrWrongPassphrase, "passphrase %q must be rejected", wrong)
	}
}

func TestKeyExportUsesStrongKDF(t *testing.T) {
	// The constants are the real security guarantee: they must never be
	// weakened below the RFC 9106 recommended option used in P3.
	require.GreaterOrEqual(t, argon2Time, 3)
	require.GreaterOrEqual(t, argon2Memory, 64*1024)
	require.GreaterOrEqual(t, argon2Threads, 4)
	require.GreaterOrEqual(t, argon2KeyLen, 32)
	require.GreaterOrEqual(t, saltLen, 16)

	key := randomKey(t)
	start := time.Now()
	data, err := Export(key, "timing-probe")
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	// Wall time is hardware dependent: this dev machine derives the key
	// in ~40ms with the mandated parameters (same floor as P3 Task 2).
	// The floor catches gross parameter weakening (a trivial config
	// derives in a few ms); the ceiling keeps export interactive.
	require.GreaterOrEqual(t, elapsed, 20*time.Millisecond,
		"key derivation must be slow enough to resist brute force (took %v)", elapsed)
	require.LessOrEqual(t, elapsed, 500*time.Millisecond,
		"key derivation must stay fast enough for interactive use (took %v)", elapsed)
}

func TestKeyExportFormat(t *testing.T) {
	key := randomKey(t)
	data, err := Export(key, "format-probe")
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	require.Len(t, lines, 4)
	require.Equal(t, "opsx-key-backup-v1", lines[0])

	salt, err := hex.DecodeString(lines[1])
	require.NoError(t, err)
	require.Len(t, salt, saltLen)

	nonce, err := hex.DecodeString(lines[2])
	require.NoError(t, err)
	require.Len(t, nonce, nonceLen)

	ciphertext, err := base64.StdEncoding.DecodeString(lines[3])
	require.NoError(t, err)
	require.Len(t, ciphertext, len(key)+gcmTagSize)

	// Each export must use fresh random salt and nonce.
	again, err := Export(key, "format-probe")
	require.NoError(t, err)
	require.NotEqual(t, string(data), string(again))
}

func TestKeyImportRejectsMalformedData(t *testing.T) {
	key := randomKey(t)
	valid, err := Export(key, "passphrase")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(valid), "\n"), "\n")

	cases := map[string]string{
		"empty":                 "",
		"wrong header":          "opsx-key-backup-v2\n" + strings.Join(lines[1:], "\n"),
		"too few lines":         lines[0] + "\n" + lines[1],
		"too many lines":        string(valid) + "extra\n",
		"bad salt hex":          lines[0] + "\nzz\n" + lines[2] + "\n" + lines[3],
		"short salt":            lines[0] + "\n" + hex.EncodeToString(make([]byte, 8)) + "\n" + lines[2] + "\n" + lines[3],
		"bad nonce hex":         lines[0] + "\n" + lines[1] + "\nzz\n" + lines[3],
		"short nonce":           lines[0] + "\n" + lines[1] + "\n" + hex.EncodeToString(make([]byte, 8)) + "\n" + lines[3],
		"bad ciphertext base64": lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\n!!!",
		"truncated ciphertext":  lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\n" + base64.StdEncoding.EncodeToString(make([]byte, 8)),
	}
	for name, data := range cases {
		_, err := Import([]byte(data), "passphrase")
		require.Error(t, err, "case %q must fail", name)
		require.NotErrorIs(t, err, ErrWrongPassphrase, "case %q must be a format error, not a passphrase error", name)
	}
}

func TestKeyImportRejectsTamperedCiphertext(t *testing.T) {
	key := randomKey(t)
	data, err := Export(key, "passphrase")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")

	ciphertext, err := base64.StdEncoding.DecodeString(lines[3])
	require.NoError(t, err)
	ciphertext[0] ^= 0xFF
	tampered := lines[0] + "\n" + lines[1] + "\n" + lines[2] + "\n" + base64.StdEncoding.EncodeToString(ciphertext) + "\n"

	_, err = Import([]byte(tampered), "passphrase")
	require.ErrorIs(t, err, ErrWrongPassphrase)
}
