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

package pkgsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyIDFormat(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	id := KeyID(pub)
	require.Len(t, id, 16, "key id must be 8 bytes hex-encoded")
	require.Regexp(t, `^[0-9a-f]{16}$`, id)

	sum := sha256.Sum256(pub)
	require.Equal(t, hex.EncodeToString(sum[:8]), id)
	require.Equal(t, id, KeyID(pub), "key id must be deterministic")

	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NotEqual(t, id, KeyID(pub2), "different keys must have different ids")
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	archive := []byte("fake .opsx archive bytes: package.yaml + artifacts.lock + templates/")

	sigFile, err := Sign(archive, priv)
	require.NoError(t, err)

	// The signature file must be JSON {"v":1,"key_id":...,"sig":base64}.
	var f struct {
		V     int    `json:"v"`
		KeyID string `json:"key_id"`
		Sig   string `json:"sig"`
	}
	require.NoError(t, json.Unmarshal(sigFile, &f))
	require.Equal(t, 1, f.V)
	require.Equal(t, KeyID(pub), f.KeyID)
	raw, err := base64.StdEncoding.DecodeString(f.Sig)
	require.NoError(t, err)
	require.Len(t, raw, ed25519.SignatureSize)

	// The signature must cover sha256(archive), not the raw bytes.
	sum := sha256.Sum256(archive)
	require.True(t, ed25519.Verify(pub, sum[:], raw))

	require.NoError(t, Verify(archive, sigFile, pub))
}

func TestVerifyRejectsTamperedArchive(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	archive := []byte("original archive content")

	sigFile, err := Sign(archive, priv)
	require.NoError(t, err)

	tampered := append([]byte(nil), archive...)
	tampered[0] ^= 0xff
	require.ErrorIs(t, Verify(tampered, sigFile, pub), ErrBadSignature)
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	archive := []byte("archive content")

	sigFile, err := Sign(archive, priv)
	require.NoError(t, err)

	require.ErrorIs(t, Verify(archive, sigFile, otherPub), ErrKeyMismatch)
}

func TestVerifyRejectsMalformedSignatureFile(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	archive := []byte("archive content")
	good, err := Sign(archive, priv)
	require.NoError(t, err)

	// Not JSON at all.
	require.ErrorIs(t, Verify(archive, []byte("not json"), pub), ErrBadSignature)

	// Unsupported version.
	require.ErrorIs(t, Verify(archive, []byte(`{"v":2,"key_id":"`+KeyID(pub)+`","sig":""}`), pub), ErrBadSignature)

	// Invalid base64 in sig.
	require.ErrorIs(t, Verify(archive, []byte(`{"v":1,"key_id":"`+KeyID(pub)+`","sig":"!!!"}`), pub), ErrBadSignature)

	// Correct key_id but a forged signature must fail verification, not
	// key matching.
	forged, err := json.Marshal(signatureFile{
		V:     1,
		KeyID: KeyID(pub),
		Sig:   base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})
	require.NoError(t, err)
	require.ErrorIs(t, Verify(archive, forged, pub), ErrBadSignature)

	// Sanity: the unmodified file still verifies.
	require.NoError(t, Verify(archive, good, pub))
}

func TestSignRejectsInvalidPrivateKey(t *testing.T) {
	_, err := Sign([]byte("archive"), ed25519.PrivateKey([]byte{1, 2, 3}))
	require.Error(t, err)
}
