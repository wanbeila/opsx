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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

func TestKeyPairPEMAndSealRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	require.NoError(t, err)
	require.Len(t, pub, ed25519.PublicKeySize)
	require.Len(t, priv, ed25519.PrivateKeySize)
	require.Equal(t, pub, priv.Public().(ed25519.PublicKey))

	pubPEM, err := EncodePublicPEM(pub)
	require.NoError(t, err)
	pubBlock, _ := pem.Decode(pubPEM)
	require.NotNil(t, pubBlock)
	require.Equal(t, "PUBLIC KEY", pubBlock.Type)
	parsedPub, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	require.NoError(t, err)
	require.Equal(t, pub, parsedPub.(ed25519.PublicKey))

	privPEM, err := EncodePrivatePEM(priv)
	require.NoError(t, err)
	privBlock, _ := pem.Decode(privPEM)
	require.NotNil(t, privBlock)
	require.Equal(t, "PRIVATE KEY", privBlock.Type)
	parsed, err := ParsePrivatePEM(privPEM)
	require.NoError(t, err)
	require.Equal(t, priv, parsed)

	var master seal.Key
	_, err = rand.Read(master[:])
	require.NoError(t, err)
	keyID := KeyID(pub)
	sealed, err := SealPrivateKey(master, keyID, parsed)
	require.NoError(t, err)
	opened, err := OpenPrivateKey(master, keyID, sealed)
	require.NoError(t, err)
	require.Equal(t, priv, opened)

	_, err = OpenPrivateKey(master, keyID+"-other", sealed)
	require.ErrorIs(t, err, seal.ErrDecrypt)

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	require.NoError(t, err)
	wrongType := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	_, err = ParsePrivatePEM(wrongType)
	require.Error(t, err)
}
