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

package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// DefaultTokenTTL is the default validity period of a join token.
const DefaultTokenTTL = time.Hour

// ErrInvalidToken is returned when a join token is malformed, unknown,
// expired, already used or carries a wrong secret. The reason is
// deliberately not distinguished so callers cannot probe token state.
var ErrInvalidToken = errors.New("invalid join token")

const (
	tokenIDBytes     = 8
	tokenSecretBytes = 32
)

// CreateToken creates a one-time join token bound to group and returns it
// in "<id>.<secret>" form: id is 8 random bytes in hex, secret is 32 random
// bytes in unpadded base64url. Only sha256(secret) is stored. A zero ttl
// uses DefaultTokenTTL. The service CA may be nil when only creating tokens.
func (s *Service) CreateToken(ctx context.Context, group string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	var idRaw [tokenIDBytes]byte
	if _, err := rand.Read(idRaw[:]); err != nil {
		return "", fmt.Errorf("enroll: generate token id: %w", err)
	}
	var secretRaw [tokenSecretBytes]byte
	if _, err := rand.Read(secretRaw[:]); err != nil {
		return "", fmt.Errorf("enroll: generate token secret: %w", err)
	}
	id := hex.EncodeToString(idRaw[:])
	secret := base64.RawURLEncoding.EncodeToString(secretRaw[:])
	now := s.now()
	if err := s.Store.CreateJoinToken(ctx, store.JoinToken{
		ID:         id,
		SecretHash: hashSecret(secret),
		Group:      group,
		ExpiresAt:  now.Add(ttl),
		CreatedAt:  now,
	}); err != nil {
		return "", err
	}
	return id + "." + secret, nil
}

// parseToken splits and validates a "<id>.<secret>" token, returning the id
// and sha256(secret). Any format violation yields ErrInvalidToken.
func parseToken(token string) (string, []byte, error) {
	id, secret, ok := strings.Cut(token, ".")
	if !ok {
		return "", nil, ErrInvalidToken
	}
	if len(id) != tokenIDBytes*2 || len(secret) != base64.RawURLEncoding.EncodedLen(tokenSecretBytes) {
		return "", nil, ErrInvalidToken
	}
	if _, err := hex.DecodeString(id); err != nil {
		return "", nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != tokenSecretBytes {
		return "", nil, ErrInvalidToken
	}
	return id, hashSecret(secret), nil
}

// hashSecret returns sha256 of the secret string.
func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}
