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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
)

// GenerateSecret returns a 20-byte TOTP secret and its unpadded Base32 form.
func GenerateSecret() (raw []byte, base32Secret string, err error) {
	raw = make([]byte, 20)
	if _, err = rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("auth: generate totp secret: %w", err)
	}
	base32Secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return raw, base32Secret, nil
}

// KeyURI is the otpauth URI a verifier scans or types in.
func KeyURI(username, base32Secret string) string {
	return "otpauth://totp/opsx:" + url.PathEscape(username) +
		"?secret=" + base32Secret +
		"&issuer=opsx&algorithm=SHA1&digits=6&period=30"
}

// Code is the RFC 6238 HMAC-SHA1 one-time code for step. digits is 6 or 8;
// any other width returns an empty string.
func Code(raw []byte, step int64, digits int) string {
	if digits != 6 && digits != 8 {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, raw)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// Verify accepts the 6-digit code for the current 30-second step or one
// step either side, provided that step is newer than lastStep. lastStep 0
// means no code has been accepted yet. The returned step is the one that
// matched.
func Verify(raw []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / 30
	for _, delta := range []int64{0, -1, 1} {
		step := current + delta
		if step <= lastStep {
			continue
		}
		want := Code(raw, step, 6)
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func totpAAD(username string, pending bool) []byte {
	if pending {
		return []byte("totp-pending:" + username)
	}
	return []byte("totp-secret:" + username)
}

// SealSecret encrypts a TOTP secret under the master key. pending selects
// the enrollment AAD so a pending blob cannot be opened as a live secret.
func SealSecret(key seal.Key, username string, raw []byte, pending bool) ([]byte, error) {
	return seal.Seal(key, raw, totpAAD(username, pending))
}

// OpenSecret decrypts a TOTP secret sealed for username.
func OpenSecret(key seal.Key, username string, blob []byte, pending bool) ([]byte, error) {
	return seal.Open(key, blob, totpAAD(username, pending))
}
