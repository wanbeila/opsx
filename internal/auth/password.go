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
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id cost parameters and output sizes used for password hashing.
// The values follow the RFC 9106 recommended option of time=3,
// memory=64 MiB and threads=4, producing a 32-byte key from a 16-byte
// random salt.
const (
	Argon2Time    = 3
	Argon2Memory  = 64 * 1024 // KiB (64 MiB)
	Argon2Threads = 4
	Argon2KeyLen  = 32
	SaltLen       = 16
)

// ErrInvalidHash is returned when a password hash is malformed or carries
// invalid Argon2id parameters.
var ErrInvalidHash = errors.New("auth: invalid password hash")

// hashFormat is the encoded hash layout
// "argon2id$v=19$time=3,m=65536,t=3,p=4$<salt>$<hash>", where salt and
// hash are unpadded standard base64.
const hashFormat = "argon2id$v=19$time=%d,m=%d,t=%d,p=%d$%s$%s"

// HashPassword hashes password with Argon2id using a fresh random salt
// and returns the encoded hash in the form
// "argon2id$v=19$time=3,m=65536,t=3,p=4$<salt>$<hash>".
func HashPassword(password string) ([]byte, error) {
	salt := make([]byte, SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("auth: generate salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, Argon2Time, Argon2Memory, Argon2Threads, Argon2KeyLen)
	encoded := fmt.Sprintf(hashFormat,
		Argon2Time, Argon2Memory, Argon2Time, Argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	return []byte(encoded), nil
}

// ComparePassword reports whether password matches the encoded Argon2id
// hash. It parses the cost parameters and salt from hash, recomputes the
// key with those parameters and compares in constant time. A wrong
// password yields (false, nil); a malformed hash yields
// (false, ErrInvalidHash).
func ComparePassword(password string, hash []byte) (bool, error) {
	parts := strings.Split(string(hash), "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return false, ErrInvalidHash
	}
	t, m, p, err := parseHashParams(parts[2])
	if err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false, ErrInvalidHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(want) == 0 {
		return false, ErrInvalidHash
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parseHashParams parses the "time=3,m=65536,t=3,p=4" parameter section.
// It requires exactly the keys time, m, t and p with time equal to t, and
// validates the ranges so argon2.IDKey cannot panic on a malformed hash.
func parseHashParams(s string) (uint32, uint32, uint8, error) {
	vals := make(map[string]uint32, 4)
	for _, kv := range strings.Split(s, ",") {
		name, raw, ok := strings.Cut(kv, "=")
		if !ok {
			return 0, 0, 0, ErrInvalidHash
		}
		if _, dup := vals[name]; dup {
			return 0, 0, 0, ErrInvalidHash
		}
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0, 0, 0, ErrInvalidHash
		}
		vals[name] = uint32(n)
	}
	t, okT := vals["t"]
	m, okM := vals["m"]
	p, okP := vals["p"]
	time, okTime := vals["time"]
	if len(vals) != 4 || !okT || !okM || !okP || !okTime || time != t {
		return 0, 0, 0, ErrInvalidHash
	}
	if t == 0 || p == 0 || p > math.MaxUint8 || m < 8*p {
		return 0, 0, 0, ErrInvalidHash
	}
	return t, m, uint8(p), nil
}
