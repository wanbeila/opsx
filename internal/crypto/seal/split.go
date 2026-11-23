// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package seal

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

const (
	shareVersion = 1
	shareHeader  = 3 // version, threshold, x
	maxShares    = 255
)

var (
	errBadThreshold = errors.New("门限至少为 2 且不能大于份数")
	errNeedShares   = errors.New("主密钥分片不足")
	errBadShare     = errors.New("主密钥分片无效")
)

// Split divides key into shares parts so any threshold of them
// reconstructs it. Fewer parts must not.
//
// Each share is version || threshold || x || y, with x in 1..shares.
// The hidden value is key || SHA-256(key). Combine returns a nil slice
// when the digest does not match, so a damaged share cannot become a key.
// Arithmetic is Shamir over GF(2^8). The leading coefficient is nonzero,
// so a single share is not the key.
func Split(key []byte, threshold, shares int) ([][]byte, error) {
	if threshold < 2 || threshold > shares {
		return nil, errBadThreshold
	}
	if shares > maxShares {
		return nil, fmt.Errorf("主密钥分片最多 %d 份", maxShares)
	}

	sum := sha256.Sum256(key)
	payload := make([]byte, len(key)+len(sum))
	copy(payload, key)
	copy(payload[len(key):], sum[:])

	parts := make([][]byte, shares)
	for i := range parts {
		parts[i] = make([]byte, shareHeader+len(payload))
		parts[i][0] = shareVersion
		parts[i][1] = byte(threshold)
		parts[i][2] = byte(i + 1)
	}

	coeff := make([]byte, threshold)
	for i := range payload {
		coeff[0] = payload[i]
		if err := readLeading(coeff[1:]); err != nil {
			return nil, err
		}
		for s := range parts {
			parts[s][shareHeader+i] = evalPoly(coeff, parts[s][2])
		}
	}
	return parts, nil
}

// Combine reconstructs the key from parts. It returns a nil slice and
// 主密钥分片不足 when fewer than the stored threshold are present.
func Combine(parts [][]byte) ([]byte, error) {
	if len(parts) == 0 {
		return nil, errNeedShares
	}
	first := parts[0]
	if len(first) < shareHeader || first[0] != shareVersion {
		return nil, errBadShare
	}
	threshold := int(first[1])
	if threshold < 2 {
		return nil, errBadThreshold
	}
	secretLen := len(first) - shareHeader

	usable := make([][]byte, 0, len(parts))
	seen := make(map[byte]struct{}, len(parts))
	for _, p := range parts {
		if len(p) != len(first) || p[0] != shareVersion || int(p[1]) != threshold || p[2] == 0 {
			return nil, errBadShare
		}
		if _, ok := seen[p[2]]; ok {
			continue
		}
		seen[p[2]] = struct{}{}
		usable = append(usable, p)
	}
	if len(usable) < threshold {
		return nil, errNeedShares
	}
	use := usable[:threshold]

	secret := make([]byte, secretLen)
	for i := 0; i < secretLen; i++ {
		var acc byte
		for j, p := range use {
			num := byte(1)
			den := byte(1)
			xj := p[2]
			for k, q := range use {
				if k == j {
					continue
				}
				xk := q[2]
				num = gfMul(num, xk)
				den = gfMul(den, xj^xk)
			}
			if den == 0 {
				return nil, errBadShare
			}
			acc ^= gfMul(p[shareHeader+i], gfMul(num, gfInv(den)))
		}
		secret[i] = acc
	}
	if len(secret) < sha256.Size {
		return nil, errBadShare
	}
	keyLen := len(secret) - sha256.Size
	sum := sha256.Sum256(secret[:keyLen])
	if subtle.ConstantTimeCompare(secret[keyLen:], sum[:]) != 1 {
		return nil, errBadShare
	}
	key := make([]byte, keyLen)
	copy(key, secret[:keyLen])
	return key, nil
}

// readLeading fills coeff, redrawing until the leading byte is nonzero.
func readLeading(coeff []byte) error {
	if len(coeff) == 0 {
		return nil
	}
	if _, err := io.ReadFull(rand.Reader, coeff); err != nil {
		return fmt.Errorf("seal: split key: %w", err)
	}
	for coeff[len(coeff)-1] == 0 {
		if _, err := io.ReadFull(rand.Reader, coeff[len(coeff)-1:]); err != nil {
			return fmt.Errorf("seal: split key: %w", err)
		}
	}
	return nil
}

func evalPoly(coeff []byte, x byte) byte {
	var y byte
	for i := len(coeff) - 1; i >= 0; i-- {
		y = gfMul(y, x) ^ coeff[i]
	}
	return y
}

// gfMul multiplies in GF(2^8) with the AES polynomial 0x11b.
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 == 1 {
			p ^= a
		}
		carry := a & 0x80
		a <<= 1
		if carry != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

// gfInv returns the multiplicative inverse via a^254.
func gfInv(a byte) byte {
	r := byte(1)
	p := a
	for exp := 254; exp > 0; exp >>= 1 {
		if exp&1 == 1 {
			r = gfMul(r, p)
		}
		p = gfMul(p, p)
	}
	return r
}
