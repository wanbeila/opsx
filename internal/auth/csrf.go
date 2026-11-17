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

// Package auth implements session management and CSRF protection for the
// opsx management interface.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
)

const (
	// CSRFCookieName is the cookie carrying the CSRF token.
	CSRFCookieName = "_csrf"
	// CSRFHeaderName is the header the frontend must echo the token in.
	CSRFHeaderName = "X-CSRF-Token"
)

// csrfTokenBytes is the entropy of a CSRF token in bytes; its hex
// encoding is 64 characters long.
const csrfTokenBytes = 32

// GenerateCSRFToken returns a fresh CSRF token: 32 random bytes encoded
// as 64 hex characters.
func GenerateCSRFToken() (string, error) {
	var raw [csrfTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("auth: generate csrf token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// ValidateCSRF reports whether the token from the cookie matches the one
// from the request header (double submit cookie pattern). The comparison
// uses hmac.Equal to avoid timing side channels. Empty values never
// match, so a request without a token is always rejected.
func ValidateCSRF(cookieValue, headerValue string) bool {
	if cookieValue == "" || headerValue == "" {
		return false
	}
	return hmac.Equal([]byte(cookieValue), []byte(headerValue))
}

// SetCSRFCookie writes the CSRF token as the _csrf cookie with Path=/,
// SameSite=Strict and Secure=true. HttpOnly is deliberately false: in the
// double submit cookie pattern the frontend JavaScript must read the
// cookie to echo it in the X-CSRF-Token header.
func SetCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		SameSite: http.SameSiteStrictMode,
		Secure:   true,
	})
}
