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
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGenerateCSRFToken(t *testing.T) {
	token, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}
	if len(token) != 64 {
		t.Fatalf("token length = %d, want 64", len(token))
	}
	if _, err := hex.DecodeString(token); err != nil {
		t.Fatalf("token is not valid hex: %v", err)
	}

	// Successive tokens must differ.
	other, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken (second): %v", err)
	}
	if token == other {
		t.Fatal("two generated tokens are identical")
	}
}

func TestValidateCSRFMatches(t *testing.T) {
	token, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}
	if !ValidateCSRF(token, token) {
		t.Fatal("identical cookie and header tokens must validate")
	}
}

func TestValidateCSRFRejectsMismatch(t *testing.T) {
	cookieToken, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}
	headerToken, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}
	if ValidateCSRF(cookieToken, headerToken) {
		t.Fatal("different tokens must not validate")
	}

	// Empty values must never validate, even when both sides are empty.
	if ValidateCSRF("", "") {
		t.Fatal("two empty values must not validate")
	}
	if ValidateCSRF(cookieToken, "") {
		t.Fatal("empty header must not validate")
	}
	if ValidateCSRF("", headerToken) {
		t.Fatal("empty cookie must not validate")
	}
}

func TestSetCSRFCookie(t *testing.T) {
	token, err := GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}

	rec := httptest.NewRecorder()
	SetCSRFCookie(rec, token)

	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == CSRFCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("no %s cookie in response", CSRFCookieName)
	}
	if cookie.Value != token {
		t.Fatalf("cookie value = %q, want %q", cookie.Value, token)
	}
	if cookie.Path != "/" {
		t.Fatalf("cookie Path = %q, want %q", cookie.Path, "/")
	}
	if !cookie.Secure {
		t.Fatal("cookie must be Secure")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie SameSite = %v, want Strict", cookie.SameSite)
	}
	if cookie.HttpOnly {
		t.Fatal("cookie must not be HttpOnly: frontend JS reads it for double submit")
	}
}
