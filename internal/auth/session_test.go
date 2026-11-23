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
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// openTestStore opens a fresh store in a temporary directory and registers
// cleanup.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// insertExpiredSession writes a session row whose expires_at is already in
// the past, so expiry handling can be tested without waiting.
func insertExpiredSession(t *testing.T, s *store.Store, id string) {
	t.Helper()
	past := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	err := s.CreateLoginSession(context.Background(), store.LoginSession{
		ID:           id,
		Username:     "admin",
		CreatedAt:    past.Add(-sessionLifetime),
		LastActiveAt: past.Add(-time.Minute),
		ExpiresAt:    past,
	})
	if err != nil {
		t.Fatalf("insert expired session: %v", err)
	}
}

func TestSessionPurposeDefaultsFull(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	full, err := CreateSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, err := GetSession(ctx, s, full.ID)
	if err != nil {
		t.Fatalf("GetSession full: %v", err)
	}
	if got.Purpose != "full" {
		t.Fatalf("purpose = %q, want full", got.Purpose)
	}

	enroll, err := CreateEnrollSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateEnrollSession: %v", err)
	}
	got, err = GetSession(ctx, s, enroll.ID)
	if err != nil {
		t.Fatalf("GetSession enroll: %v", err)
	}
	if got.Purpose != "enroll" {
		t.Fatalf("purpose = %q, want enroll", got.Purpose)
	}

	if err := s.SetLoginSessionPurpose(ctx, enroll.ID, "full"); err != nil {
		t.Fatalf("SetLoginSessionPurpose: %v", err)
	}
	got, err = GetSession(ctx, s, enroll.ID)
	if err != nil {
		t.Fatalf("GetSession upgraded: %v", err)
	}
	if got.Purpose != "full" {
		t.Fatalf("purpose = %q, want full", got.Purpose)
	}
}

func TestGenerateSessionID(t *testing.T) {
	id, err := GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID: %v", err)
	}
	if len(id) != 64 {
		t.Fatalf("session id length = %d, want 64", len(id))
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Fatalf("session id is not valid hex: %v", err)
	}

	// Successive IDs must differ.
	other, err := GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID (second): %v", err)
	}
	if id == other {
		t.Fatal("two generated session IDs are identical")
	}
}

func TestCreateAndGetSession(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	before := time.Now().Truncate(time.Millisecond)
	sess, err := CreateSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if len(sess.ID) != 64 {
		t.Fatalf("session id length = %d, want 64", len(sess.ID))
	}
	if sess.Username != "admin" {
		t.Fatalf("session username = %q, want %q", sess.Username, "admin")
	}
	if sess.CreatedAt.Before(before) || sess.CreatedAt.After(time.Now()) {
		t.Fatalf("CreatedAt %v outside [%v, now]", sess.CreatedAt, before)
	}
	if !sess.ExpiresAt.Equal(sess.CreatedAt.Add(24 * time.Hour)) {
		t.Fatalf("ExpiresAt = %v, want CreatedAt + 24h (%v)", sess.ExpiresAt, sess.CreatedAt.Add(24*time.Hour))
	}

	got, err := GetSession(ctx, s, sess.ID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got.ID != sess.ID || got.Username != sess.Username {
		t.Fatalf("GetSession returned ID=%q Username=%q, want %q %q", got.ID, got.Username, sess.ID, sess.Username)
	}
	if !got.CreatedAt.Equal(sess.CreatedAt) || !got.LastActiveAt.Equal(sess.LastActiveAt) || !got.ExpiresAt.Equal(sess.ExpiresAt) {
		t.Fatalf("GetSession times = (%v, %v, %v), want (%v, %v, %v)",
			got.CreatedAt, got.LastActiveAt, got.ExpiresAt, sess.CreatedAt, sess.LastActiveAt, sess.ExpiresAt)
	}
}

func TestGetSessionMissingReturnsInvalid(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := GetSession(ctx, s, "no-such-session"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSession(missing) err = %v, want ErrSessionInvalid", err)
	}
	if _, err := GetSession(ctx, s, ""); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSession(empty id) err = %v, want ErrSessionInvalid", err)
	}
}

func TestSessionExpiresAfterTimeout(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	insertExpiredSession(t, s, "expired-session")
	if _, err := GetSession(ctx, s, "expired-session"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSession(expired) err = %v, want ErrSessionInvalid", err)
	}
}

func TestSessionTouchUpdatesLastActive(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	sess, err := CreateSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	original := sess.LastActiveAt

	// Storage precision is one millisecond; sleep long enough for the
	// clock to advance even on coarse-grained timers.
	time.Sleep(20 * time.Millisecond)
	if err := sess.Touch(ctx, s); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	if !sess.LastActiveAt.After(original) {
		t.Fatalf("Touch did not advance LastActiveAt: %v <= %v", sess.LastActiveAt, original)
	}

	got, err := GetSession(ctx, s, sess.ID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if !got.LastActiveAt.Equal(sess.LastActiveAt) {
		t.Fatalf("persisted LastActiveAt = %v, want %v", got.LastActiveAt, sess.LastActiveAt)
	}
	if !got.LastActiveAt.After(original) {
		t.Fatalf("persisted LastActiveAt %v did not advance beyond %v", got.LastActiveAt, original)
	}
}

func TestSessionDestroy(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	sess, err := CreateSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := sess.Destroy(ctx, s); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := GetSession(ctx, s, sess.ID); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSession after Destroy err = %v, want ErrSessionInvalid", err)
	}
	// Destroying an already deleted session reports not found.
	if err := sess.Destroy(ctx, s); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second Destroy err = %v, want store.ErrNotFound", err)
	}
}

func TestCleanExpiredSessions(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	live, err := CreateSession(ctx, s, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	insertExpiredSession(t, s, "expired-session")

	if err := CleanExpiredSessions(ctx, s); err != nil {
		t.Fatalf("CleanExpiredSessions: %v", err)
	}

	if _, err := GetSession(ctx, s, "expired-session"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expired session survived cleanup: err = %v, want ErrSessionInvalid", err)
	}
	if _, err := GetSession(ctx, s, live.ID); err != nil {
		t.Fatalf("live session must survive cleanup: %v", err)
	}
}

func TestSetSessionCookie(t *testing.T) {
	id, err := GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID: %v", err)
	}

	rec := httptest.NewRecorder()
	SetSessionCookie(rec, id)

	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatalf("no %s cookie in response", SessionCookieName)
	}
	if cookie.Value != id {
		t.Fatalf("cookie value = %q, want %q", cookie.Value, id)
	}
	if cookie.Path != "/" {
		t.Fatalf("cookie Path = %q, want %q", cookie.Path, "/")
	}
	if !cookie.HttpOnly {
		t.Fatal("cookie must be HttpOnly")
	}
	if !cookie.Secure {
		t.Fatal("cookie must be Secure")
	}
	if cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie SameSite = %v, want Strict", cookie.SameSite)
	}
	if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
		t.Fatalf("cookie must be a browser-session cookie, got MaxAge=%d Expires=%v", cookie.MaxAge, cookie.Expires)
	}
}
