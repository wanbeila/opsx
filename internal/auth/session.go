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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	// SessionCookieName is the cookie carrying the login session ID.
	SessionCookieName = "opsx_session"
	// SessionIdleTimeout is how long a session may stay inactive before
	// it must be rejected. Enforcement lives in the API middleware, which
	// compares Session.LastActiveAt against this timeout.
	SessionIdleTimeout = 30 * time.Minute
)

// sessionLifetime is the absolute lifetime of a session from creation.
const sessionLifetime = 24 * time.Hour

// sessionIDBytes is the entropy of a session ID in bytes; its hex
// encoding is 64 characters long.
const sessionIDBytes = 32

// ErrSessionInvalid is returned when a session is missing or expired. The
// reason is deliberately not distinguished.
var ErrSessionInvalid = errors.New("session invalid")

// Session is a management-UI login session.
type Session struct {
	ID           string
	Username     string
	CreatedAt    time.Time
	LastActiveAt time.Time
	ExpiresAt    time.Time
	Purpose      string
}

// GenerateSessionID returns a fresh session ID: 32 random bytes encoded as
// 64 hex characters.
func GenerateSessionID() (string, error) {
	var raw [sessionIDBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("auth: generate session id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// CreateSession creates a login session for username and persists it. The
// session expires 24 hours after creation.
func CreateSession(ctx context.Context, st *store.Store, username string) (*Session, error) {
	id, err := GenerateSessionID()
	if err != nil {
		return nil, err
	}
	// Storage precision is Unix milliseconds; truncate so the returned
	// session round-trips exactly through GetSession.
	now := time.Now().Truncate(time.Millisecond)
	sess := store.LoginSession{
		ID:           id,
		Username:     username,
		CreatedAt:    now,
		LastActiveAt: now,
		ExpiresAt:    now.Add(sessionLifetime),
		Purpose:      "full",
	}
	if err := st.CreateLoginSession(ctx, sess); err != nil {
		return nil, err
	}
	return sessionFromStore(sess), nil
}

// CreateEnrollSession creates a session that may only finish TOTP enrollment.
func CreateEnrollSession(ctx context.Context, st *store.Store, username string) (*Session, error) {
	id, err := GenerateSessionID()
	if err != nil {
		return nil, err
	}
	now := time.Now().Truncate(time.Millisecond)
	sess := store.LoginSession{
		ID:           id,
		Username:     username,
		CreatedAt:    now,
		LastActiveAt: now,
		ExpiresAt:    now.Add(sessionLifetime),
		Purpose:      "enroll",
	}
	if err := st.CreateLoginSession(ctx, sess); err != nil {
		return nil, err
	}
	return sessionFromStore(sess), nil
}

// GetSession loads a session by id. It returns ErrSessionInvalid when the
// session does not exist or has expired.
func GetSession(ctx context.Context, st *store.Store, id string) (*Session, error) {
	sess, err := st.GetLoginSession(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	if !sess.ExpiresAt.After(time.Now()) {
		return nil, ErrSessionInvalid
	}
	vendorExpires, err := st.UserExpiresAt(ctx, sess.Username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if vendorExpires != nil && !vendorExpires.After(time.Now()) {
		if delErr := st.DeleteLoginSession(ctx, sess.ID); delErr != nil && !errors.Is(delErr, store.ErrNotFound) {
			return nil, delErr
		}
		return nil, ErrSessionInvalid
	}
	return sessionFromStore(sess), nil
}

// Touch records activity on the session, updating last_active_at both in
// the store and on the session itself.
func (s *Session) Touch(ctx context.Context, st *store.Store) error {
	now := time.Now().Truncate(time.Millisecond)
	if err := st.TouchLoginSession(ctx, s.ID, now); err != nil {
		return err
	}
	s.LastActiveAt = now
	return nil
}

// Destroy deletes the session from the store.
func (s *Session) Destroy(ctx context.Context, st *store.Store) error {
	return st.DeleteLoginSession(ctx, s.ID)
}

// CleanExpiredSessions deletes every session whose expires_at is in the
// past.
func CleanExpiredSessions(ctx context.Context, st *store.Store) error {
	_, err := st.DeleteExpiredLoginSessions(ctx, time.Now())
	return err
}

// SetSessionCookie writes the session ID as the opsx_session cookie with
// HttpOnly=true, Secure=true, SameSite=Strict and Path=/. No Max-Age or
// Expires is set, so the cookie is a browser-session cookie.
func SetSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// sessionFromStore converts a store row into an auth session.
func sessionFromStore(sess store.LoginSession) *Session {
	return &Session{
		ID:           sess.ID,
		Username:     sess.Username,
		CreatedAt:    sess.CreatedAt,
		LastActiveAt: sess.LastActiveAt,
		ExpiresAt:    sess.ExpiresAt,
		Purpose:      sess.Purpose,
	}
}
