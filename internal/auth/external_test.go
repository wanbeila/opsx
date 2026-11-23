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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

func openAuthStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "opsx.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedLocalUser(t *testing.T, st *store.Store, username, email, role string) {
	t.Helper()
	hash, err := HashPassword("local-password")
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(context.Background(), store.User{
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		CreatedAt:    time.Now(),
	}))
	if email != "" {
		require.NoError(t, st.SetUserEmail(context.Background(), username, email))
	}
}

// newOIDCProvider serves discovery, token, and userinfo. The token endpoint
// accepts code "auth-code" and client secret "client-secret".
func newOIDCProvider(t *testing.T, email string) (issuer, clientID, secret, redirect string) {
	t.Helper()
	const (
		code       = "auth-code"
		token      = "access-token"
		client     = "client-id"
		clientSec  = "client-secret"
		redirectTo = "https://opsx.example/api/v1/auth/oidc/callback"
	)
	var issuerURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuerURL,
			"authorization_endpoint": issuerURL + "/authorize",
			"token_endpoint":         issuerURL + "/token",
			"userinfo_endpoint":      issuerURL + "/userinfo",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.Form.Get("code") != code || r.Form.Get("client_secret") != clientSec {
			http.Error(w, "rejected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"email": email})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuerURL = srv.URL
	return issuerURL, client, clientSec, redirectTo
}

func configureOIDC(t *testing.T, st *store.Store, issuer, clientID, secret, redirect string) DB {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.PutSetting(ctx, SettingOIDCIssuer, issuer))
	require.NoError(t, st.PutSetting(ctx, SettingOIDCClientID, clientID))
	require.NoError(t, st.PutSetting(ctx, SettingOIDCClientSecret, secret))
	require.NoError(t, st.PutSetting(ctx, SettingOIDCRedirectURL, redirect))
	return DB{Store: st}
}

func stateFromRedirect(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	state := u.Query().Get("state")
	require.NotEmpty(t, state)
	return state
}

func TestOIDCDoesNotProvision(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	issuer, clientID, secret, redirect := newOIDCProvider(t, "nobody@example.com")
	db := configureOIDC(t, st, issuer, clientID, secret, redirect)
	before, err := st.CountUsers(ctx)
	require.NoError(t, err)

	redir, err := BeginOIDC(ctx, db)
	require.NoError(t, err)
	_, err = FinishOIDC(ctx, db, "auth-code", stateFromRedirect(t, redir))
	require.EqualError(t, err, "外部身份没有对应的本地用户")

	after, err := st.CountUsers(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestOIDCLogsInKnownEmail(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "alice@example.com", "readonly")
	issuer, clientID, secret, redirect := newOIDCProvider(t, "alice@example.com")
	db := configureOIDC(t, st, issuer, clientID, secret, redirect)

	redir, err := BeginOIDC(ctx, db)
	require.NoError(t, err)
	got, err := FinishOIDC(ctx, db, "auth-code", stateFromRedirect(t, redir))
	require.NoError(t, err)
	require.Equal(t, "alice", got)
}

func TestOIDCRejectsBadState(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "alice@example.com", "readonly")
	issuer, clientID, secret, redirect := newOIDCProvider(t, "alice@example.com")
	db := configureOIDC(t, st, issuer, clientID, secret, redirect)

	_, err := BeginOIDC(ctx, db)
	require.NoError(t, err)
	_, err = FinishOIDC(ctx, db, "auth-code", "not-the-state")
	require.Error(t, err)
	after, err := st.CountUsers(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, after)
}

func TestLocalLoginUnaffected(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	db := DB{Store: st}
	_, err := BeginOIDC(ctx, db)
	require.EqualError(t, err, "OIDC 未启用")

	seedLocalUser(t, st, "admin", "", "admin")
	user, err := st.GetUser(ctx, "admin")
	require.NoError(t, err)
	ok, err := ComparePassword("local-password", user.PasswordHash)
	require.NoError(t, err)
	require.True(t, ok)

	src, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "pages", "Login.tsx"))
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`providers\.oidc \?`), string(src))
	require.Regexp(t, regexp.MustCompile(`providers\.ldap \?`), string(src))
	require.Contains(t, string(src), "登 录")
}

func TestExternalLoginStillNeedsTOTP(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "alice@example.com", "admin")
	require.NoError(t, st.PutSetting(ctx, store.TotpRequiredSetting, "on"))
	_, err := st.DB().Exec(`UPDATE users SET totp_enabled = 1 WHERE username = ?`, "alice")
	require.NoError(t, err)

	issuer, clientID, secret, redirect := newOIDCProvider(t, "alice@example.com")
	db := configureOIDC(t, st, issuer, clientID, secret, redirect)
	redir, err := BeginOIDC(ctx, db)
	require.NoError(t, err)
	got, err := FinishOIDC(ctx, db, "auth-code", stateFromRedirect(t, redir))
	require.NoError(t, err)
	require.NotEqual(t, "alice", got)

	username, err := st.ConsumeLoginChallenge(ctx, got, time.Now())
	require.NoError(t, err)
	require.Equal(t, "alice", username)

	var full int
	require.NoError(t, st.DB().QueryRow(
		`SELECT COUNT(*) FROM sessions WHERE username = ? AND purpose = 'full'`, "alice").Scan(&full))
	require.Zero(t, full)
}
