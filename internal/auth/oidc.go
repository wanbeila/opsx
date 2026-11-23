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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

const (
	// SettingOIDCIssuer is the OIDC issuer URL. Empty disables OIDC.
	SettingOIDCIssuer = "oidc_issuer"
	// SettingOIDCClientID is the OIDC client id.
	SettingOIDCClientID = "oidc_client_id"
	// SettingOIDCClientSecret is the OIDC client secret. The settings API
	// stores it sealed; a zero DB.Key means the value is already plaintext.
	SettingOIDCClientSecret = "oidc_client_secret"
	// SettingOIDCRedirectURL is the redirect URI registered at the issuer.
	SettingOIDCRedirectURL = "oidc_redirect_url"
	// SettingLDAPURL is the LDAP server URL. Empty disables LDAP.
	SettingLDAPURL = "ldap_url"
	// SettingLDAPBindDN is an optional DN template. %s is the username.
	SettingLDAPBindDN = "ldap_bind_dn"
)

// oidcSecretAAD binds a sealed client secret to this purpose.
var oidcSecretAAD = []byte("opsx-oidc-client-secret")

const (
	oidcStateLifetime     = 10 * time.Minute
	externalChallengeLife = 5 * time.Minute
)

// ErrExternalIdentityUnknown means the provider proved an identity that
// has no local user. Callers must not create one.
var ErrExternalIdentityUnknown = errors.New("外部身份没有对应的本地用户")

// ErrOIDCDisabled means the issuer address is empty, so the OIDC entry
// is not offered.
var ErrOIDCDisabled = errors.New("OIDC 未启用")

// ErrOIDCState means the callback state does not match the one we issued.
var ErrOIDCState = errors.New("OIDC state 无效")

// Store is the persistence used by external login.
type Store interface {
	GetSetting(ctx context.Context, name string) (string, error)
	GetUserByEmail(ctx context.Context, email string) (store.User, error)
	GetUser(ctx context.Context, username string) (store.User, error)
	GetTotp(ctx context.Context, username string) (store.TotpRecord, error)
	CreateLoginChallenge(ctx context.Context, id, username string, expires time.Time) error
	CreateLoginSession(ctx context.Context, sess store.LoginSession) error
	SaveOIDCState(ctx context.Context, state string, expires time.Time) error
	ConsumeOIDCState(ctx context.Context, state string, now time.Time) error
	OIDCClientSecret(ctx context.Context) (string, error)
	RecordLoginFailure(ctx context.Context, username string) error
}

// DB adapts the control-plane store. Key opens a sealed OIDC client secret.
// A zero Key treats the setting as plaintext, which tests use.
type DB struct {
	*store.Store
	Key seal.Key
}

// OIDCClientSecret returns the client secret. A zero Key returns the
// stored setting unchanged so tests can skip the master key.
func (db DB) OIDCClientSecret(ctx context.Context) (string, error) {
	raw, err := db.GetSetting(ctx, SettingOIDCClientSecret)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	var zero seal.Key
	if db.Key == zero {
		return raw, nil
	}
	blob, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("auth: oidc client secret: %w", err)
	}
	plain, err := seal.Open(db.Key, blob, oidcSecretAAD)
	if err != nil {
		return "", fmt.Errorf("auth: oidc client secret: %w", err)
	}
	return string(plain), nil
}

// SealOIDCClientSecret seals a client secret with the site master key.
// The settings API stores the result and does not return the plaintext.
func SealOIDCClientSecret(key seal.Key, plaintext string) (string, error) {
	var zero seal.Key
	if key == zero {
		return "", errors.New("auth: master key unavailable")
	}
	blob, err := seal.Seal(key, []byte(plaintext), oidcSecretAAD)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(blob), nil
}

type oidcDocument struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// BeginOIDC starts an authorization-code login and returns the issuer's
// redirect URL. An empty issuer returns ErrOIDCDisabled and does not dial.
func BeginOIDC(ctx context.Context, st Store) (string, error) {
	cfg, _, err := oidcSetup(ctx, st)
	if err != nil {
		return "", err
	}
	state, err := randomState()
	if err != nil {
		return "", err
	}
	if err := st.SaveOIDCState(ctx, state, time.Now().Add(oidcStateLifetime)); err != nil {
		return "", err
	}
	return cfg.AuthCodeURL(state), nil
}

// FinishOIDC exchanges the code, reads the email claim, and returns the
// local user id. Unknown emails return ErrExternalIdentityUnknown and do
// not create a user. A role that still needs TOTP returns the existing
// pending challenge or enroll session id instead of a full session.
func FinishOIDC(ctx context.Context, st Store, code, state string) (string, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(state) == "" {
		return "", ErrOIDCState
	}
	if err := st.ConsumeOIDCState(ctx, state, time.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", ErrOIDCState
		}
		return "", err
	}
	cfg, doc, err := oidcSetup(ctx, st)
	if err != nil {
		return "", err
	}
	tok, err := cfg.Exchange(ctx, code)
	if err != nil {
		return "", fmt.Errorf("auth: oidc token: %w", err)
	}
	email, err := oidcEmail(ctx, cfg, tok, doc.UserinfoEndpoint)
	if err != nil {
		return "", err
	}
	user, err := st.GetUserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrExternalIdentityUnknown
	}
	if err != nil {
		return "", err
	}
	return pendingExternalLogin(ctx, st, user)
}

// I accidentally left a bad AuthCodeURL in BeginOIDC. The file will be rewritten cleanly.
func randomState() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("auth: oidc state: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

func oidcSetup(ctx context.Context, st Store) (*oauth2.Config, oidcDocument, error) {
	issuer, err := storedSetting(ctx, st, SettingOIDCIssuer)
	if err != nil {
		return nil, oidcDocument{}, err
	}
	if issuer == "" {
		return nil, oidcDocument{}, ErrOIDCDisabled
	}
	clientID, err := storedSetting(ctx, st, SettingOIDCClientID)
	if err != nil {
		return nil, oidcDocument{}, err
	}
	secret, err := st.OIDCClientSecret(ctx)
	if err != nil {
		return nil, oidcDocument{}, err
	}
	redirect, err := storedSetting(ctx, st, SettingOIDCRedirectURL)
	if err != nil {
		return nil, oidcDocument{}, err
	}
	doc, err := discoverOIDC(ctx, issuer)
	if err != nil {
		return nil, oidcDocument{}, err
	}
	cfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: secret,
		RedirectURL:  redirect,
		Scopes:       []string{"openid", "email"},
		Endpoint: oauth2.Endpoint{
			AuthURL:   doc.AuthorizationEndpoint,
			TokenURL:  doc.TokenEndpoint,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}
	return cfg, doc, nil
}

func discoverOIDC(ctx context.Context, issuer string) (oidcDocument, error) {
	endpoint := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return oidcDocument{}, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return oidcDocument{}, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return oidcDocument{}, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return oidcDocument{}, fmt.Errorf("auth: oidc discovery: %s", resp.Status)
	}
	var doc oidcDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return oidcDocument{}, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.UserinfoEndpoint == "" {
		return oidcDocument{}, errors.New("auth: oidc discovery missing endpoint")
	}
	return doc, nil
}

func oidcEmail(ctx context.Context, cfg *oauth2.Config, tok *oauth2.Token, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("auth: oidc userinfo: %w", err)
	}
	resp, err := cfg.Client(ctx, tok).Do(req)
	if err != nil {
		return "", fmt.Errorf("auth: oidc userinfo: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("auth: oidc userinfo: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth: oidc userinfo: %s", resp.Status)
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return "", fmt.Errorf("auth: oidc userinfo: %w", err)
	}
	email := strings.TrimSpace(claims.Email)
	if email == "" {
		return "", ErrExternalIdentityUnknown
	}
	return email, nil
}

// pendingExternalLogin returns the username, or the id of the existing
// TOTP challenge / enroll session when a full session must not be issued.
func pendingExternalLogin(ctx context.Context, st Store, user store.User) (string, error) {
	rec, err := st.GetTotp(ctx, user.Username)
	if err != nil {
		return "", err
	}
	policy, err := st.GetSetting(ctx, store.TotpRequiredSetting)
	if errors.Is(err, store.ErrNotFound) {
		policy = ""
	} else if err != nil {
		return "", err
	}
	if rec.Enabled {
		id, err := GenerateSessionID()
		if err != nil {
			return "", err
		}
		if err := st.CreateLoginChallenge(ctx, id, user.Username, time.Now().Add(externalChallengeLife)); err != nil {
			return "", err
		}
		return id, nil
	}
	if policy == "on" && authz.ManagementRole(user.Role) {
		id, err := GenerateSessionID()
		if err != nil {
			return "", err
		}
		now := time.Now().Truncate(time.Millisecond)
		err = st.CreateLoginSession(ctx, store.LoginSession{
			ID:           id,
			Username:     user.Username,
			CreatedAt:    now,
			LastActiveAt: now,
			ExpiresAt:    now.Add(sessionLifetime),
			Purpose:      "enroll",
		})
		if err != nil {
			return "", err
		}
		return id, nil
	}
	return user.Username, nil
}

func storedSetting(ctx context.Context, st Store, name string) (string, error) {
	value, err := st.GetSetting(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(value), nil
}
