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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

func openAuthStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "")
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
	require.Contains(t, string(src), "'登录'")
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

type ldapTestServer struct {
	url            string
	password       string
	lis            net.Listener
	tlsCfg         *tls.Config
	directTLS      bool
	rejectStartTLS bool

	mu            sync.Mutex
	sawSimpleBind bool
	sawSearch     bool
	bindBeforeTLS bool
	bindDN        string
	bindPassword  string
}

func newLDAPTestServer(t *testing.T, password string, directTLS, rejectStartTLS bool) *ldapTestServer {
	t.Helper()
	cert, pool := ldapTestCert(t)
	prevRoots := ldapTLSRoots
	ldapTLSRoots = pool
	t.Cleanup(func() { ldapTLSRoots = prevRoots })

	srv := &ldapTestServer{
		password:       password,
		tlsCfg:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		directTLS:      directTLS,
		rejectStartTLS: rejectStartTLS,
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv.lis = lis
	scheme := "ldap"
	if directTLS {
		scheme = "ldaps"
	}
	srv.url = scheme + "://" + lis.Addr().String()
	go srv.serve()
	t.Cleanup(func() { _ = lis.Close() })
	return srv
}

func ldapTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, pool
}

func (s *ldapTestServer) serve() {
	for {
		conn, err := s.lis.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *ldapTestServer) handle(conn net.Conn) {
	defer conn.Close()
	var c net.Conn = conn
	tlsUp := false
	if s.directTLS {
		tlsConn := tls.Server(conn, s.tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		c = tlsConn
		tlsUp = true
	}
	for {
		raw, err := testReadBER(c)
		if err != nil {
			return
		}
		var msg struct {
			ID int
			Op asn1.RawValue
		}
		if _, err := asn1.Unmarshal(raw, &msg); err != nil {
			return
		}
		switch {
		case msg.Op.Class == asn1.ClassApplication && msg.Op.Tag == 23:
			code := 0
			if s.rejectStartTLS {
				code = 2
			}
			resp, err := testLDAPResult(msg.ID, 24, code)
			if err != nil {
				return
			}
			if _, err := c.Write(resp); err != nil || s.rejectStartTLS {
				return
			}
			tlsConn := tls.Server(conn, s.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			c = tlsConn
			tlsUp = true
		case msg.Op.Class == asn1.ClassApplication && msg.Op.Tag == 0:
			if !tlsUp {
				s.mu.Lock()
				s.bindBeforeTLS = true
				s.mu.Unlock()
			}
			dn, password, simple := parseSimpleBind(msg.Op.Bytes)
			s.mu.Lock()
			s.sawSimpleBind = simple
			s.bindDN = dn
			s.bindPassword = password
			s.mu.Unlock()
			code := 49
			if simple && password == s.password {
				code = 0
			}
			resp, err := testLDAPResult(msg.ID, 1, code)
			if err != nil {
				return
			}
			_, _ = c.Write(resp)
			return
		case msg.Op.Class == asn1.ClassApplication && msg.Op.Tag == 3:
			s.mu.Lock()
			s.sawSearch = true
			s.mu.Unlock()
			return
		default:
			return
		}
	}
}

func parseSimpleBind(content []byte) (dn, password string, simple bool) {
	var version int
	rest, err := asn1.Unmarshal(content, &version)
	if err != nil {
		return "", "", false
	}
	var name []byte
	rest, err = asn1.Unmarshal(rest, &name)
	if err != nil {
		return "", "", false
	}
	var auth asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &auth); err != nil {
		return "", "", false
	}
	if auth.Class != asn1.ClassContextSpecific || auth.Tag != 0 || auth.IsCompound {
		return string(name), "", false
	}
	return string(name), string(auth.Bytes), true
}

func testLDAPResult(messageID, appTag, code int) ([]byte, error) {
	codeDER, err := asn1.Marshal(code)
	if err != nil {
		return nil, err
	}
	codeDER[0] = 0x0a // ENUMERATED
	matched, err := asn1.Marshal([]byte{})
	if err != nil {
		return nil, err
	}
	diag, err := asn1.Marshal([]byte{})
	if err != nil {
		return nil, err
	}
	body := append(append(codeDER, matched...), diag...)
	op, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassApplication,
		Tag:        appTag,
		IsCompound: true,
		Bytes:      body,
	})
	if err != nil {
		return nil, err
	}
	idDER, err := asn1.Marshal(messageID)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      append(idDER, op...),
	})
}

func testReadBER(r io.Reader) ([]byte, error) {
	var tag [1]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil {
		return nil, err
	}
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	var extra []byte
	length := int(first[0])
	if first[0]&0x80 != 0 {
		n := int(first[0] & 0x7f)
		if n == 0 || n > 4 {
			return nil, io.ErrUnexpectedEOF
		}
		extra = make([]byte, n)
		if _, err := io.ReadFull(r, extra); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range extra {
			length = length<<8 | int(b)
		}
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 2+len(extra)+length)
	out = append(out, tag[0])
	out = append(out, first[0])
	out = append(out, extra...)
	out = append(out, body...)
	return out, nil
}

func TestLDAPWrongPasswordCounts(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "", "readonly")
	srv := newLDAPTestServer(t, "right-secret", true, false)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))

	before, _, err := st.GetLoginFailures(ctx, "alice")
	require.NoError(t, err)
	_, err = LoginLDAP(ctx, DB{Store: st}, "alice", "wrong-secret")
	require.Error(t, err)
	require.NotEqual(t, "success", err.Error())

	after, _, err := st.GetLoginFailures(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, before+1, after)
}

func TestLDAPBindsKnownUser(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "", "readonly")
	srv := newLDAPTestServer(t, "right-secret", false, false)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))

	got, err := LoginLDAP(ctx, DB{Store: st}, "alice", "right-secret")
	require.NoError(t, err)
	require.Equal(t, "alice", got)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	require.True(t, srv.sawSimpleBind)
	require.False(t, srv.sawSearch)
	require.False(t, srv.bindBeforeTLS)
	require.Equal(t, "alice", srv.bindDN)
	require.Equal(t, "right-secret", srv.bindPassword)
}

func TestLDAPBindDNWithoutPlaceholderDoesNotBind(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "", "readonly")
	srv := newLDAPTestServer(t, "shared-secret", false, false)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))
	require.NoError(t, st.PutSetting(ctx, SettingLDAPBindDN, "cn=svc,dc=example"))

	got, err := LoginLDAP(ctx, DB{Store: st}, "alice", "shared-secret")
	require.EqualError(t, err, "LDAP 绑定 DN 必须包含 %s")
	require.Empty(t, got)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	require.False(t, srv.sawSimpleBind)
}

func TestLDAPEmptyURLIsOff(t *testing.T) {
	st := openAuthStore(t)
	dialed := false
	prev := ldapDial
	ldapDial = func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, io.ErrClosedPipe
	}
	t.Cleanup(func() { ldapDial = prev })

	_, err := LoginLDAP(context.Background(), DB{Store: st}, "alice", "pw")
	require.EqualError(t, err, "LDAP 未启用")
	require.False(t, dialed)
}

func TestLDAPRequiresTLSBeforeBind(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "", "readonly")
	srv := newLDAPTestServer(t, "right-secret", false, true)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))

	_, err := LoginLDAP(ctx, DB{Store: st}, "alice", "right-secret")
	require.EqualError(t, err, "LDAP 需要 TLS")
	srv.mu.Lock()
	defer srv.mu.Unlock()
	require.False(t, srv.sawSimpleBind)
	require.False(t, srv.bindBeforeTLS)
}

func TestLDAPDoesNotProvision(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	srv := newLDAPTestServer(t, "right-secret", true, false)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))
	before, err := st.CountUsers(ctx)
	require.NoError(t, err)

	_, err = LoginLDAP(ctx, DB{Store: st}, "ghost", "right-secret")
	require.EqualError(t, err, "外部身份没有对应的本地用户")
	after, err := st.CountUsers(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestLDAPPasswordNotLogged(t *testing.T) {
	st := openAuthStore(t)
	ctx := context.Background()
	seedLocalUser(t, st, "alice", "", "readonly")
	srv := newLDAPTestServer(t, "right-secret", true, false)
	require.NoError(t, st.PutSetting(ctx, SettingLDAPURL, srv.url))

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const password = "right-secret-should-not-log"
	_, err := LoginLDAP(ctx, DB{Store: st}, "alice", password)
	require.Error(t, err)
	require.NotContains(t, err.Error(), password)
	require.NotContains(t, buf.String(), password)
}
