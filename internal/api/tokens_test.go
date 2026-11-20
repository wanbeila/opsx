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

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newTestEnroll builds an enrollment service with a fresh CA on top of
// the given store.
func newTestEnroll(t *testing.T, st *store.Store) (*enroll.Service, *pki.CA) {
	t.Helper()
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	return &enroll.Service{Store: st, CA: ca}, ca
}

// tokenID extracts the id part of a "<id>.<secret>" join token.
func tokenID(t *testing.T, token string) string {
	t.Helper()
	id, _, ok := strings.Cut(token, ".")
	require.True(t, ok, "token must have the <id>.<secret> form")
	return id
}

// postTokens sends an authenticated, CSRF-protected POST /api/v1/tokens.
func postTokens(t *testing.T, h http.Handler, sess *auth.Session, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/tokens", strings.NewReader(body)), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestTokensCreate(t *testing.T) {
	st := openTestStore(t)
	svc, ca := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Enroll: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	w := postTokens(t, h, sess, `{"group":"prod","ttl":"1h"}`)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	var body struct {
		Token         string `json:"token"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.NotEmpty(t, body.Token)
	require.True(t, strings.HasPrefix(body.CAFingerprint, "sha256:"))
	require.Equal(t, pki.Fingerprint(ca.Cert), body.CAFingerprint)

	// The token is persisted with the requested group and expiry, and
	// only the secret hash is stored.
	tok, err := st.GetJoinToken(ctx, tokenID(t, body.Token))
	require.NoError(t, err)
	require.Equal(t, "prod", tok.Group)
	require.WithinDuration(t, time.Now().Add(time.Hour), tok.ExpiresAt, time.Minute)
	require.Nil(t, tok.UsedAt)
	require.Len(t, tok.SecretHash, 32)

	// Exactly one audit record, written by the middleware (not the
	// handler), with a success result and no secret material.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "token.create", entries[0].Action)
	require.Equal(t, "success", entries[0].Result)
	require.Contains(t, entries[0].Params, "prod")
	require.NoError(t, audit.VerifyChain(ctx, st))
}

func TestTokensCreateDefaultTTL(t *testing.T) {
	st := openTestStore(t)
	svc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{Enroll: svc})
	sess := newSession(t, st)

	w := postTokens(t, h, sess, `{"group":"dev"}`)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())

	var body struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	tok, err := st.GetJoinToken(context.Background(), tokenID(t, body.Token))
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(enroll.DefaultTokenTTL), tok.ExpiresAt, time.Minute)
}

func TestTokensCreateValidation(t *testing.T) {
	st := openTestStore(t)
	svc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{Enroll: svc})
	sess := newSession(t, st)

	cases := []struct {
		name string
		body string
	}{
		{"missing group", `{}`},
		{"empty group", `{"group":"  "}`},
		{"bad ttl", `{"group":"prod","ttl":"soon"}`},
		{"negative ttl", `{"group":"prod","ttl":"-1h"}`},
		{"malformed json", `{"group":`},
		{"empty body", ``},
	}
	for _, tc := range cases {
		w := postTokens(t, h, sess, tc.body)
		require.Equal(t, http.StatusBadRequest, w.Code, "%s: body %s", tc.name, w.Body.String())
	}
}

func TestTokensList(t *testing.T) {
	st := openTestStore(t)
	svc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{Enroll: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	// A fixed, advancing clock makes the creation order deterministic.
	base := time.Now().Truncate(time.Millisecond)
	svc.Now = func() time.Time { return base }
	tok1, err := svc.CreateToken(ctx, "prod", time.Hour)
	require.NoError(t, err)
	base = base.Add(time.Second)
	tok2, err := svc.CreateToken(ctx, "dev", 2*time.Hour)
	require.NoError(t, err)

	// A consumed token, inserted directly with an older creation time.
	usedAt := base.Add(-time.Minute)
	require.NoError(t, st.CreateJoinToken(ctx, store.JoinToken{
		ID:         "used-token",
		SecretHash: []byte("0123456789abcdef0123456789abcdef"),
		Group:      "prod",
		ExpiresAt:  base.Add(time.Hour),
		UsedAt:     &usedAt,
		UsedBy:     "node-9",
		CreatedAt:  base.Add(-2 * time.Hour),
	}))

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/tokens", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Tokens []map[string]any `json:"tokens"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Tokens, 3)

	// Newest first; each entry carries exactly id/group/expires_at/used_at.
	require.Equal(t, tokenID(t, tok2), body.Tokens[0]["id"])
	require.Equal(t, tokenID(t, tok1), body.Tokens[1]["id"])
	require.Equal(t, "used-token", body.Tokens[2]["id"])
	for _, entry := range body.Tokens {
		require.Len(t, entry, 4, "entry must expose only id/group/expires_at/used_at: %v", entry)
		require.Contains(t, entry, "group")
		require.Contains(t, entry, "expires_at")
		require.Contains(t, entry, "used_at")
	}
	require.Nil(t, body.Tokens[0]["used_at"])
	require.NotNil(t, body.Tokens[2]["used_at"])

	// No secret material leaks into the list response.
	require.NotContains(t, w.Body.String(), "secret")
	require.NotContains(t, w.Body.String(), "used_by")
	require.NotContains(t, w.Body.String(), tok1)
	require.NotContains(t, w.Body.String(), tok2)
}

func TestTokensDelete(t *testing.T) {
	st := openTestStore(t)
	svc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Enroll: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "prod", time.Hour)
	require.NoError(t, err)
	id := tokenID(t, token)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/tokens/"+id, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Empty(t, w.Body.String())

	// The token is gone from the store and the list.
	_, err = st.GetJoinToken(ctx, id)
	require.ErrorIs(t, err, store.ErrNotFound)
	req = withSession(httptest.NewRequest(http.MethodGet, "/api/v1/tokens", nil), sess)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Tokens []map[string]any `json:"tokens"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Empty(t, body.Tokens)

	// Deleting again yields 404.
	req = withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/tokens/"+id, nil), sess)
	withCSRF(req, newCSRFToken(t))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)

	// One audit record per delete attempt, all from the middleware.
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, "token.delete", entries[0].Action)
	require.Equal(t, "failure", entries[0].Result) // second delete: 404
	require.Equal(t, "token.delete", entries[1].Action)
	require.Equal(t, "success", entries[1].Result) // first delete: 204
	require.Equal(t, id, entries[1].TargetID)
}

func TestTokensDeleteUsed(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)
	ctx := context.Background()

	usedAt := time.Now().Add(-time.Minute)
	require.NoError(t, st.CreateJoinToken(ctx, store.JoinToken{
		ID:         "used-token",
		SecretHash: []byte("0123456789abcdef0123456789abcdef"),
		Group:      "prod",
		ExpiresAt:  time.Now().Add(time.Hour),
		UsedAt:     &usedAt,
		UsedBy:     "node-9",
		CreatedAt:  time.Now().Add(-time.Hour),
	}))

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/tokens/used-token", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusConflict, w.Code)

	// The consumed token is kept as enrollment history.
	_, err := st.GetJoinToken(ctx, "used-token")
	require.NoError(t, err)
}

func TestTokensDeleteNotFound(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/tokens/no-such-token", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestCreateTokenStoresRelayRole(t *testing.T) {
	st := openTestStore(t)
	svc, _ := newTestEnroll(t, st)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Enroll: svc})
	sess := newSession(t, st)
	ctx := context.Background()

	req := withCSRF(withSession(httptest.NewRequest(http.MethodPost, "/api/v1/relay-groups", strings.NewReader(`{"name":"edge","addresses":["10.0.0.5:7443"]}`)), sess), newCSRFToken(t))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	w = postTokens(t, h, sess, `{"group":"prod","relay_group":"edge","role":"agent"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	tok, err := st.GetJoinToken(ctx, tokenID(t, body.Token))
	require.NoError(t, err)
	require.Equal(t, "edge", tok.RelayGroup)
	require.Equal(t, "agent", tok.Role)

	w = postTokens(t, h, sess, `{"group":"prod"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	tok, err = st.GetJoinToken(ctx, tokenID(t, body.Token))
	require.NoError(t, err)
	require.Empty(t, tok.RelayGroup)
	require.Equal(t, "agent", tok.Role)

	w = postTokens(t, h, sess, `{"group":"prod","relay_group":"edge","role":"relay"}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = postTokens(t, h, sess, `{"group":"prod","role":"gateway"}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	w = postTokens(t, h, sess, `{"group":"prod","relay_group":"missing"}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
}
