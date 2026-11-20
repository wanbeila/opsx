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
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

func testMasterKey(t *testing.T) seal.Key {
	t.Helper()
	var key seal.Key
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func seedPasswordUser(t *testing.T, st *store.Store, username, role, password string) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(context.Background(), store.User{
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		CreatedAt:    time.Now().Truncate(time.Millisecond),
	}))
}

func confirmUserTotp(t *testing.T, st *store.Store, key seal.Key, username string) []byte {
	t.Helper()
	raw, _, err := auth.GenerateSecret()
	require.NoError(t, err)
	blob, err := auth.SealSecret(key, username, raw, false)
	require.NoError(t, err)
	require.NoError(t, st.ConfirmTotp(context.Background(), username, blob, 0))
	return raw
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func postJSON(t *testing.T, h http.Handler, path string, body any, sess *auth.Session) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	if sess != nil {
		withSession(req, sess)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func currentCode(t *testing.T, raw []byte) string {
	t.Helper()
	return auth.Code(raw, time.Now().Unix()/30, 6)
}

func TestLoginWithoutCodeIssuesNoSession(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		TotpRequired bool   `json:"totp_required"`
		Challenge    string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.True(t, body.TotpRequired)
	require.Len(t, body.Challenge, 64)
	require.Nil(t, cookieNamed(w, auth.SessionCookieName))

	user, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.Nil(t, user.LastLoginAt)
	for _, entry := range auditEntries(t, st) {
		require.NotEqual(t, "user.login", entry.Action)
	}
}

func TestReplayedCodeRejected(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	code := currentCode(t, raw)
	first := doLogin(t, h, "admin", "correct-password")
	var challenge struct {
		Challenge string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &challenge))
	okResp := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
		"challenge": challenge.Challenge,
		"code":      code,
	}, nil)
	require.Equal(t, http.StatusOK, okResp.Code)
	require.NotNil(t, cookieNamed(okResp, auth.SessionCookieName))
	user, err := st.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	require.NotNil(t, user.LastLoginAt)

	second := doLogin(t, h, "admin", "correct-password")
	require.NoError(t, json.Unmarshal(second.Body.Bytes(), &challenge))
	again := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
		"challenge": challenge.Challenge,
		"code":      code,
	}, nil)
	require.Equal(t, http.StatusUnauthorized, again.Code)
	require.Nil(t, cookieNamed(again, auth.SessionCookieName))
}

func TestEnrollSessionCannotDeleteNode(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	require.NoError(t, st.PutSetting(context.Background(), store.TotpRequiredSetting, "on"))
	seedPasswordUser(t, st, "ops", "ops", "correct-password")
	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := doLogin(t, h, "ops", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		EnrollmentRequired bool `json:"enrollment_required"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.True(t, body.EnrollmentRequired)
	cookie := cookieNamed(w, auth.SessionCookieName)
	require.NotNil(t, cookie)

	req := withSession(httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node-1", nil), &auth.Session{ID: cookie.Value})
	dw := httptest.NewRecorder()
	h.ServeHTTP(dw, req)
	require.Equal(t, http.StatusForbidden, dw.Code)
	require.JSONEq(t, `{"error":"totp enrollment required"}`, dw.Body.String())
	_, err := st.GetNode(context.Background(), "node-1")
	require.NoError(t, err)
}

func TestConfirmUpgradesEnrollSession(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	require.NoError(t, st.PutSetting(context.Background(), store.TotpRequiredSetting, "on"))
	seedPasswordUser(t, st, "ops", "ops", "correct-password")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := doLogin(t, h, "ops", "correct-password")
	cookie := cookieNamed(w, auth.SessionCookieName)
	require.NotNil(t, cookie)
	sess := &auth.Session{ID: cookie.Value}

	begin := postJSON(t, h, "/api/v1/auth/totp/begin", map[string]string{}, sess)
	require.Equal(t, http.StatusOK, begin.Code)
	var started struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &started))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(started.Secret)
	require.NoError(t, err)
	confirmed := postJSON(t, h, "/api/v1/auth/totp/confirm", map[string]string{
		"code": currentCode(t, raw),
	}, sess)
	require.Equal(t, http.StatusOK, confirmed.Code)

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), sess)
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, req)
	require.Equal(t, http.StatusOK, mw.Code)
	var me struct {
		Session string `json:"session"`
	}
	require.NoError(t, json.Unmarshal(mw.Body.Bytes(), &me))
	require.Equal(t, "full", me.Session)

	nw := httptest.NewRecorder()
	h.ServeHTTP(nw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), sess))
	require.Equal(t, http.StatusOK, nw.Code)
}

func TestResponsesOmitTotpSecret(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	h := NewRouter(st, RouterOptions{MasterKey: key})
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})

	begin := postJSON(t, h, "/api/v1/auth/totp/begin", map[string]string{}, sess)
	require.Equal(t, http.StatusOK, begin.Code)
	var started struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &started))
	require.NotEmpty(t, started.Secret)

	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil), sess))
	require.NotContains(t, mw.Body.String(), started.Secret)
	uw := httptest.NewRecorder()
	h.ServeHTTP(uw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), sess))
	require.NotContains(t, uw.Body.String(), started.Secret)

	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(started.Secret)
	require.NoError(t, err)
	rec, err := st.GetTotp(context.Background(), "admin")
	require.NoError(t, err)
	require.False(t, bytes.Contains(rec.Pending, raw))
}

func TestWrongCodeLocksLikePassword(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	good := currentCode(t, raw)
	wrong := "000000"
	if wrong == good {
		wrong = "111111"
	}
	for i := 0; i < 5; i++ {
		login := doLogin(t, h, "admin", "correct-password")
		require.Equal(t, http.StatusOK, login.Code)
		var body struct {
			Challenge string `json:"challenge"`
		}
		require.NoError(t, json.Unmarshal(login.Body.Bytes(), &body))
		got := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
			"challenge": body.Challenge,
			"code":      wrong,
		}, nil)
		require.Equal(t, http.StatusUnauthorized, got.Code)
	}
	locked := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusTooManyRequests, locked.Code)
	require.NotContains(t, locked.Body.String(), "challenge")
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 5, count)
}

func TestStockpiledChallengesStopAtLockout(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	challenges := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		login := doLogin(t, h, "admin", "correct-password")
		require.Equal(t, http.StatusOK, login.Code)
		var body struct {
			Challenge string `json:"challenge"`
		}
		require.NoError(t, json.Unmarshal(login.Body.Bytes(), &body))
		challenges = append(challenges, body.Challenge)
	}
	wrong := "000000"
	if wrong == currentCode(t, raw) {
		wrong = "111111"
	}
	for i := 0; i < 5; i++ {
		got := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
			"challenge": challenges[i],
			"code":      wrong,
		}, nil)
		require.Equal(t, http.StatusUnauthorized, got.Code)
	}
	got := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
		"challenge": challenges[5],
		"code":      currentCode(t, raw),
	}, nil)
	require.Equal(t, http.StatusTooManyRequests, got.Code, got.Body.String())
	require.Nil(t, cookieNamed(got, auth.SessionCookieName))
	count, _, err := st.GetLoginFailures(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, 5, count)
}

func TestParallelSameCodeIssuesOneSession(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	code := currentCode(t, raw)
	challenges := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		login := doLogin(t, h, "admin", "correct-password")
		require.Equal(t, http.StatusOK, login.Code)
		var body struct {
			Challenge string `json:"challenge"`
		}
		require.NoError(t, json.Unmarshal(login.Body.Bytes(), &body))
		challenges = append(challenges, body.Challenge)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, len(challenges))
	wg.Add(len(challenges))
	for i, id := range challenges {
		go func(i int, id string) {
			defer wg.Done()
			<-start
			got := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
				"challenge": id,
				"code":      code,
			}, nil)
			codes[i] = got.Code
		}(i, id)
	}
	close(start)
	wg.Wait()
	okN := 0
	for _, status := range codes {
		if status == http.StatusOK {
			okN++
		}
	}
	require.Equal(t, 1, okN, "statuses %v", codes)
}

func TestBeginRejectsWhenEnabled(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	sess := sessionFor(t, st, "admin", "admin", authz.Scope{})
	confirmUserTotp(t, st, key, "admin")
	before, err := st.GetTotp(context.Background(), "admin")
	require.NoError(t, err)
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := postJSON(t, h, "/api/v1/auth/totp/begin", map[string]string{}, sess)
	require.Equal(t, http.StatusConflict, w.Code)
	after, err := st.GetTotp(context.Background(), "admin")
	require.NoError(t, err)
	require.Equal(t, before.Secret, after.Secret)
}

func TestChallengeIsSingleUse(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	login := doLogin(t, h, "admin", "correct-password")
	var body struct {
		Challenge string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(login.Body.Bytes(), &body))
	payload := map[string]string{"challenge": body.Challenge, "code": currentCode(t, raw)}
	first := postJSON(t, h, "/api/v1/auth/login/totp", payload, nil)
	require.Equal(t, http.StatusOK, first.Code)
	second := postJSON(t, h, "/api/v1/auth/login/totp", payload, nil)
	require.Equal(t, http.StatusUnauthorized, second.Code)
}

func TestWrongPasswordDoesNotAskForTotp(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := doLogin(t, h, "admin", "wrong-password")
	require.Equal(t, http.StatusUnauthorized, w.Code)
	require.Contains(t, w.Body.String(), "invalid username or password")
	require.NotContains(t, w.Body.String(), "totp_required")
}

func TestShortCodeDoesNotBurnChallenge(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	login := doLogin(t, h, "admin", "correct-password")
	var body struct {
		Challenge string `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(login.Body.Bytes(), &body))
	short := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
		"challenge": body.Challenge,
		"code":      "12345",
	}, nil)
	require.Equal(t, http.StatusBadRequest, short.Code)
	okResp := postJSON(t, h, "/api/v1/auth/login/totp", map[string]string{
		"challenge": body.Challenge,
		"code":      currentCode(t, raw),
	}, nil)
	require.Equal(t, http.StatusOK, okResp.Code)
	require.NotNil(t, cookieNamed(okResp, auth.SessionCookieName))
}

func settingEmpty(t *testing.T, st *store.Store) {
	t.Helper()
	val, err := st.GetSetting(context.Background(), store.TotpRequiredSetting)
	if err != nil {
		require.ErrorIs(t, err, store.ErrNotFound)
	}
	require.Empty(t, val)
}

func userSession(t *testing.T, st *store.Store, username string) *auth.Session {
	t.Helper()
	sess, err := auth.CreateSession(context.Background(), st, username)
	require.NoError(t, err)
	return sess
}

func TestPolicyBlockedUntilEnrolled(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := postJSON(t, h, "/api/v1/totp/policy", map[string]bool{"required": true}, userSession(t, st, "admin"))
	require.Equal(t, http.StatusConflict, w.Code)
	require.JSONEq(t, `{"error":"management users must enroll first"}`, w.Body.String())
	settingEmpty(t, st)

	login := doLogin(t, h, "admin", "correct-password")
	require.Equal(t, http.StatusOK, login.Code)
	require.Contains(t, login.Body.String(), "csrf_token")
	require.NotNil(t, cookieNamed(login, auth.SessionCookieName))
}

func TestRequiredRoleCannotDisable(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	raw := confirmUserTotp(t, st, key, "admin")
	require.NoError(t, st.PutSetting(context.Background(), store.TotpRequiredSetting, "on"))
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := postJSON(t, h, "/api/v1/auth/totp/disable", map[string]string{
		"code": currentCode(t, raw),
	}, userSession(t, st, "admin"))
	require.Equal(t, http.StatusForbidden, w.Code)
	require.JSONEq(t, `{"error":"totp required for this role"}`, w.Body.String())
	rec, err := st.GetTotp(context.Background(), "admin")
	require.NoError(t, err)
	require.True(t, rec.Enabled)
}

func TestReadonlyKeepsOptionalTotp(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	require.NoError(t, st.PutSetting(context.Background(), store.TotpRequiredSetting, "on"))
	seedPasswordUser(t, st, "reader", "readonly", "correct-password")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := doLogin(t, h, "reader", "correct-password")
	require.Equal(t, http.StatusOK, w.Code)
	require.NotContains(t, w.Body.String(), "enrollment_required")
	require.NotNil(t, cookieNamed(w, auth.SessionCookieName))
	require.Contains(t, w.Body.String(), "csrf_token")
}

func TestReadonlyCannotSetTotpPolicy(t *testing.T) {
	st := openTestStore(t)
	seedPasswordUser(t, st, "reader", "readonly", "correct-password")
	h := NewRouter(st, RouterOptions{MasterKey: testMasterKey(t)})

	w := postJSON(t, h, "/api/v1/totp/policy", map[string]bool{"required": true}, userSession(t, st, "reader"))
	require.Equal(t, http.StatusForbidden, w.Code)
	settingEmpty(t, st)
}

func TestResetSelfRejected(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	seedPasswordUser(t, st, "ops", "ops", "correct-password")
	confirmUserTotp(t, st, key, "ops")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	admin := userSession(t, st, "admin")

	self := postJSON(t, h, "/api/v1/users/admin/totp/reset", map[string]string{}, admin)
	require.Equal(t, http.StatusBadRequest, self.Code)
	require.JSONEq(t, `{"error":"reset your own totp with a code"}`, self.Body.String())
	rec, err := st.GetTotp(context.Background(), "admin")
	require.NoError(t, err)
	require.True(t, rec.Enabled)

	other := postJSON(t, h, "/api/v1/users/ops/totp/reset", map[string]string{}, admin)
	require.Equal(t, http.StatusOK, other.Code)
	rec, err = st.GetTotp(context.Background(), "ops")
	require.NoError(t, err)
	require.False(t, rec.Enabled)
}

func TestDisableConsumesCode(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "ops", "ops", "correct-password")
	raw := confirmUserTotp(t, st, key, "ops")
	h := NewRouter(st, RouterOptions{MasterKey: key})
	code := currentCode(t, raw)

	w := postJSON(t, h, "/api/v1/auth/totp/disable", map[string]string{"code": code}, userSession(t, st, "ops"))
	require.Equal(t, http.StatusOK, w.Code)
	rec, err := st.GetTotp(context.Background(), "ops")
	require.NoError(t, err)
	require.False(t, rec.Enabled)
	for _, entry := range auditEntries(t, st) {
		require.NotContains(t, entry.Params, code)
	}
}

func TestPolicyTurnsOff(t *testing.T) {
	st := openTestStore(t)
	key := testMasterKey(t)
	seedPasswordUser(t, st, "admin", "admin", "correct-password")
	confirmUserTotp(t, st, key, "admin")
	require.NoError(t, st.PutSetting(context.Background(), store.TotpRequiredSetting, "on"))
	seedPasswordUser(t, st, "ops", "ops", "correct-password")
	h := NewRouter(st, RouterOptions{MasterKey: key})

	w := postJSON(t, h, "/api/v1/totp/policy", map[string]bool{"required": false}, userSession(t, st, "admin"))
	require.Equal(t, http.StatusOK, w.Code)
	settingEmpty(t, st)

	login := doLogin(t, h, "ops", "correct-password")
	require.Equal(t, http.StatusOK, login.Code)
	require.NotContains(t, login.Body.String(), "enrollment_required")
	cookie := cookieNamed(login, auth.SessionCookieName)
	require.NotNil(t, cookie)
	nw := httptest.NewRecorder()
	h.ServeHTTP(nw, withSession(httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil), &auth.Session{ID: cookie.Value}))
	require.Equal(t, http.StatusOK, nw.Code)
}
