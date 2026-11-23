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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

const vendorRole = "vendor"

var (
	// ErrVendorExpiryRequired means a vendor account was requested without
	// an expiry time.
	ErrVendorExpiryRequired = errors.New("厂商账号必须有到期时间")
	// ErrVendorExpired means the vendor account can no longer log in.
	ErrVendorExpired = errors.New("厂商协助账号已到期")
	// ErrVendorNeedsTOTP is the existing second-factor error. Login must
	// not issue a full session until TOTP enrollment is finished.
	ErrVendorNeedsTOTP = errors.New("请先在网页「个人安全」绑定 TOTP")
	// ErrVendorApproval means no matching vendor.assist approval was given.
	ErrVendorApproval = errors.New("需要 vendor.assist 批准")
	// ErrVendorNeedsRecorder means account creation or a vendor session
	// was attempted without a session recorder.
	ErrVendorNeedsRecorder = errors.New("厂商协助需要会话录像")
	// ErrVendorDialback means the request asked for a path back to the vendor.
	ErrVendorDialback = errors.New("不提供连回厂商的通道")
)

// Recorder is the terminal session recorder. The terminal plan supplies
// the implementation. This package only calls the interface.
type Recorder interface {
	Open(sessionID, nodeID, actor string) error
	Append(sessionID string, p []byte) error
	Close(sessionID string) error
}

// CreateVendorAccount opens a time-limited vendor user after a second
// person has approved vendor.assist. The signature has no address: this
// function does not dial out. A nil recorder refuses the account.
func CreateVendorAccount(ctx context.Context, st *store.Store, rec Recorder, approvalID, actor, username string, expires time.Time) error {
	if expires.IsZero() {
		return ErrVendorExpiryRequired
	}
	if rec == nil {
		return ErrVendorNeedsRecorder
	}
	if err := consumeVendorApproval(ctx, st, approvalID, actor, username); err != nil {
		return err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("auth: vendor password: %w", err)
	}
	user := store.User{
		Username:     username,
		PasswordHash: raw[:],
		Role:         vendorRole,
		CreatedAt:    time.Now(),
		Scope:        authz.Scope{},
		ExpiresAt:    &expires,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		return err
	}
	return nil
}

// LoginVendor is the login-path check that runs before a session is
// issued. A non-vendor user returns (nil, nil). An expired vendor account
// returns ErrVendorExpired and drops that user's sessions. A vendor who
// has not enrolled TOTP returns ErrVendorNeedsTOTP and no session.
func LoginVendor(ctx context.Context, st *store.Store, username string) (*Session, error) {
	exp, err := st.UserExpiresAt(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if exp == nil {
		return nil, nil
	}
	if !exp.After(time.Now()) {
		if err := st.DeleteLoginSessionsForUser(ctx, username); err != nil {
			return nil, err
		}
		return nil, ErrVendorExpired
	}
	totp, err := st.GetTotp(ctx, username)
	if err != nil {
		return nil, err
	}
	if !totp.Enabled {
		return nil, ErrVendorNeedsTOTP
	}
	return nil, nil
}

// DecodeVendorRequest rejects a body that names callback_url or any URL
// field. dialer is accepted so tests can prove this function never dials.
// It is intentionally unused: there is no path that opens a connection.
func DecodeVendorRequest(body []byte, dialer *net.Dialer) error {
	// Hold the injected dialer and do not call Dial, DialContext, or Control.
	_ = dialer
	if len(body) == 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return fmt.Errorf("auth: vendor request: %w", err)
	}
	if err := rejectVendorURLFields(raw); err != nil {
		return err
	}
	return nil
}

func rejectVendorURLFields(raw map[string]json.RawMessage) error {
	for key, val := range raw {
		if vendorURLKey(key) {
			return ErrVendorDialback
		}
		var text string
		if err := json.Unmarshal(val, &text); err == nil && vendorURLValue(text) {
			return ErrVendorDialback
		}
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(val, &nested); err == nil && nested != nil {
			if err := rejectVendorURLFields(nested); err != nil {
				return err
			}
		}
	}
	return nil
}

func vendorURLKey(key string) bool {
	name := strings.ToLower(strings.TrimSpace(key))
	return name == "callback_url" || name == "url" || strings.HasSuffix(name, "_url") || strings.Contains(name, "callback")
}

func vendorURLValue(text string) bool {
	parsed, err := url.Parse(strings.TrimSpace(text))
	if err != nil {
		return false
	}
	return parsed.Scheme != "" && parsed.Host != ""
}

// OpenVendorSession hands a vendor terminal session to the recorder. The
// terminal layer is not linked yet; this only calls the interface.
func OpenVendorSession(ctx context.Context, st *store.Store, rec Recorder, sessionID, nodeID, username string) error {
	if rec == nil {
		return ErrVendorNeedsRecorder
	}
	exp, err := st.UserExpiresAt(ctx, username)
	if err != nil {
		return err
	}
	if exp == nil || !exp.After(time.Now()) {
		return ErrVendorExpired
	}
	return rec.Open(sessionID, nodeID, username)
}

func consumeVendorApproval(ctx context.Context, st *store.Store, approvalID, actor, username string) error {
	if approvalID == "" {
		return ErrVendorApproval
	}
	rec, err := st.GetApproval(ctx, approvalID)
	if err != nil {
		return ErrVendorApproval
	}
	now := time.Now()
	if rec.Operation != "vendor.assist" || rec.Status != "approved" || rec.Requester != actor || rec.Payload != username || rec.Approver == "" || rec.Approver == actor || !rec.ExpiresAt.After(now) {
		return ErrVendorApproval
	}
	if err := st.ConsumeApproval(ctx, approvalID, actor, "vendor.assist", username, now); err != nil {
		return ErrVendorApproval
	}
	return nil
}
