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
	"errors"
	"testing"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// stubRecorder is a non-nil recorder so Task 1 tests do not trip the
// missing-recorder refusal. It records nothing and dials nothing.
type stubRecorder struct{}

func (stubRecorder) Open(string, string, string) error { return nil }
func (stubRecorder) Append(string, []byte) error       { return nil }
func (stubRecorder) Close(string) error                { return nil }

func grantVendorApproval(t *testing.T, st *store.Store, id, actor, username string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	if err := st.CreateApproval(ctx, id, "vendor.assist", username, actor, now); err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if err := st.ApproveApproval(ctx, id, "secadmin", now); err != nil {
		t.Fatalf("approve: %v", err)
	}
}

func TestVendorAccountExpires(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	const username = "vendor-expired"
	grantVendorApproval(t, st, "ap-exp", "admin", username)
	expires := time.Now().Add(-time.Nanosecond)
	if err := CreateVendorAccount(ctx, st, stubRecorder{}, "ap-exp", "admin", username, expires); err != nil {
		t.Fatalf("CreateVendorAccount: %v", err)
	}
	sess, err := CreateSession(ctx, st, username)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	got, err := LoginVendor(ctx, st, username)
	if err == nil || err.Error() != "厂商协助账号已到期" {
		t.Fatalf("LoginVendor() = (%v, %v), want 厂商协助账号已到期", got, err)
	}
	if got != nil && got.Purpose == "full" {
		t.Fatal("expired vendor login issued a full session")
	}
	if _, err := GetSession(ctx, st, sess.ID); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSession existing = %v, want session invalid", err)
	}
}

func TestVendorAssistNeedsApproval(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	before, err := st.CountUsers(ctx)
	if err != nil {
		t.Fatalf("count users: %v", err)
	}
	err = CreateVendorAccount(ctx, st, stubRecorder{}, "", "admin", "vendor-none", time.Now().Add(time.Hour))
	if err == nil {
		t.Fatal("CreateVendorAccount empty approval succeeded")
	}
	after, err := st.CountUsers(ctx)
	if err != nil {
		t.Fatalf("count users: %v", err)
	}
	if after != before {
		t.Fatalf("users = %d, want %d", after, before)
	}
	if _, err := st.GetUser(ctx, "vendor-none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetUser = %v, want not found", err)
	}
}

func TestVendorRequiresExpiry(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	err := CreateVendorAccount(ctx, st, stubRecorder{}, "ap-zero", "admin", "vendor-zero", time.Time{})
	if err == nil || err.Error() != "厂商账号必须有到期时间" {
		t.Fatalf("CreateVendorAccount zero expiry = %v, want 厂商账号必须有到期时间", err)
	}
}

func TestVendorNeedsTOTP(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	const username = "vendor-totp"
	grantVendorApproval(t, st, "ap-totp", "admin", username)
	if err := CreateVendorAccount(ctx, st, stubRecorder{}, "ap-totp", "admin", username, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateVendorAccount: %v", err)
	}
	sess, err := LoginVendor(ctx, st, username)
	if err == nil || err.Error() != "请先在网页「个人安全」绑定 TOTP" {
		t.Fatalf("LoginVendor() = (%v, %v), want 请先在网页「个人安全」绑定 TOTP", sess, err)
	}
	if sess != nil && sess.Purpose == "full" {
		t.Fatal("vendor without TOTP received a full session")
	}
}
