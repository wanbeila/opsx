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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCreateVendorAccountWithDefaultAuditRecorder(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	h := NewRouter(st, RouterOptions{})
	sess := newSession(t, st)

	// Create and approve a vendor.assist request by a second person.
	now := time.Now()
	require.NoError(t, st.CreateApproval(ctx, "appr-vendor-1", "vendor.assist", "vendor-alice", sess.Username, now))
	require.NoError(t, st.ApproveApproval(ctx, "appr-vendor-1", "sec-approver", now))

	// Default VendorRecorder is nil, so handler uses auditVendorRecorder and succeeds.
	prevRec := VendorRecorder
	VendorRecorder = nil
	t.Cleanup(func() { VendorRecorder = prevRec })

	payload, err := json.Marshal(map[string]any{
		"username":    "vendor-alice",
		"password":    "StrongVendor!2026",
		"expires_at":  time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"approval_id": "appr-vendor-1",
	})
	require.NoError(t, err)

	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/vendor-accounts", bytes.NewReader(payload)), sess)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	u, err := st.GetUser(ctx, "vendor-alice")
	require.NoError(t, err)
	require.Equal(t, "vendor", u.Role)
	exp, err := st.UserExpiresAt(ctx, "vendor-alice")
	require.NoError(t, err)
	require.NotNil(t, exp)
}
