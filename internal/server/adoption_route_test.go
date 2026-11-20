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

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestServerListsAdoptions(t *testing.T) {
	srv, err := New(context.Background(), testOptions(t))
	require.NoError(t, err)
	t.Cleanup(func() { srv.Close() })

	ctx := context.Background()
	require.NoError(t, srv.store.CreateUser(ctx, store.User{
		Username:     "admin",
		PasswordHash: []byte("x"),
		Role:         "admin",
		CreatedAt:    time.Now(),
	}))
	sess, err := auth.CreateSession(ctx, srv.store, "admin")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/adoptions", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	srv.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), `"adoptions"`)
}
