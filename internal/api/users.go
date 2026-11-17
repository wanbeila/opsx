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
	"net/http"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
)

// roleAdmin is the only role in M1: the management UI is admin-only.
// The role column exists so later milestones can add scoped roles
// without a schema change.
const roleAdmin = "admin"

// userView is the public JSON shape of a user. The password hash is
// never exposed.
type userView struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

// writeUser sends u as a userView JSON response with the given status.
func writeUser(w http.ResponseWriter, status int, u store.User) {
	writeJSON(w, status, userView{Username: u.Username, Role: u.Role})
}

// sessionUser loads the user row behind the authenticated session. It
// returns auth.ErrSessionInvalid when the request carries no session and
// store.ErrNotFound when the account was removed after login.
func sessionUser(r *http.Request, st *store.Store) (store.User, error) {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		return store.User{}, auth.ErrSessionInvalid
	}
	return st.GetUser(r.Context(), sess.Username)
}
