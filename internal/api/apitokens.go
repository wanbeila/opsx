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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/store"
)

type apiTokenCreateRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	ExpiresAt string `json:"expires_at"`
}

func createAPITokenHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req apiTokenCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		if req.Scope != store.APITokenScopeWrite &&
			req.Scope != store.APITokenScopeRead &&
			req.Scope != store.APITokenScopeStoreSubmit {
			writeError(w, http.StatusBadRequest, "scope must be metrics.write, metrics.read, or store.submit")
			return
		}
		exp, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil || !exp.After(time.Now()) {
			writeError(w, http.StatusBadRequest, "expires_at must be a future RFC3339 time")
			return
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			writeError(w, http.StatusInternalServerError, "generate token")
			return
		}
		token := hex.EncodeToString(raw)
		idRaw := make([]byte, 16)
		if _, err := rand.Read(idRaw); err != nil {
			writeError(w, http.StatusInternalServerError, "generate token")
			return
		}
		id := hex.EncodeToString(idRaw)
		sum := sha256.Sum256([]byte(token))
		if err := st.CreateAPIToken(r.Context(), id, req.Name, hex.EncodeToString(sum[:]), req.Scope, exp); err != nil {
			writeError(w, http.StatusInternalServerError, "store token")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"id": id, "name": req.Name, "scope": req.Scope,
			"expires_at": exp.Format(time.RFC3339), "token": token,
		})
	}
}

func listAPITokensHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListAPITokens(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list tokens")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, map[string]any{
				"id": row.ID, "name": row.Name, "scope": row.Scope,
				"expires_at": row.ExpiresAt.Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func deleteAPITokenHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := st.DeleteAPIToken(r.Context(), chi.URLParam(r, "id"))
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "token not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "delete token")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// bearerScope returns the scope of a valid unexpired bearer token.
// missing and expired tokens are unauthorized. The body is not read.
func bearerScope(r *http.Request, st *store.Store) (string, int) {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || h[:len(prefix)] != prefix {
		return "", http.StatusUnauthorized
	}
	sum := sha256.Sum256([]byte(h[len(prefix):]))
	_, scope, exp, err := st.LookupAPIToken(r.Context(), hex.EncodeToString(sum[:]))
	if err != nil || !exp.After(time.Now()) {
		return "", http.StatusUnauthorized
	}
	return scope, 0
}
