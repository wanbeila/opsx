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

package artifact

import (
	"errors"
	"net/http"
	"strings"
)

// downloadPathPrefix is the rooted subtree under which artifact bytes are
// served. The server mounts Handler() at this prefix on the root mux.
const downloadPathPrefix = "/api/v1/artifacts/"

// Handler returns an http.Handler serving GET /api/v1/artifacts/{sha256}.
//
// Admission mirrors the WebSocket gateway: a verified client certificate is
// mandatory (the control plane runs TLS with VerifyClientCertIfGiven, so a
// request reaching HTTP without verified chains presented no certificate).
// The sha256 path segment must be a canonical 64-character lowercase hex
// digest; anything else is a 400. A well-formed but unknown digest is a 404.
// Existing artifacts are streamed with http.ServeContent, which provides
// native Range / If-Range support for resumable downloads.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A verified client certificate is required. With
		// VerifyClientCertIfGiven a presented-but-invalid certificate
		// already fails the TLS handshake; reaching HTTP without verified
		// chains means the client sent none.
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sha := strings.TrimPrefix(r.URL.Path, downloadPathPrefix)
		if !validSHA256(sha) {
			http.Error(w, "invalid sha256", http.StatusBadRequest)
			return
		}

		f, meta, err := s.Open(sha)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer f.Close()

		// ServeContent handles Range, If-Range and conditional requests.
		// A zero modtime simply omits Last-Modified.
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, meta.Name, meta.CreatedAt, f)
	})
}
