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

package enroll

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
)

// maxJoinBody is the maximum accepted size of a join request body.
const maxJoinBody = 64 << 10 // 64 KiB

// Handler returns the HTTP handler serving the agent enrollment endpoints:
//
//	GET  /api/v1/agent/ca   - the CA certificate in PEM format
//	POST /api/v1/agent/join - agent join (body limited to 64 KiB)
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/agent/ca", s.handleCA)
	mux.HandleFunc("POST /api/v1/agent/join", s.handleJoin)
	return mux
}

// handleCA serves the CA certificate so agents can pin it at join time.
func (s *Service) handleCA(w http.ResponseWriter, _ *http.Request) {
	if s.CA == nil {
		http.Error(w, "CA not configured", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.CA.CertPEM())
}

// handleJoin decodes a join request and runs the join flow. Token errors
// always produce the same 401 body so the reason (expired, used, wrong
// secret, unknown) is not leaked.
func (s *Service) handleJoin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJoinBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var req JoinRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	resp, err := s.Join(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidToken):
			http.Error(w, "invalid join token", http.StatusUnauthorized)
		case errors.Is(err, ErrBadCSR):
			http.Error(w, "bad CSR", http.StatusBadRequest)
		case errors.Is(err, ErrBadRole):
			http.Error(w, "invalid join role", http.StatusBadRequest)
		case errors.Is(err, ErrRelayGroupMissing):
			slog.Warn("enroll: join relay group missing", "err", err)
			http.Error(w, "relay group not found", http.StatusConflict)
		default:
			slog.Error("enroll: join", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
