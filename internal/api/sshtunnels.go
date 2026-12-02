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
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
)

func listSSHTunnelsHandler(mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tunnels": mgr.List(),
		})
	}
}

// createSSHTunnelHandler serves POST /api/v1/ssh-tunnels. It writes its
// own audit entry so SSH passwords, private keys, and passphrases never
// enter the audit log.
func createSSHTunnelHandler(st *store.Store, mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		var req struct {
			Name               string `json:"name"`
			SSHHost            string `json:"ssh_host"`
			SSHPort            int    `json:"ssh_port"`
			SSHUser            string `json:"ssh_user"`
			AuthType           string `json:"auth_type"`
			Password           string `json:"password"`
			PrivateKeyPEM      string `json:"private_key_pem"`
			Passphrase         string `json:"passphrase"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			RemoteBindPort     int    `json:"remote_bind_port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		view, err := mgr.Start(r.Context(), sshtunnel.StartOptions{
			Name:               req.Name,
			SSHHost:            req.SSHHost,
			SSHPort:            req.SSHPort,
			SSHUser:            req.SSHUser,
			AuthType:           req.AuthType,
			Password:           req.Password,
			PrivateKeyPEM:      req.PrivateKeyPEM,
			Passphrase:         req.Passphrase,
			HostKeyFingerprint: req.HostKeyFingerprint,
			RemoteBindPort:     req.RemoteBindPort,
			CreatedBy:          actor,
		})
		if err != nil {
			writeSSHTunnelAudit(r, st, actor, "", req.SSHHost, req.SSHPort, req.SSHUser, req.AuthType, req.RemoteBindPort, "failure")
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeSSHTunnelAudit(r, st, actor, view.ID, view.SSHHost, view.SSHPort, view.SSHUser, view.AuthType, req.RemoteBindPort, "success")
		writeJSON(w, http.StatusCreated, map[string]any{"tunnel": view})
	}
}

func deleteSSHTunnelHandler(mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		id := chi.URLParam(r, "id")
		if err := mgr.Stop(id); err != nil {
			if errors.Is(err, sshtunnel.ErrNotFound) {
				writeError(w, http.StatusNotFound, "ssh tunnel not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func writeSSHTunnelAudit(r *http.Request, st *store.Store, actor, tunnelID, host string, port int, user, authType string, remotePort int, result string) {
	params, err := json.Marshal(map[string]any{
		"ssh_host":         host,
		"ssh_port":         port,
		"ssh_user":         user,
		"auth_type":        authType,
		"remote_bind_port": remotePort,
	})
	if err != nil {
		params = []byte("{}")
	}
	target := tunnelID
	if target == "" {
		target = host
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "sshtunnel.create",
		TargetType: "sshtunnel",
		TargetID:   target,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write sshtunnel audit", "error", err)
	}
}
