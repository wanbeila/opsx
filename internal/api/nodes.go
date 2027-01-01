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
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/store"
)

// nodeSSHView is the sanitized API view of a node's SSH configuration.
// Raw passwords, private keys, passphrases, and sealed ciphertext bytes
// are never included.
type nodeSSHView struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	AuthType       string `json:"auth_type"`
	CredentialMode string `json:"credential_mode"`
	HasCredential  bool   `json:"has_credential"`
	HostKeyFP      string `json:"host_key_fp"`
	DeployRoot     string `json:"deploy_root"`
	JumpHost       string `json:"jump_host,omitempty"`
	JumpPort       int    `json:"jump_port,omitempty"`
	JumpUser       string `json:"jump_user,omitempty"`
	JumpAuthType   string `json:"jump_auth_type,omitempty"`
	JumpHostKeyFP  string `json:"jump_host_key_fp,omitempty"`
}

// nodeView is the JSON representation of a node in management API
// responses. Times are RFC3339; last_seen is null while the node has
// never connected.
type nodeView struct {
	ID            string            `json:"id"`
	Hostname      string            `json:"hostname"`
	Role          string            `json:"role"`
	Group         string            `json:"group"`
	Identity      identity.Features `json:"identity"`
	Status        string            `json:"status"`
	AgentVersion  string            `json:"agent_version"`
	Outdated      bool              `json:"outdated"`
	LastAddr      string            `json:"last_addr"`
	LastSeen      *time.Time        `json:"last_seen"`
	ClockSkewMS   int64             `json:"clock_skew_ms"`
	SuspectedCopy bool              `json:"suspected_copy"`
	CertSerial    string            `json:"cert_serial"`
	CertNotAfter  time.Time         `json:"cert_not_after"`
	CreatedAt     time.Time         `json:"created_at"`
	AccessMode    string            `json:"access_mode"`
	SSH           *nodeSSHView      `json:"ssh,omitempty"`
}

// newNodeView converts a stored node to its API representation.
func newNodeView(n store.Node) nodeView {
	accessMode := n.AccessMode
	if accessMode == "" {
		accessMode = store.AccessModeAgent
	}
	var sshView *nodeSSHView
	if accessMode == store.AccessModeSSH || n.SSH.Host != "" {
		sshView = &nodeSSHView{
			Host:           n.SSH.Host,
			Port:           n.SSH.Port,
			User:           n.SSH.User,
			AuthType:       n.SSH.AuthType,
			CredentialMode: n.SSH.CredentialMode,
			HasCredential:  len(n.SSH.SecretSealed) > 0,
			HostKeyFP:      n.SSH.HostKeyFP,
			DeployRoot:     n.SSH.DeployRoot,
			JumpHost:       n.SSH.JumpHost,
			JumpPort:       n.SSH.JumpPort,
			JumpUser:       n.SSH.JumpUser,
			JumpAuthType:   n.SSH.JumpAuthType,
			JumpHostKeyFP:  n.SSH.JumpHostKeyFP,
		}
	}
	return nodeView{
		ID:            n.ID,
		Hostname:      n.Hostname,
		Role:          string(n.Role),
		Group:         n.Group,
		Identity:      n.Identity,
		Status:        n.Status,
		AgentVersion:  n.AgentVersion,
		Outdated:      n.Outdated,
		LastAddr:      n.LastAddr,
		LastSeen:      n.LastSeen,
		ClockSkewMS:   n.ClockSkew.Milliseconds(),
		SuspectedCopy: n.SuspectedCopy,
		CertSerial:    n.CertSerial,
		CertNotAfter:  n.CertNotAfter,
		CreatedAt:     n.CreatedAt,
		AccessMode:    accessMode,
		SSH:           sshView,
	}
}

// listNodesHandler serves GET /api/v1/nodes. The optional status and group
// query parameters filter the list by exact match; without them every
// node is returned, ordered by id.
func listNodesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes, err := st.ListNodes(r.Context())
		if err != nil {
			slog.Error("api: list nodes", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		status := r.URL.Query().Get("status")
		group := r.URL.Query().Get("group")
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		views := make([]nodeView, 0, len(nodes))
		for _, n := range nodes {
			if status != "" && n.Status != status {
				continue
			}
			if group != "" && n.Group != group {
				continue
			}
			if !authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Group: n.Group}) {
				continue
			}
			views = append(views, newNodeView(n))
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": views})
	}
}

// getNodeHandler serves GET /api/v1/nodes/{id}: the node's host identity,
// online status and agent version. Unknown ids yield 404.
func getNodeHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		writeJSON(w, http.StatusOK, newNodeView(n))
	}
}

// deleteNodeHandler serves DELETE /api/v1/nodes/{id}. It removes the node
// and denylists it so it cannot silently rejoin; the optional reason query
// parameter is recorded on the denylist entry. Success yields 204, unknown
// ids 404.
//
// The AuditLog middleware already records node.delete for this route; the
// handler must not write an audit entry itself.
func deleteNodeHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		reason := r.URL.Query().Get("reason")
		if reason == "" {
			reason = "deleted via management API"
		}
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: delete node", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		err = st.DeleteNode(r.Context(), id, reason)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: delete node", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// nodeInstalledAppView is the JSON representation of one application instance
// installed or pushed onto a node.
type nodeInstalledAppView struct {
	DeploymentID    string         `json:"deployment_id"`
	Instance        string         `json:"instance"`
	PackageID       string         `json:"package_id"`
	AppName         string         `json:"app_name"`
	CurrentVersion  string         `json:"current_version"`
	PreviousVersion string         `json:"previous_version,omitempty"`
	PendingVersion  string         `json:"pending_version,omitempty"`
	Runtime         string         `json:"runtime"`
	Status          string         `json:"status"`
	ReleaseDir      string         `json:"release_dir,omitempty"`
	Params          map[string]any `json:"params,omitempty"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// nodeInstalledAppsHandler serves GET /api/v1/nodes/{id}/installed-apps.
func nodeInstalledAppsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		apps, err := st.ListNodeInstalledApps(r.Context(), id)
		if err != nil {
			slog.Error("api: list node installed apps", "node_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]nodeInstalledAppView, 0, len(apps))
		for _, a := range apps {
			views = append(views, nodeInstalledAppView{
				DeploymentID:    a.DeploymentID,
				Instance:        a.Instance,
				PackageID:       a.PackageID,
				AppName:         a.AppName,
				CurrentVersion:  a.CurrentVersion,
				PreviousVersion: a.PreviousVersion,
				PendingVersion:  a.PendingVersion,
				Runtime:         a.Runtime,
				Status:          a.Status,
				ReleaseDir:      a.ReleaseDir,
				Params:          parseSafeStoredParams(a.Values),
				UpdatedAt:       a.UpdatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": views})
	}
}

// hideOutOfScope writes 404 when group is outside the session user's
// scope. It returns false when the response is already written.
func hideOutOfScope(w http.ResponseWriter, r *http.Request, st *store.Store, group string) bool {
	allowed, ok := scopeAllows(w, r, st, authz.Resource{Group: group})
	if !ok {
		return false
	}
	if !allowed {
		writeError(w, http.StatusNotFound, "node not found")
		return false
	}
	return true
}
