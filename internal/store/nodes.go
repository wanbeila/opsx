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

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/identity"
)

// Node status values.
const (
	StatusPending = "pending"
	StatusOnline  = "online"
	StatusOffline = "offline"
	StatusStopped = "stopped"
)

// Node access modes and SSH credential persistence modes.
const (
	AccessModeAgent = "agent"
	AccessModeSSH   = "ssh"

	SSHCredentialStored    = "stored"
	SSHCredentialEphemeral = "ephemeral"
)

// NodeSSHConfig holds agentless SSH connection and deployment settings for a node.
type NodeSSHConfig struct {
	Host           string
	Port           int
	User           string
	AuthType       string
	CredentialMode string
	SecretSealed   []byte
	HostKeyFP      string
	DeployRoot     string
	JumpHost       string
	JumpPort       int
	JumpUser       string
	JumpAuthType   string
	JumpHostKeyFP  string
}

// Node is the control-plane record of a managed machine.
type Node struct {
	ID            string
	Hostname      string
	Role          pki.Role
	Group         string
	Identity      identity.Features
	CertSerial    string
	CertNotAfter  time.Time
	Status        string
	LastAddr      string
	LastSeen      *time.Time
	ClockSkew     time.Duration
	SuspectedCopy bool
	AgentVersion  string
	Outdated      bool
	CreatedAt     time.Time
	RelayGroup    string
	AccessMode    string
	SSH           NodeSSHConfig
}

// nodeColumns is the canonical column list used by node queries; it must
// stay in sync with scanNode.
const nodeColumns = `id, hostname, role, group_name, identity, cert_serial, cert_not_after,
	status, last_addr, last_seen, clock_skew, suspected_copy, agent_version, outdated, created_at, relay_group,
	access_mode, ssh_host, ssh_port, ssh_user, ssh_auth_type, ssh_credential_mode, ssh_secret_sealed, ssh_host_key_fp, deploy_root,
	ssh_jump_host, ssh_jump_port, ssh_jump_user, ssh_jump_auth_type, ssh_jump_host_key_fp`

func normalizeSSHConfig(cfg NodeSSHConfig) NodeSSHConfig {
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.AuthType == "" {
		cfg.AuthType = "key"
	}
	if cfg.CredentialMode == "" {
		cfg.CredentialMode = SSHCredentialEphemeral
	}
	if cfg.DeployRoot == "" {
		cfg.DeployRoot = "/opt/apps"
	}
	if cfg.JumpHost != "" {
		if cfg.JumpPort == 0 {
			cfg.JumpPort = 22
		}
		if cfg.JumpAuthType == "" {
			cfg.JumpAuthType = "key"
		}
	} else {
		cfg.JumpPort = 0
		cfg.JumpUser = ""
		cfg.JumpAuthType = ""
		cfg.JumpHostKeyFP = ""
	}
	if cfg.CredentialMode == SSHCredentialEphemeral || cfg.SecretSealed == nil {
		cfg.SecretSealed = []byte{}
	}
	return cfg
}

// CreateNode inserts a new node record.
func (s *Store) CreateNode(ctx context.Context, n Node) error {
	identityJSON, err := json.Marshal(n.Identity)
	if err != nil {
		return fmt.Errorf("store: marshal identity: %w", err)
	}
	if n.AccessMode == "" {
		n.AccessMode = AccessModeAgent
	}
	n.SSH = normalizeSSHConfig(n.SSH)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO nodes (`+nodeColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Hostname, string(n.Role), n.Group, string(identityJSON),
		n.CertSerial, n.CertNotAfter.UnixMilli(), n.Status, n.LastAddr, nullMS(n.LastSeen),
		int64(n.ClockSkew), boolToInt(n.SuspectedCopy), n.AgentVersion, boolToInt(n.Outdated),
		n.CreatedAt.UnixMilli(), n.RelayGroup,
		n.AccessMode, n.SSH.Host, n.SSH.Port, n.SSH.User, n.SSH.AuthType,
		n.SSH.CredentialMode, n.SSH.SecretSealed, n.SSH.HostKeyFP, n.SSH.DeployRoot,
		n.SSH.JumpHost, n.SSH.JumpPort, n.SSH.JumpUser, n.SSH.JumpAuthType, n.SSH.JumpHostKeyFP)
	if err != nil {
		return fmt.Errorf("store: create node %q: %w", n.ID, err)
	}
	return nil
}

// GetNode returns the node with the given id, or ErrNotFound.
func (s *Store) GetNode(ctx context.Context, id string) (Node, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node %q: %w", id, err)
	}
	return n, nil
}

// ListNodes returns all nodes ordered by id.
func (s *Store) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer rows.Close()
	nodes := make([]Node, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list nodes: %w", err)
		}
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	return nodes, nil
}

// SessionUpdate carries the fields refreshed on every agent session.
type SessionUpdate struct {
	Status       string
	Addr         string
	Seen         time.Time
	AgentVersion string
	Outdated     bool
}

// TouchNodeSeen refreshes last_seen and leaves status unchanged.
func (s *Store) TouchNodeSeen(ctx context.Context, id string, seen time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE nodes SET last_seen = ? WHERE id = ?`, seen.UnixMilli(), id)
	return checkUpdated(res, err, "touch node seen", id)
}

// UpdateNodeAgent records the agent version and refreshes last_seen.
// An empty version keeps the stored one. Status is left unchanged.
func (s *Store) UpdateNodeAgent(ctx context.Context, id, version string, outdated bool, seen time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET agent_version = COALESCE(NULLIF(?, ''), agent_version),
		 outdated = ?, last_seen = ? WHERE id = ?`,
		version, boolToInt(outdated), seen.UnixMilli(), id)
	return checkUpdated(res, err, "update node agent", id)
}

// SetNodeStatusIf sets status only while it is currently from.
// last_seen is left unchanged. changed is false when the row is missing
// or the status no longer matches.
func (s *Store) SetNodeStatusIf(ctx context.Context, id, from, to string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET status = ? WHERE id = ? AND status = ?`, to, id, from)
	if err != nil {
		return false, fmt.Errorf("store: set node status %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: set node status %q: %w", id, err)
	}
	return n > 0, nil
}

// UpdateNodeSession refreshes session fields. Empty Addr and AgentVersion
// values keep the previously stored values.
func (s *Store) UpdateNodeSession(ctx context.Context, id string, u SessionUpdate) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET status = ?, last_seen = ?, outdated = ?,
		 last_addr = COALESCE(NULLIF(?, ''), last_addr),
		 agent_version = COALESCE(NULLIF(?, ''), agent_version)
		 WHERE id = ?`,
		u.Status, u.Seen.UnixMilli(), boolToInt(u.Outdated), u.Addr, u.AgentVersion, id)
	return checkUpdated(res, err, "update node session", id)
}

// UpdateNodeCert records the certificate serial and expiry of a node.
func (s *Store) UpdateNodeCert(ctx context.Context, id, serial string, notAfter time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET cert_serial = ?, cert_not_after = ? WHERE id = ?`,
		serial, notAfter.UnixMilli(), id)
	return checkUpdated(res, err, "update node cert", id)
}

// ReenrollNode refreshes an existing node record when the same physical/cloud
// machine re-runs agent enrollment (reusing its node ID, history, and bindings
// instead of creating a duplicate offline ghost row). It switches access_mode
// to agent while preserving any stored SSH configuration.
func (s *Store) ReenrollNode(ctx context.Context, n Node) error {
	identityJSON, err := json.Marshal(n.Identity)
	if err != nil {
		return fmt.Errorf("store: marshal identity: %w", err)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET hostname = COALESCE(NULLIF(?, ''), hostname), role = ?, group_name = ?, relay_group = ?,
		 identity = ?, cert_serial = ?, cert_not_after = ?, status = ?,
		 agent_version = ?, access_mode = ?, suspected_copy = 0, outdated = 0
		 WHERE id = ?`,
		n.Hostname, string(n.Role), n.Group, n.RelayGroup,
		string(identityJSON), n.CertSerial, n.CertNotAfter.UnixMilli(), n.Status,
		n.AgentVersion, AccessModeAgent, n.ID)
	return checkUpdated(res, err, "reenroll node", n.ID)
}

// UpdateNodeSSH updates a node's SSH connection configuration and enforces
// field defaults and ephemeral-credential clearing.
func (s *Store) UpdateNodeSSH(ctx context.Context, id string, cfg NodeSSHConfig) error {
	cfg = normalizeSSHConfig(cfg)
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET ssh_host = ?, ssh_port = ?, ssh_user = ?, ssh_auth_type = ?,
		 ssh_credential_mode = ?, ssh_secret_sealed = ?, ssh_host_key_fp = ?, deploy_root = ?,
		 ssh_jump_host = ?, ssh_jump_port = ?, ssh_jump_user = ?, ssh_jump_auth_type = ?, ssh_jump_host_key_fp = ?
		 WHERE id = ?`,
		cfg.Host, cfg.Port, cfg.User, cfg.AuthType,
		cfg.CredentialMode, cfg.SecretSealed, cfg.HostKeyFP, cfg.DeployRoot,
		cfg.JumpHost, cfg.JumpPort, cfg.JumpUser, cfg.JumpAuthType, cfg.JumpHostKeyFP, id)
	return checkUpdated(res, err, "update node ssh", id)
}

// SetNodeAccessMode switches a node's access mode between AccessModeAgent and
// AccessModeSSH while leaving its SSH configuration intact.
func (s *Store) SetNodeAccessMode(ctx context.Context, id, mode string) error {
	if mode != AccessModeAgent && mode != AccessModeSSH {
		return fmt.Errorf("store: invalid node access mode %q", mode)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET access_mode = ? WHERE id = ?`, mode, id)
	return checkUpdated(res, err, "set node access mode", id)
}

// SetClockSkew records the measured clock skew of a node (stored in
// nanoseconds).
func (s *Store) SetClockSkew(ctx context.Context, id string, skew time.Duration) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET clock_skew = ? WHERE id = ?`, int64(skew), id)
	return checkUpdated(res, err, "set clock skew", id)
}

// MarkSuspectedCopy flags a node as a suspected clone.
func (s *Store) MarkSuspectedCopy(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE nodes SET suspected_copy = 1 WHERE id = ?`, id)
	return checkUpdated(res, err, "mark suspected copy", id)
}

// DeleteNode removes a node and its facts and adds it to the denylist, all
// in one transaction.
func (s *Store) DeleteNode(ctx context.Context, id, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: delete node %q: %w", id, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete node %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete node %q: %w", id, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM node_facts WHERE node_id = ?`, id); err != nil {
		return fmt.Errorf("store: delete node facts %q: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO node_denylist (node_id, reason, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(node_id) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at`,
		id, reason, time.Now().UnixMilli()); err != nil {
		return fmt.Errorf("store: denylist node %q: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: delete node %q: %w", id, err)
	}
	return nil
}

// IsDenied reports whether a node id is on the denylist.
func (s *Store) IsDenied(ctx context.Context, id string) (bool, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM node_denylist WHERE node_id = ?)`, id).Scan(&exists); err != nil {
		return false, fmt.Errorf("store: is denied %q: %w", id, err)
	}
	return exists != 0, nil
}

// DeniedIDs returns the set of all denylisted node ids.
func (s *Store) DeniedIDs(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id FROM node_denylist`)
	if err != nil {
		return nil, fmt.Errorf("store: denied ids: %w", err)
	}
	defer rows.Close()
	ids := make(map[string]struct{})
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: denied ids: %w", err)
		}
		ids[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: denied ids: %w", err)
	}
	return ids, nil
}

// scanNode decodes one node row. It accepts both *sql.Row and *sql.Rows.
func scanNode(row interface{ Scan(dest ...any) error }) (Node, error) {
	var n Node
	var role, identityJSON string
	var certNotAfter, createdAt, clockSkew int64
	var lastSeen sql.NullInt64
	var suspectedCopy, outdated int
	err := row.Scan(&n.ID, &n.Hostname, &role, &n.Group, &identityJSON,
		&n.CertSerial, &certNotAfter, &n.Status, &n.LastAddr, &lastSeen,
		&clockSkew, &suspectedCopy, &n.AgentVersion, &outdated, &createdAt, &n.RelayGroup,
		&n.AccessMode, &n.SSH.Host, &n.SSH.Port, &n.SSH.User, &n.SSH.AuthType,
		&n.SSH.CredentialMode, &n.SSH.SecretSealed, &n.SSH.HostKeyFP, &n.SSH.DeployRoot,
		&n.SSH.JumpHost, &n.SSH.JumpPort, &n.SSH.JumpUser, &n.SSH.JumpAuthType, &n.SSH.JumpHostKeyFP)
	if err != nil {
		return Node{}, err
	}
	n.Role = pki.Role(role)
	if err := json.Unmarshal([]byte(identityJSON), &n.Identity); err != nil {
		return Node{}, fmt.Errorf("store: unmarshal identity: %w", err)
	}
	n.CertNotAfter = time.UnixMilli(certNotAfter)
	n.CreatedAt = time.UnixMilli(createdAt)
	n.LastSeen = timeFromNull(lastSeen)
	n.ClockSkew = time.Duration(clockSkew)
	n.SuspectedCopy = suspectedCopy != 0
	n.Outdated = outdated != 0
	if n.SSH.SecretSealed == nil {
		n.SSH.SecretSealed = []byte{}
	}
	return n, nil
}
