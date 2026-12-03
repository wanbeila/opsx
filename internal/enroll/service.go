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

// Package enroll implements the control-plane side of agent enrollment:
// one-time join tokens, the join service and its HTTP endpoints.
package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrBadCSR is returned when the submitted CSR cannot be parsed or fails
// validation. It is reported before the join token is consumed.
var ErrBadCSR = errors.New("bad CSR")

// ErrRelayGroupMissing means the token names a relay group that is gone.
// The token is not consumed.
var ErrRelayGroupMissing = errors.New("relay group not found")

// ErrBadRole means the token's role is neither agent nor relay. The token
// is not consumed.
var ErrBadRole = errors.New("invalid join role")

// Service implements agent enrollment on the control plane.
type Service struct {
	Store   *store.Store
	CA      *pki.CA          // may be nil when only creating tokens
	Now     func() time.Time // nil means time.Now
	CertTTL time.Duration    // 0 means pki.NodeCertTTL
}

// now returns the current time according to the service clock.
func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// certTTL returns the effective node certificate validity period.
func (s *Service) certTTL() time.Duration {
	if s.CertTTL > 0 {
		return s.CertTTL
	}
	return pki.NodeCertTTL
}

// JoinRequest is the body of an agent join request.
type JoinRequest struct {
	Token        string            `json:"token"`
	CSR          []byte            `json:"csr"`
	Identity     identity.Features `json:"identity"`
	AgentVersion string            `json:"agent_version"`
}

// JoinResponse is returned to a successfully joined agent. Cert is the
// PEM-encoded node certificate.
type JoinResponse struct {
	NodeID   string   `json:"node_id"`
	Cert     []byte   `json:"cert"`
	Warnings []string `json:"warnings"`
	Relays   []string `json:"relays"`
}

// Join enrolls an agent: it validates the token format and the CSR, consumes
// the one-time token, signs a node certificate and creates a pending node
// record whose group comes from the token. Duplicate identity features only
// produce warnings; clones are allowed to join.
func (s *Service) Join(ctx context.Context, req JoinRequest) (JoinResponse, error) {
	// 1. Parse the token format (no side effects).
	id, secretHash, err := parseToken(req.Token)
	if err != nil {
		return JoinResponse{}, err
	}

	// 2. Validate the CSR before consuming the token so a malformed
	// request does not burn a one-time token.
	if err := validateCSR(req.CSR); err != nil {
		return JoinResponse{}, err
	}

	// 3. Read the token before consuming it. A relay group that no longer
	// exists must not burn the one-time token.
	tok, err := s.Store.GetJoinToken(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return JoinResponse{}, ErrInvalidToken
		}
		return JoinResponse{}, err
	}
	now := s.now()
	if !secretMatches(tok.SecretHash, secretHash) || tok.UsedAt != nil || !tok.ExpiresAt.After(now) {
		return JoinResponse{}, ErrInvalidToken
	}
	var relays []string
	if tok.RelayGroup != "" {
		g, err := s.Store.GetRelayGroup(ctx, tok.RelayGroup)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return JoinResponse{}, ErrRelayGroupMissing
			}
			return JoinResponse{}, err
		}
		relays = g.Addresses
	}
	role := pki.Role(tok.Role)
	if role == "" {
		role = pki.RoleAgent
	}
	if role != pki.RoleAgent && role != pki.RoleRelay {
		return JoinResponse{}, ErrBadRole
	}

	// 4. Determine the node ID: if an offline/stopped/pending node matches
	// the exact same machine, or an existing SSH-only node in the same group
	// is transitioning to agent mode, reuse its node ID in place instead of
	// spawning duplicate rows.
	reenrollID, err := s.findReenrollNode(ctx, role, tok.Group, req.Identity)
	if err != nil {
		return JoinResponse{}, err
	}
	nodeID := reenrollID
	if nodeID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return JoinResponse{}, fmt.Errorf("enroll: generate node id: %w", err)
		}
		nodeID = u.String()
	}

	// 5. Consume the token atomically.
	tok, err = s.Store.ConsumeJoinToken(ctx, id, secretHash, now, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrTokenInvalid) {
			return JoinResponse{}, ErrInvalidToken
		}
		return JoinResponse{}, err
	}

	// 6. Sign the node certificate.
	if s.CA == nil {
		return JoinResponse{}, errors.New("enroll: CA is not configured")
	}
	cert, err := s.CA.SignNode(req.CSR, nodeID, role, s.certTTL(), now)
	if err != nil {
		return JoinResponse{}, fmt.Errorf("enroll: sign node certificate: %w", err)
	}

	// 7. Create or refresh the node record; the group comes from the token.
	nodeRec := store.Node{
		ID:           nodeID,
		Hostname:     req.Identity.Hostname,
		Role:         role,
		Group:        tok.Group,
		RelayGroup:   tok.RelayGroup,
		Identity:     req.Identity,
		CertSerial:   cert.SerialNumber.String(),
		CertNotAfter: cert.NotAfter,
		Status:       store.StatusPending,
		AgentVersion: req.AgentVersion,
		CreatedAt:    now,
	}
	if reenrollID != "" {
		if err := s.Store.ReenrollNode(ctx, nodeRec); err != nil {
			return JoinResponse{}, fmt.Errorf("enroll: reenroll node: %w", err)
		}
	} else {
		if err := s.Store.CreateNode(ctx, nodeRec); err != nil {
			return JoinResponse{}, fmt.Errorf("enroll: create node: %w", err)
		}
	}

	// 8. Warn about identity features shared with other existing nodes.
	warnings, err := s.duplicateWarnings(ctx, nodeID, req.Identity)
	if err != nil {
		return JoinResponse{}, err
	}

	return JoinResponse{
		NodeID:   nodeID,
		Cert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		Warnings: warnings,
		Relays:   relays,
	}, nil
}

// findReenrollNode returns the ID of an existing node to reuse in place:
//  1. A non-online node belonging to the exact same machine (same role,
//     machine-id, hostname, and intersecting NIC MACs). Cloned VMs with a
//     different hostname or active online agent nodes are never matched so
//     clone detection continues to warn cleanly.
//  2. An existing SSH-only node (AccessModeSSH and empty CertSerial) in the
//     same group, even when StatusOnline (test-ssh marks SSH nodes online
//     without an agent), matched by MachineID, Hostname, or SSH.Host IP.
func (s *Service) findReenrollNode(ctx context.Context, role pki.Role, group string, f identity.Features) (string, error) {
	hasMachineID := strings.TrimSpace(f.MachineID) != ""
	hasHostname := strings.TrimSpace(f.Hostname) != ""
	if !hasMachineID && !hasHostname && len(f.IPs) == 0 {
		return "", nil
	}
	nodes, err := s.Store.ListNodes(ctx)
	if err != nil {
		return "", err
	}

	// Pass 1: exact same non-online machine re-enrollment.
	if hasMachineID && hasHostname {
		for _, n := range nodes {
			if n.Role != role || n.Status == store.StatusOnline {
				continue
			}
			if n.Identity.MachineID != f.MachineID || n.Hostname != f.Hostname {
				continue
			}
			if len(n.Identity.MACs) > 0 && len(f.MACs) > 0 && !slicesIntersect(n.Identity.MACs, f.MACs) {
				continue
			}
			denied, derr := s.Store.IsDenied(ctx, n.ID)
			if derr != nil {
				return "", derr
			}
			if denied {
				continue
			}
			return n.ID, nil
		}
	}

	// Pass 2: existing SSH-only node (no agent cert yet) in the same group
	// upgrading from ssh → agent mode, including StatusOnline SSH nodes.
	for _, n := range nodes {
		if n.Role != role || n.Group != group {
			continue
		}
		if n.AccessMode != store.AccessModeSSH || n.CertSerial != "" {
			continue
		}
		matched := (n.Identity.MachineID != "" && hasMachineID && n.Identity.MachineID == f.MachineID) ||
			(n.Hostname != "" && hasHostname && n.Hostname == f.Hostname) ||
			sshHostMatchesFeatures(n.SSH.Host, f)
		if !matched {
			continue
		}
		denied, derr := s.Store.IsDenied(ctx, n.ID)
		if derr != nil {
			return "", derr
		}
		if denied {
			continue
		}
		return n.ID, nil
	}
	return "", nil
}

func sshHostMatchesFeatures(sshHost string, f identity.Features) bool {
	host := strings.TrimSpace(sshHost)
	if host == "" {
		return false
	}
	if f.Hostname != "" && strings.EqualFold(host, strings.TrimSpace(f.Hostname)) {
		return true
	}
	hostIP := net.ParseIP(host)
	for _, raw := range f.IPs {
		addr := strings.TrimSpace(raw)
		if ipOnly, _, ok := strings.Cut(addr, "/"); ok {
			addr = strings.TrimSpace(ipOnly)
		}
		if addr == "" {
			continue
		}
		if strings.EqualFold(addr, host) {
			return true
		}
		if hostIP != nil {
			if ip := net.ParseIP(addr); ip != nil && ip.Equal(hostIP) {
				return true
			}
		}
	}
	return false
}

func slicesIntersect(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, v := range a {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	for _, v := range b {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}

// validateCSR parses and checks a DER-encoded CSR. It mirrors the checks
// performed by pki.CA.SignNode so invalid CSRs are rejected before the join
// token is consumed.
func secretMatches(stored, got []byte) bool {
	return len(stored) == len(got) && subtle.ConstantTimeCompare(stored, got) == 1
}

func validateCSR(csrDER []byte) error {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return fmt.Errorf("%w: parse: %v", ErrBadCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("%w: signature: %v", ErrBadCSR, err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return fmt.Errorf("%w: key must be ECDSA P-256", ErrBadCSR)
	}
	return nil
}

// duplicateWarnings builds one warning per existing node whose identity
// features overlap with the joining node's. The joining node itself (already
// stored) is excluded.
func (s *Service) duplicateWarnings(ctx context.Context, selfID string, f identity.Features) ([]string, error) {
	nodes, err := s.Store.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, n := range nodes {
		if n.ID == selfID {
			continue
		}
		dups := identity.Duplicates(n.Identity, f)
		if len(dups) == 0 {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"身份特征与节点 %s（%s）重复：%s；如为模板克隆，请在本机执行 systemd-machine-id-setup 后重新加入",
			n.ID, n.Hostname, strings.Join(dups, "、")))
	}
	return warnings, nil
}
