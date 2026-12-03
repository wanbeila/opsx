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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newTestService builds a Service backed by a fresh store in a temporary
// directory and a fresh CA.
func newTestService(t *testing.T) (*Service, *store.Store, *pki.CA) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	ca, err := pki.NewCA(time.Now())
	require.NoError(t, err)
	return &Service{Store: st, CA: ca, Now: time.Now, CertTTL: 0}, st, ca
}

// newTestServer wraps newTestService in an httptest server.
func newTestServer(t *testing.T) (*httptest.Server, *Service, *store.Store, *pki.CA) {
	t.Helper()
	svc, st, ca := newTestService(t)
	srv := httptest.NewServer(svc.Handler())
	t.Cleanup(srv.Close)
	return srv, svc, st, ca
}

// newTestCSR generates a fresh node key and a valid DER CSR for it.
func newTestCSR(t *testing.T) []byte {
	t.Helper()
	key, err := pki.NewNodeKey()
	require.NoError(t, err)
	csr, err := pki.NewCSR(key)
	require.NoError(t, err)
	return csr
}

// testIdentity builds identity features unique to the given hostname.
func testIdentity(hostname string) identity.Features {
	return identity.Features{
		MachineID:   "machine-" + hostname,
		MACs:        []string{"aa:bb:cc:dd:ee:01"},
		Hostname:    hostname,
		DiskSerials: []string{"disk-" + hostname},
	}
}

// postJoin sends a join request and returns the response with its body
// fully read.
func postJoin(t *testing.T, srv *httptest.Server, req JoinRequest) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	resp, err := http.Post(srv.URL+"/api/v1/agent/join", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, data
}

// joinOK performs a join expected to succeed and decodes the response.
func joinOK(t *testing.T, srv *httptest.Server, token string, f identity.Features) JoinResponse {
	t.Helper()
	resp, body := postJoin(t, srv, JoinRequest{
		Token:        token,
		CSR:          newTestCSR(t),
		Identity:     f,
		AgentVersion: "0.1.0",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", body)
	var jr JoinResponse
	require.NoError(t, json.Unmarshal(body, &jr))
	return jr
}

func TestJoinIssuesCertAndCreatesNode(t *testing.T) {
	srv, svc, st, ca := newTestServer(t)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "group-a", 0)
	require.NoError(t, err)

	features := testIdentity("node-1")
	resp, body := postJoin(t, srv, JoinRequest{
		Token:        token,
		CSR:          newTestCSR(t),
		Identity:     features,
		AgentVersion: "0.1.0",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", body)

	var jr JoinResponse
	require.NoError(t, json.Unmarshal(body, &jr))
	require.NotEmpty(t, jr.NodeID)
	require.Empty(t, jr.Warnings)

	// The node ID is a UUIDv7.
	u, err := uuid.Parse(jr.NodeID)
	require.NoError(t, err)
	require.Equal(t, uuid.Version(7), u.Version())

	// The certificate parses and verifies against the CA.
	cert, err := pki.ParseCertPEM(jr.Cert)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)
	require.Equal(t, jr.NodeID, cert.Subject.CommonName)
	require.Equal(t, []string{"agent"}, cert.Subject.OrganizationalUnit)

	// The node record is pending, in the token's group, with the identity
	// and certificate metadata recorded.
	node, err := st.GetNode(ctx, jr.NodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusPending, node.Status)
	require.Equal(t, "group-a", node.Group)
	require.Equal(t, pki.RoleAgent, node.Role)
	require.Equal(t, "node-1", node.Hostname)
	require.Equal(t, features, node.Identity)
	require.Equal(t, "0.1.0", node.AgentVersion)
	require.Equal(t, cert.SerialNumber.String(), node.CertSerial)
	require.True(t, cert.NotAfter.Equal(node.CertNotAfter),
		"cert NotAfter %v != stored %v", cert.NotAfter, node.CertNotAfter)
}

func TestJoinTokenSingleUse(t *testing.T) {
	srv, svc, _, _ := newTestServer(t)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	first := joinOK(t, srv, token, testIdentity("node-1"))
	require.NotEmpty(t, first.NodeID)

	// A second join with the same token must fail, even with a fresh CSR.
	resp, body := postJoin(t, srv, JoinRequest{
		Token:    token,
		CSR:      newTestCSR(t),
		Identity: testIdentity("node-2"),
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, "invalid join token", strings.TrimSpace(string(body)))
}

func TestJoinRejectsBadCSRWithoutBurningToken(t *testing.T) {
	srv, svc, _, _ := newTestServer(t)
	ctx := context.Background()

	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	resp, body := postJoin(t, srv, JoinRequest{
		Token:    token,
		CSR:      []byte("junk"),
		Identity: testIdentity("node-1"),
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "body: %s", body)

	// The token must still be usable with a valid CSR.
	jr := joinOK(t, srv, token, testIdentity("node-1"))
	require.NotEmpty(t, jr.NodeID)
}

func TestJoinWarnsOnDuplicateIdentity(t *testing.T) {
	srv, svc, _, _ := newTestServer(t)
	ctx := context.Background()

	features := identity.Features{
		MachineID: "same-machine-id",
		MACs:      []string{"aa:bb:cc:dd:ee:01"},
		Hostname:  "clone-1",
	}
	token1, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)
	first := joinOK(t, srv, token1, features)
	require.Empty(t, first.Warnings)

	token2, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)
	clone := features
	clone.Hostname = "clone-2"
	resp, body := postJoin(t, srv, JoinRequest{
		Token:    token2,
		CSR:      newTestCSR(t),
		Identity: clone,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "body: %s", body)

	var jr JoinResponse
	require.NoError(t, json.Unmarshal(body, &jr))
	require.NotEmpty(t, jr.Warnings)
	warning := strings.Join(jr.Warnings, "\n")
	require.Contains(t, warning, "systemd-machine-id-setup")
	require.Contains(t, warning, first.NodeID)
	require.Contains(t, warning, "clone-1")
	require.Contains(t, warning, "machine-id")
}

func TestJoinErrorsDoNotLeakReason(t *testing.T) {
	srv, svc, _, _ := newTestServer(t)
	ctx := context.Background()

	base := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return base }
	expired, err := svc.CreateToken(ctx, "default", time.Minute)
	require.NoError(t, err)
	svc.Now = func() time.Time { return base.Add(2 * time.Minute) }

	// A well-formed token whose secret was altered.
	wrongSecretToken, err := svc.CreateToken(ctx, "default", time.Hour)
	require.NoError(t, err)
	id, secret, ok := strings.Cut(wrongSecretToken, ".")
	require.True(t, ok)
	replacement := byte('A')
	if secret[0] == 'A' {
		replacement = 'B'
	}
	wrongSecret := id + "." + string(replacement) + secret[1:]

	for name, token := range map[string]string{
		"expired":      expired,
		"wrong secret": wrongSecret,
	} {
		t.Run(name, func(t *testing.T) {
			resp, body := postJoin(t, srv, JoinRequest{
				Token:    token,
				CSR:      newTestCSR(t),
				Identity: testIdentity("node-1"),
			})
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			require.Equal(t, "invalid join token", strings.TrimSpace(string(body)))
		})
	}
}

func TestJoinRejectsMalformedToken(t *testing.T) {
	srv, _, _, _ := newTestServer(t)

	validID := "0123456789abcdef"
	validSecret := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, token := range []string{
		"no-dot",
		"",
		validID,                                 // missing secret part
		validID + ".short",                      // secret too short
		"nothexnothex0000." + validSecret,       // id is not hex
		validID + "." + strings.Repeat("!", 43), // secret is not base64url
	} {
		t.Run(token, func(t *testing.T) {
			resp, body := postJoin(t, srv, JoinRequest{
				Token:    token,
				CSR:      newTestCSR(t),
				Identity: testIdentity("node-1"),
			})
			require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			require.Equal(t, "invalid join token", strings.TrimSpace(string(body)))
		})
	}
}

func TestCreateTokenDefaultTTL(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return now }

	token, err := svc.CreateToken(ctx, "group-a", 0)
	require.NoError(t, err)

	id, secret, ok := strings.Cut(token, ".")
	require.True(t, ok)
	require.Len(t, id, 16)
	require.Len(t, secret, 43)

	// Only sha256(secret) is stored: consuming with that hash succeeds and
	// the stored expiry is exactly now + DefaultTokenTTL.
	hash := sha256.Sum256([]byte(secret))
	got, err := st.ConsumeJoinToken(ctx, id, hash[:], now, "probe-node")
	require.NoError(t, err)
	require.True(t, got.ExpiresAt.Equal(now.Add(DefaultTokenTTL)),
		"ExpiresAt %v != now+1h %v", got.ExpiresAt, now.Add(DefaultTokenTTL))
	require.Equal(t, "group-a", got.Group)

	// An explicit TTL is honored.
	token2, err := svc.CreateToken(ctx, "group-b", 5*time.Minute)
	require.NoError(t, err)
	id2, secret2, ok := strings.Cut(token2, ".")
	require.True(t, ok)
	hash2 := sha256.Sum256([]byte(secret2))
	got2, err := st.ConsumeJoinToken(ctx, id2, hash2[:], now, "probe-node-2")
	require.NoError(t, err)
	require.True(t, got2.ExpiresAt.Equal(now.Add(5*time.Minute)),
		"ExpiresAt %v != now+5m %v", got2.ExpiresAt, now.Add(5*time.Minute))

	// Token creation works without a CA (CLI-only use case).
	svc.CA = nil
	_, err = svc.CreateToken(ctx, "group-c", 0)
	require.NoError(t, err)
}

func TestCAEndpointServesPEM(t *testing.T) {
	srv, _, _, ca := newTestServer(t)

	resp, err := http.Get(srv.URL + "/api/v1/agent/ca")
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "application/x-pem-file", resp.Header.Get("Content-Type"))
	cert, err := pki.ParseCertPEM(body)
	require.NoError(t, err)
	require.Equal(t, pki.Fingerprint(ca.Cert), pki.Fingerprint(cert))
}

func TestJoinRejectsOversizedBody(t *testing.T) {
	srv, _, _, _ := newTestServer(t)

	body := bytes.Repeat([]byte("a"), maxJoinBody+1)
	resp, err := http.Post(srv.URL+"/api/v1/agent/join", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
}

func TestJoinAcceptsBodyAtLimit(t *testing.T) {
	srv, _, _, _ := newTestServer(t)

	// A valid JSON document padded with whitespace to exactly 64 KiB must
	// be accepted (and then fail on the malformed token, not on size).
	payload, err := json.Marshal(JoinRequest{Token: "no-dot"})
	require.NoError(t, err)
	padding := bytes.Repeat([]byte(" "), maxJoinBody-len(payload))
	resp, err := http.Post(srv.URL+"/api/v1/agent/join", "application/json",
		bytes.NewReader(append(padding, payload...)))
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestJoinReturnsRelayAddresses(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	require.NoError(t, st.UpsertRelayGroup(ctx, store.RelayGroup{Name: "edge", Addresses: []string{"10.0.0.5:7443"}}))
	token, err := svc.IssueToken(ctx, TokenSpec{Group: "default", Role: "agent", RelayGroup: "edge"})
	require.NoError(t, err)
	jr, err := svc.Join(ctx, JoinRequest{Token: token, CSR: newTestCSR(t), Identity: testIdentity("n1"), AgentVersion: "0.1.0"})
	require.NoError(t, err)
	require.Equal(t, []string{"10.0.0.5:7443"}, jr.Relays)
	node, err := st.GetNode(ctx, jr.NodeID)
	require.NoError(t, err)
	require.Equal(t, "edge", node.RelayGroup)
}

func TestJoinRelayRole(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()
	token, err := svc.IssueToken(ctx, TokenSpec{Group: "default", Role: "relay"})
	require.NoError(t, err)
	jr, err := svc.Join(ctx, JoinRequest{Token: token, CSR: newTestCSR(t), Identity: testIdentity("relay-1"), AgentVersion: "0.1.0"})
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(jr.Cert)
	require.NoError(t, err)
	require.Equal(t, []string{"relay"}, cert.Subject.OrganizationalUnit)
}

func TestJoinKeepsTokenWhenRelayGroupMissing(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	require.NoError(t, st.UpsertRelayGroup(ctx, store.RelayGroup{Name: "edge", Addresses: []string{"10.0.0.5:7443"}}))
	token, err := svc.IssueToken(ctx, TokenSpec{Group: "default", Role: "agent", RelayGroup: "edge"})
	require.NoError(t, err)
	require.NoError(t, st.DeleteRelayGroup(ctx, "edge"))
	_, err = svc.Join(ctx, JoinRequest{Token: token, CSR: newTestCSR(t), Identity: testIdentity("n2"), AgentVersion: "0.1.0"})
	require.ErrorIs(t, err, ErrRelayGroupMissing)
	id, _, _ := strings.Cut(token, ".")
	got, err := st.GetJoinToken(ctx, id)
	require.NoError(t, err)
	require.Nil(t, got.UsedAt)
}

func TestJoinRejectsUnknownRoleWithoutConsuming(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	token, err := svc.IssueToken(ctx, TokenSpec{Group: "default", Role: "agent"})
	require.NoError(t, err)
	id, _, _ := strings.Cut(token, ".")
	_, err = st.DB().ExecContext(ctx, `UPDATE join_tokens SET role = 'gateway' WHERE id = ?`, id)
	require.NoError(t, err)
	_, err = svc.Join(ctx, JoinRequest{Token: token, CSR: newTestCSR(t), Identity: testIdentity("bad-role"), AgentVersion: "0.1.0"})
	require.ErrorIs(t, err, ErrBadRole)
	got, err := st.GetJoinToken(ctx, id)
	require.NoError(t, err)
	require.Nil(t, got.UsedAt)
}

func TestJoinBadSecretHidesMissingRelayGroup(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()
	require.NoError(t, st.UpsertRelayGroup(ctx, store.RelayGroup{Name: "edge", Addresses: []string{"10.0.0.5:7443"}}))
	token, err := svc.IssueToken(ctx, TokenSpec{Group: "default", Role: "agent", RelayGroup: "edge"})
	require.NoError(t, err)
	require.NoError(t, st.DeleteRelayGroup(ctx, "edge"))
	id, secret, _ := strings.Cut(token, ".")
	bad := id + "." + strings.Repeat("A", len(secret))
	_, err = svc.Join(ctx, JoinRequest{Token: bad, CSR: newTestCSR(t), Identity: testIdentity("bad-secret"), AgentVersion: "0.1.0"})
	require.ErrorIs(t, err, ErrInvalidToken)
}

func TestJoinReusesExistingNodeOnSameMachineReenroll(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()

	feat := testIdentity("VM-8-6-ubuntu")
	tok1, err := svc.CreateToken(ctx, "cloud", 0)
	require.NoError(t, err)
	jr1, err := svc.Join(ctx, JoinRequest{
		Token:        tok1,
		CSR:          newTestCSR(t),
		Identity:     feat,
		AgentVersion: "0.1.0",
	})
	require.NoError(t, err)
	require.Empty(t, jr1.Warnings)

	// Simulate the host going offline and re-running SSH bootstrap / join.
	require.NoError(t, st.UpdateNodeSession(ctx, jr1.NodeID, store.SessionUpdate{
		Status: store.StatusOffline,
		Seen:   time.Now(),
	}))
	oldNode, err := st.GetNode(ctx, jr1.NodeID)
	require.NoError(t, err)

	tok2, err := svc.CreateToken(ctx, "prod", 0)
	require.NoError(t, err)
	jr2, err := svc.Join(ctx, JoinRequest{
		Token:        tok2,
		CSR:          newTestCSR(t),
		Identity:     feat,
		AgentVersion: "0.2.0",
	})
	require.NoError(t, err)
	require.Empty(t, jr2.Warnings)
	require.Equal(t, jr1.NodeID, jr2.NodeID, "re-enrolling the exact same offline machine must reuse its node ID")

	nodes, err := st.ListNodes(ctx)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "prod", nodes[0].Group)
	require.Equal(t, "0.2.0", nodes[0].AgentVersion)
	require.NotEqual(t, oldNode.CertSerial, nodes[0].CertSerial)
}

func TestEnrollJoinReusesExistingOnlineSSHNode(t *testing.T) {
	t.Run("match by IP on online SSH node", func(t *testing.T) {
		svc, st, _ := newTestService(t)
		ctx := context.Background()

		sshNode := store.Node{
			ID:         "ssh-node-01",
			Hostname:   "ssh-alias-01",
			Role:       pki.RoleAgent,
			Group:      "prod",
			Identity:   identity.Features{Hostname: "ssh-alias-01"},
			CertSerial: "",
			Status:     store.StatusOnline,
			LastAddr:   "10.0.0.55",
			CreatedAt:  time.Now(),
			AccessMode: store.AccessModeSSH,
			SSH: store.NodeSSHConfig{
				Host:           "10.0.0.55",
				Port:           2222,
				User:           "ops",
				AuthType:       "password",
				CredentialMode: store.SSHCredentialStored,
				SecretSealed:   []byte("sealed-ssh-secret"),
				HostKeyFP:      "SHA256:sshfp01",
				DeployRoot:     "/srv/apps",
			},
		}
		require.NoError(t, st.CreateNode(ctx, sshNode))

		tok, err := svc.CreateToken(ctx, "prod", 0)
		require.NoError(t, err)

		joined, err := svc.Join(ctx, JoinRequest{
			Token: tok,
			CSR:   newTestCSR(t),
			Identity: identity.Features{
				MachineID: "real-machine-id",
				Hostname:  "ubuntu-real-host",
				MACs:      []string{"aa:bb:cc:dd:ee:55"},
				IPs:       []string{"10.0.0.55/24"},
			},
			AgentVersion: "0.2.0",
		})
		require.NoError(t, err)
		require.Equal(t, sshNode.ID, joined.NodeID)

		nodes, err := st.ListNodes(ctx)
		require.NoError(t, err)
		require.Len(t, nodes, 1)
		node := nodes[0]
		require.Equal(t, sshNode.ID, node.ID)
		require.Equal(t, store.AccessModeAgent, node.AccessMode)
		require.NotEmpty(t, node.CertSerial)
		require.Equal(t, "real-machine-id", node.Identity.MachineID)
		require.Equal(t, "10.0.0.55", node.SSH.Host)
		require.Equal(t, 2222, node.SSH.Port)
		require.Equal(t, "ops", node.SSH.User)
		require.Equal(t, []byte("sealed-ssh-secret"), node.SSH.SecretSealed)
		require.Equal(t, "/srv/apps", node.SSH.DeployRoot)
	})

	t.Run("match by hostname on online SSH node", func(t *testing.T) {
		svc, st, _ := newTestService(t)
		ctx := context.Background()

		sshNode := store.Node{
			ID:         "ssh-node-02",
			Hostname:   "edge-host-02",
			Role:       pki.RoleAgent,
			Group:      "prod",
			Identity:   identity.Features{Hostname: "edge-host-02"},
			CertSerial: "",
			Status:     store.StatusOnline,
			LastAddr:   "10.0.0.66",
			CreatedAt:  time.Now(),
			AccessMode: store.AccessModeSSH,
			SSH: store.NodeSSHConfig{
				Host: "10.0.0.66",
				Port: 22,
				User: "root",
			},
		}
		require.NoError(t, st.CreateNode(ctx, sshNode))

		tok, err := svc.CreateToken(ctx, "prod", 0)
		require.NoError(t, err)

		joined, err := svc.Join(ctx, JoinRequest{
			Token: tok,
			CSR:   newTestCSR(t),
			Identity: identity.Features{
				MachineID: "real-machine-id-2",
				Hostname:  "edge-host-02",
			},
			AgentVersion: "0.2.0",
		})
		require.NoError(t, err)
		require.Equal(t, sshNode.ID, joined.NodeID)

		nodes, err := st.ListNodes(ctx)
		require.NoError(t, err)
		require.Len(t, nodes, 1)
		require.Equal(t, store.AccessModeAgent, nodes[0].AccessMode)
		require.NotEmpty(t, nodes[0].CertSerial)
		require.Equal(t, "10.0.0.66", nodes[0].SSH.Host)
	})

	t.Run("does not match SSH node in different group", func(t *testing.T) {
		svc, st, _ := newTestService(t)
		ctx := context.Background()

		sshNode := store.Node{
			ID:         "ssh-node-other-group",
			Hostname:   "shared-host",
			Role:       pki.RoleAgent,
			Group:      "staging",
			Identity:   identity.Features{Hostname: "shared-host"},
			CertSerial: "",
			Status:     store.StatusOnline,
			CreatedAt:  time.Now(),
			AccessMode: store.AccessModeSSH,
			SSH: store.NodeSSHConfig{
				Host: "10.0.0.77",
				Port: 22,
				User: "root",
			},
		}
		require.NoError(t, st.CreateNode(ctx, sshNode))

		tok, err := svc.CreateToken(ctx, "prod", 0)
		require.NoError(t, err)

		joined, err := svc.Join(ctx, JoinRequest{
			Token: tok,
			CSR:   newTestCSR(t),
			Identity: identity.Features{
				MachineID: "other-machine-id",
				Hostname:  "shared-host",
				IPs:       []string{"10.0.0.77"},
			},
			AgentVersion: "0.2.0",
		})
		require.NoError(t, err)
		require.NotEqual(t, sshNode.ID, joined.NodeID)

		nodes, err := st.ListNodes(ctx)
		require.NoError(t, err)
		require.Len(t, nodes, 2)
	})
}
