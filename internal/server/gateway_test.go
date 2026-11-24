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
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// testAgentVersion is the version reported by test agents.
const testAgentVersion = "0.1.0"

// testAgent is an enrolled node with everything needed to connect as it:
// private key, certificate, client TLS config and (after connect) the live
// yamux session, ControlService client and a fake AgentService server.
type testAgent struct {
	nodeID   string
	hostname string
	key      *ecdsa.PrivateKey
	cert     *x509.Certificate
	tlsCfg   *tls.Config

	// Fields of the most recent connection.
	sess    *yamux.Session
	cc      *grpc.ClientConn
	control agentv1.ControlServiceClient
	agent   agentv1.AgentServiceServer
}

// testNode enrolls a fresh node directly through enroll.Service and builds
// the client TLS config pinned to the server's site CA.
func testNode(t *testing.T, srv *Server) *testAgent {
	t.Helper()
	ctx := context.Background()
	svc := &enroll.Service{Store: srv.store, CA: srv.ca}

	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)
	key, err := pki.NewNodeKey()
	require.NoError(t, err)
	csr, err := pki.NewCSR(key)
	require.NoError(t, err)

	hostname := "node-" + uuid.NewString()
	resp, err := svc.Join(ctx, enroll.JoinRequest{
		Token: token,
		CSR:   csr,
		Identity: identity.Features{
			MachineID:   "machine-" + hostname,
			MACs:        []string{"aa:bb:cc:dd:ee:01"},
			Hostname:    hostname,
			DiskSerials: []string{"disk-" + hostname},
		},
		AgentVersion: testAgentVersion,
	})
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(resp.Cert)
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(srv.ca.Cert)
	return &testAgent{
		nodeID:   resp.NodeID,
		hostname: hostname,
		key:      key,
		cert:     cert,
		tlsCfg: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{cert.Raw},
				PrivateKey:  key,
			}},
		},
	}
}

// connect dials the gateway and wires up both gRPC directions: a
// ControlService client towards the server and a fake AgentService server
// (only GetFacts implemented) on the client yamux session.
func (ta *testAgent) connect(t *testing.T, srv *Server) {
	t.Helper()
	sess, err := wire.Dial(context.Background(), "https://"+srv.Addr(), ta.tlsCfg, testAgentVersion)
	require.NoError(t, err)
	cc, err := wire.ClientConn(sess)
	require.NoError(t, err)
	agentSrv := grpc.NewServer()
	agent := ta.agent
	if agent == nil {
		agent = &fakeAgentService{hostname: ta.hostname}
	}
	agentv1.RegisterAgentServiceServer(agentSrv, agent)
	go func() { _ = agentSrv.Serve(sess) }()
	t.Cleanup(func() {
		agentSrv.Stop()
		cc.Close()
		sess.Close()
	})
	ta.sess = sess
	ta.cc = cc
	ta.control = agentv1.NewControlServiceClient(cc)
}

// fakeAgentService implements only GetFacts, returning a fixed hostname.
type fakeAgentService struct {
	agentv1.UnimplementedAgentServiceServer
	hostname  string
	reloadErr error
	reloaded  chan *agentv1.ScrapeTargets
	relays    chan []string
}

func (f *fakeAgentService) GetFacts(context.Context, *agentv1.FactsRequest) (*agentv1.Facts, error) {
	return &agentv1.Facts{Hostname: f.hostname}, nil
}

func (f *fakeAgentService) SetRelays(_ context.Context, req *agentv1.RelayList) (*agentv1.Ack, error) {
	if f.relays != nil {
		f.relays <- append([]string(nil), req.GetAddresses()...)
	}
	return &agentv1.Ack{}, nil
}

func (f *fakeAgentService) ReloadScrapeTargets(_ context.Context, req *agentv1.ScrapeTargets) (*agentv1.Ack, error) {
	if f.reloaded != nil {
		f.reloaded <- proto.Clone(req).(*agentv1.ScrapeTargets)
	}
	if f.reloadErr != nil {
		return nil, f.reloadErr
	}
	return &agentv1.Ack{}, nil
}

// requireNodeStatus polls until the node reaches the wanted status.
func requireNodeStatus(t *testing.T, srv *Server, nodeID, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		n, err := srv.store.GetNode(context.Background(), nodeID)
		return err == nil && n.Status == want
	}, 2*time.Second, 20*time.Millisecond, "node %s never reached status %q", nodeID, want)
}

func TestConnectRequiresClientCert(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	// Trust the CA but present no client certificate.
	tlsCfg := &tls.Config{RootCAs: caPool(t, srv), MinVersion: tls.VersionTLS13}
	_, err := wire.Dial(context.Background(), "https://"+srv.Addr(), tlsCfg, testAgentVersion)
	var he *wire.HandshakeError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusUnauthorized, he.StatusCode)
}

func TestConnectRejectsDeniedNode(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	require.NoError(t, srv.store.DeleteNode(context.Background(), ta.nodeID, "test revocation"))

	_, err := wire.Dial(context.Background(), "https://"+srv.Addr(), ta.tlsCfg, testAgentVersion)
	var he *wire.HandshakeError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusForbidden, he.StatusCode)
	require.Contains(t, he.Message, "node revoked")
}

func TestConnectRejectsMajorProtoMismatch(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)

	// wire.Dial always sends proto=1.0, so build the URL by hand.
	url := fmt.Sprintf("https://%s%s?proto=2.0&agent=%s", srv.Addr(), wire.WSPath, testAgentVersion)
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: ta.tlsCfg}}
	_, resp, err := websocket.Dial(context.Background(), url, &websocket.DialOptions{HTTPClient: httpClient})
	require.Error(t, err)
	require.NotNil(t, resp)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "unsupported major version")
}

func TestHelloMarksOnline(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	resp, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	require.Equal(t, ta.nodeID, resp.NodeId)
	require.Equal(t, srv.opts.Version, resp.ServerVersion)
	require.False(t, resp.Outdated)

	require.Eventually(t, func() bool {
		n, err := srv.store.GetNode(context.Background(), ta.nodeID)
		return err == nil && n.Status == store.StatusOnline && n.AgentVersion == testAgentVersion
	}, 2*time.Second, 20*time.Millisecond)
}

func TestAllowlistReportedOnHello(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	_, ok, err := srv.store.GetNodePolicySummary(context.Background(), ta.nodeID)
	require.NoError(t, err)
	require.False(t, ok, "a hello without a policy must not invent an allowlist")

	_, err = ta.control.Hello(context.Background(), &agentv1.HelloRequest{
		AgentVersion: testAgentVersion,
		Policy: &agentv1.PolicySummary{
			Mode:              "manage",
			ReadonlyAllowlist: []string{"df", "free"},
		},
	})
	require.NoError(t, err)
	sum, ok, err := srv.store.GetNodePolicySummary(context.Background(), ta.nodeID)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []string{"df", "free"}, sum.ReadonlyAllowlist)
	require.Equal(t, "manage", sum.Mode)
}

func TestAbruptDisconnectMarksOffline(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOnline)

	// Drop the underlying session without an orderly shutdown.
	require.NoError(t, ta.sess.Close())
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOffline)
}

func TestShuttingDownMarksStopped(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)

	agentTime := time.Now().Add(5 * time.Second) // deliberately skewed clock
	hb, err := ta.control.Heartbeat(context.Background(), &agentv1.HeartbeatRequest{
		AgentTime:    timestamppb.New(agentTime),
		ShuttingDown: true,
	})
	require.NoError(t, err)
	require.NotNil(t, hb.ServerTime)

	require.NoError(t, ta.sess.Close())
	requireNodeStatus(t, srv, ta.nodeID, store.StatusStopped)

	n, err := srv.store.GetNode(context.Background(), ta.nodeID)
	require.NoError(t, err)
	require.InDelta(t, float64(5*time.Second), float64(n.ClockSkew), float64(time.Second))
}

func TestSameIPReconnectReplacesSession(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	require.Eventually(t, func() bool {
		_, ok := srv.Session(ta.nodeID)
		return ok
	}, 2*time.Second, 20*time.Millisecond)
	first, _ := srv.Session(ta.nodeID)
	firstClientSess := ta.sess

	// Reconnect with the same certificate from the same (loopback) address.
	ta.connect(t, srv)

	require.Eventually(t, func() bool {
		current, ok := srv.Session(ta.nodeID)
		return ok && current != first
	}, 2*time.Second, 20*time.Millisecond, "registry must point at the new session")

	select {
	case <-first.Closed():
	case <-time.After(2 * time.Second):
		t.Fatal("first session was not closed after replacement")
	}
	require.Eventually(t, firstClientSess.IsClosed, 2*time.Second, 20*time.Millisecond)

	// The new session is fully usable.
	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOnline)
}

func TestRevocationClosesLiveSession(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOnline)

	require.NoError(t, srv.store.DeleteNode(context.Background(), ta.nodeID, "test revocation"))
	select {
	case <-ta.sess.CloseChan():
	case <-time.After(1 * time.Second):
		t.Fatal("client session was not closed within 1s of revocation")
	}
}

func TestReportFactsStoresAndHistory(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	facts := &agentv1.Facts{Hostname: ta.hostname, Os: "linux", CpuCores: 4}
	_, err := ta.control.ReportFacts(ctx, facts)
	require.NoError(t, err)
	_, err = ta.control.ReportFacts(ctx, facts) // identical: no new history entry
	require.NoError(t, err)

	changed := proto.Clone(facts).(*agentv1.Facts)
	changed.CpuCores = 8
	_, err = ta.control.ReportFacts(ctx, changed)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		history, err := srv.store.FactsHistory(ctx, ta.nodeID)
		return err == nil && len(history) == 2
	}, 2*time.Second, 20*time.Millisecond)

	blob, err := srv.store.GetFacts(ctx, ta.nodeID)
	require.NoError(t, err)
	var stored agentv1.Facts
	require.NoError(t, proto.Unmarshal(blob, &stored))
	require.Equal(t, ta.hostname, stored.Hostname)
	require.Equal(t, int32(8), stored.CpuCores)
}

func TestRenewCertificateRejectsDifferentKey(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	otherKey, err := pki.NewNodeKey()
	require.NoError(t, err)
	csr, err := pki.NewCSR(otherKey)
	require.NoError(t, err)

	_, err = ta.control.RenewCertificate(context.Background(), &agentv1.RenewRequest{CsrDer: csr})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestRenewCertificateUpdatesNode(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	ctx := context.Background()

	csr, err := pki.NewCSR(ta.key) // same key as the session certificate
	require.NoError(t, err)
	resp, err := ta.control.RenewCertificate(ctx, &agentv1.RenewRequest{CsrDer: csr})
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(resp.CertDer)
	require.NoError(t, err)
	require.Equal(t, ta.nodeID, cert.Subject.CommonName)
	require.True(t, cert.PublicKey.(*ecdsa.PublicKey).Equal(ta.key.Public()))

	n, err := srv.store.GetNode(ctx, ta.nodeID)
	require.NoError(t, err)
	require.Equal(t, cert.SerialNumber.String(), n.CertSerial)
	require.Equal(t, cert.NotAfter.UnixMilli(), n.CertNotAfter.UnixMilli())
}

func TestServerCanCallAgent(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)

	var sess *Session
	require.Eventually(t, func() bool {
		var ok bool
		sess, ok = srv.Session(ta.nodeID)
		return ok
	}, 2*time.Second, 20*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	facts, err := sess.Agent.GetFacts(ctx, &agentv1.FactsRequest{})
	require.NoError(t, err)
	require.Equal(t, ta.hostname, facts.Hostname)
}

func TestHeartbeatAfterDisconnectDoesNotRevive(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ta := testNode(t, srv)
	ta.connect(t, srv)
	_, err := ta.control.Hello(context.Background(), &agentv1.HelloRequest{AgentVersion: testAgentVersion})
	require.NoError(t, err)

	var live *Session
	require.Eventually(t, func() bool {
		var ok bool
		live, ok = srv.Session(ta.nodeID)
		return ok
	}, 2*time.Second, 20*time.Millisecond)

	require.NoError(t, ta.sess.Close())
	requireNodeStatus(t, srv, ta.nodeID, store.StatusOffline)

	_, err = (&controlService{srv: srv, sess: live}).Heartbeat(context.Background(), &agentv1.HeartbeatRequest{
		AgentTime: timestamppb.Now(),
	})
	require.NoError(t, err)
	n, err := srv.store.GetNode(context.Background(), ta.nodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusOffline, n.Status)
}

func TestOrphanedOnlineNodeGoesOffline(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	ctx := context.Background()
	stale := time.Now().Add(-time.Minute)
	fresh := time.Now()
	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID: "orphan", Hostname: "orphan", Role: pki.RoleAgent,
		Status: store.StatusOnline, LastSeen: &stale, CreatedAt: time.Now(),
		CertNotAfter: time.Now().Add(time.Hour),
	}))
	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID: "fresh", Hostname: "fresh", Role: pki.RoleAgent,
		Status: store.StatusOnline, LastSeen: &fresh, CreatedAt: time.Now(),
		CertNotAfter: time.Now().Add(time.Hour),
	}))
	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID: "stopped", Hostname: "stopped", Role: pki.RoleAgent,
		Status: store.StatusStopped, LastSeen: &stale, CreatedAt: time.Now(),
		CertNotAfter: time.Now().Add(time.Hour),
	}))

	requireNodeStatus(t, srv, "orphan", store.StatusOffline)
	orphan, err := srv.store.GetNode(ctx, "orphan")
	require.NoError(t, err)
	require.NotNil(t, orphan.LastSeen)
	require.Equal(t, stale.UnixMilli(), orphan.LastSeen.UnixMilli())

	// Waiting for the orphan can take longer than the miss window, so
	// refresh the live row and run one sweep directly.
	require.NoError(t, srv.store.UpdateNodeSession(ctx, "fresh", store.SessionUpdate{
		Status: store.StatusOnline,
		Seen:   time.Now(),
	}))
	srv.sweepOrphanedOnline()
	freshNode, err := srv.store.GetNode(ctx, "fresh")
	require.NoError(t, err)
	require.Equal(t, store.StatusOnline, freshNode.Status)
	stopped, err := srv.store.GetNode(ctx, "stopped")
	require.NoError(t, err)
	require.Equal(t, store.StatusStopped, stopped.Status)
}

func TestFollowerDoesNotMarkOrphanOffline(t *testing.T) {
	srv := startTestServer(t, testOptions(t))
	srv.leader.Store(false)
	ctx := context.Background()
	stale := time.Now().Add(-time.Minute)
	require.NoError(t, srv.store.CreateNode(ctx, store.Node{
		ID: "orphan", Hostname: "orphan", Role: pki.RoleAgent,
		Status: store.StatusOnline, LastSeen: &stale, CreatedAt: time.Now(),
		CertNotAfter: time.Now().Add(time.Hour),
	}))

	time.Sleep(2 * srv.offlineAfter())
	srv.sweepOrphanedOnline()
	n, err := srv.store.GetNode(ctx, "orphan")
	require.NoError(t, err)
	require.Equal(t, store.StatusOnline, n.Status)

	srv.leader.Store(true)
	srv.sweepOrphanedOnline()
	requireNodeStatus(t, srv, "orphan", store.StatusOffline)
}
