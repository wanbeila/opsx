//go:build e2e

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

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// restoreAgentVersion is the version reported by the test agent.
const restoreAgentVersion = "0.1.0"

// restoreAgent is an enrolled node that connects with the PKI material
// written by agent.Join. The same key/certificate pair is reused across
// reconnects, so a restored control plane must accept it without a re-join.
type restoreAgent struct {
	nodeID   string
	hostname string
	tlsCfg   *tls.Config

	// Fields of the most recent connection.
	sess     *yamux.Session
	cc       *grpc.ClientConn
	control  agentv1.ControlServiceClient
	agentSrv *grpc.Server
}

// newRestoreAgent builds the client TLS config from the original node key,
// node certificate and pinned CA on disk.
func newRestoreAgent(t *testing.T, pkiDir, nodeID, hostname string) *restoreAgent {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CAFile))
	require.NoError(t, err)
	caCert, err := pki.ParseCertPEM(caPEM)
	require.NoError(t, err)
	certPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CertFile))
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(certPEM)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.KeyFile))
	require.NoError(t, err)
	key, err := pki.ParseKeyPEM(keyPEM)
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	ta := &restoreAgent{
		nodeID:   nodeID,
		hostname: hostname,
		tlsCfg: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{cert.Raw},
				PrivateKey:  key,
			}},
		},
	}
	t.Cleanup(ta.close)
	return ta
}

// connect dials the gateway and wires up both gRPC directions, mirroring
// the gateway tests' testAgent.connect.
func (ta *restoreAgent) connect(t *testing.T, base string) {
	t.Helper()
	sess, err := wire.Dial(context.Background(), base, ta.tlsCfg, restoreAgentVersion)
	require.NoError(t, err)
	cc, err := wire.ClientConn(sess)
	require.NoError(t, err)
	agentSrv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(agentSrv, &restoreFakeAgentService{hostname: ta.hostname})
	go func() { _ = agentSrv.Serve(sess) }()
	ta.sess = sess
	ta.cc = cc
	ta.agentSrv = agentSrv
	ta.control = agentv1.NewControlServiceClient(cc)
}

// close tears down the current connection, if any. It is safe to call
// more than once.
func (ta *restoreAgent) close() {
	if ta.agentSrv != nil {
		ta.agentSrv.Stop()
		ta.agentSrv = nil
	}
	if ta.cc != nil {
		ta.cc.Close()
		ta.cc = nil
	}
	if ta.sess != nil {
		ta.sess.Close()
		ta.sess = nil
	}
	ta.control = nil
}

// restoreFakeAgentService implements only GetFacts, returning a fixed
// hostname.
type restoreFakeAgentService struct {
	agentv1.UnimplementedAgentServiceServer
	hostname string
}

func (f *restoreFakeAgentService) GetFacts(context.Context, *agentv1.FactsRequest) (*agentv1.Facts, error) {
	return &agentv1.Facts{Hostname: f.hostname}, nil
}

// restoreGetNode reads one node record through a short-lived store
// connection. The connection is closed immediately so no file handle
// survives into the disaster wipe (which matters on Windows).
func restoreGetNode(t *testing.T, dataDir, nodeID string) store.Node {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	n, err := st.GetNode(context.Background(), nodeID)
	require.NoError(t, err)
	return n
}

// requireRestoreNodeStatus polls until the node reaches the wanted status.
func requireRestoreNodeStatus(t *testing.T, dataDir, nodeID, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
		if err != nil {
			return false
		}
		defer st.Close()
		n, err := st.GetNode(context.Background(), nodeID)
		return err == nil && n.Status == want
	}, 5*time.Second, 50*time.Millisecond, "node %s never reached status %q", nodeID, want)
}

// TestRestorePreservesCAAndNodes walks the disaster-recovery lifecycle:
// server start → token create → agent join → online → backup → wipe the
// data directory → restore → server restart on the same address → the
// agent reconnects with its ORIGINAL certificates (no re-join) → node
// ID/group/cert serial and the CA fingerprint are unchanged.
//
// The master key file lives OUTSIDE the data directory: backups never
// include key material, so the key must survive the wipe for the restored
// database's sealed CA to load again.
func TestRestorePreservesCAAndNodes(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	tempRoot := t.TempDir()
	dataDir := filepath.Join(tempRoot, "data")
	masterKeyFile := filepath.Join(tempRoot, "master.key") // outside dataDir
	agentDir := t.TempDir()
	outputDir := filepath.Join(tempRoot, "backups")

	opts := server.Options{
		DataDir:       dataDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: masterKeyFile,
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
	}

	// 1. First control plane with fast test timings.
	srv, err := server.New(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	require.NoError(t, srv.Start())
	addr := srv.Addr()
	base := "https://" + addr

	// 2. Create a one-time join token through enroll.Service over a
	// concurrent store connection (SQLite WAL allows this while the
	// control plane is running).
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	token, err := (&enroll.Service{Store: st}).CreateToken(context.Background(), "restore-group", 0)
	require.NoError(t, err)
	require.NoError(t, st.Close())

	// 3. The agent joins; its original key/cert/CA are written to agentDir,
	// which the simulated disaster never touches.
	pkiDir := filepath.Join(agentDir, "pki")
	hostname := "restore-node"
	joinRes, err := agent.Join(context.Background(), agent.JoinOptions{
		Server:     base,
		Token:      token,
		CAPin:      srv.CAFingerprint(),
		ConfigPath: filepath.Join(agentDir, "agent.yaml"),
		PKIDir:     pkiDir,
		Identity: identity.Features{
			MachineID:   "machine-" + hostname,
			MACs:        []string{"aa:bb:cc:dd:ee:07"},
			Hostname:    hostname,
			DiskSerials: []string{"disk-" + hostname},
		},
		AgentVersion: restoreAgentVersion,
	})
	require.NoError(t, err)
	nodeID := joinRes.NodeID
	require.NotEmpty(t, nodeID)
	ta := newRestoreAgent(t, pkiDir, nodeID, hostname)

	// 4. Connect with the original certificates, say Hello and report
	// facts so the database has content worth restoring.
	ctx := context.Background()
	ta.connect(t, base)
	helloResp, err := ta.control.Hello(ctx, &agentv1.HelloRequest{AgentVersion: restoreAgentVersion})
	require.NoError(t, err)
	require.Equal(t, nodeID, helloResp.NodeId)
	_, err = ta.control.ReportFacts(ctx, &agentv1.Facts{Hostname: hostname, Os: "linux", CpuCores: 4})
	require.NoError(t, err)
	requireRestoreNodeStatus(t, dataDir, nodeID, store.StatusOnline)

	// Record the pre-disaster identity: CA fingerprint, node record and
	// the reported facts.
	fpBefore := srv.CAFingerprint()
	require.NotEmpty(t, fpBefore)
	nBefore := restoreGetNode(t, dataDir, nodeID)
	require.Equal(t, "restore-group", nBefore.Group)
	require.Equal(t, hostname, nBefore.Hostname)
	require.NotEmpty(t, nBefore.CertSerial)

	// 5. Stop the agent connection and the control plane. Close releases
	// the store and TSDB directory locks before backup/restore.
	ta.close()
	require.NoError(t, srv.Close())

	// 6. Back up the data directory.
	backupFile, err := backup.Create(backup.BackupOptions{DataDir: dataDir, OutputDir: outputDir})
	require.NoError(t, err)

	// 7. Simulate the disaster: wipe every entry inside the data
	// directory. The master key file sits outside and stays untouched.
	entries, err := os.ReadDir(dataDir)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "data directory must hold data before the wipe")
	for _, e := range entries {
		require.NoError(t, os.RemoveAll(filepath.Join(dataDir, e.Name())))
	}
	_, err = os.Stat(masterKeyFile)
	require.NoError(t, err, "master key must survive the disaster")

	// 8. Restore the backup into the same data directory.
	require.NoError(t, backup.Restore(backup.RestoreOptions{BackupFile: backupFile, DataDir: dataDir}))

	// 9. Restart the control plane on the SAME data directory, master key
	// file and listen address.
	opts.Listen = addr
	srv2, err := server.New(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv2.Close() })
	require.Eventually(t, func() bool {
		return srv2.Start() == nil
	}, 5*time.Second, 100*time.Millisecond, "control plane did not restart on %s", addr)

	// 10. The CA survived: same fingerprint, and the agent's pinned CA
	// still matches it.
	require.Equal(t, fpBefore, srv2.CAFingerprint(), "CA fingerprint changed across restore")
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CAFile))
	require.NoError(t, err)
	caCert, err := pki.ParseCertPEM(caPEM)
	require.NoError(t, err)
	require.Equal(t, fpBefore, pki.Fingerprint(caCert))

	// 11. The agent reconnects with its ORIGINAL certificates — no
	// re-join, no new token — and comes back online.
	ta.connect(t, base)
	helloResp2, err := ta.control.Hello(ctx, &agentv1.HelloRequest{AgentVersion: restoreAgentVersion})
	require.NoError(t, err)
	require.Equal(t, nodeID, helloResp2.NodeId)
	requireRestoreNodeStatus(t, dataDir, nodeID, store.StatusOnline)

	// 12. The node record is intact: ID, group, hostname and certificate
	// serial are exactly what they were before the disaster.
	nAfter := restoreGetNode(t, dataDir, nodeID)
	require.Equal(t, nodeID, nAfter.ID)
	require.Equal(t, "restore-group", nAfter.Group)
	require.Equal(t, hostname, nAfter.Hostname)
	require.Equal(t, nBefore.CertSerial, nAfter.CertSerial, "certificate serial changed across restore")
	require.Equal(t, store.StatusOnline, nAfter.Status)

	// The facts reported before the disaster survived the restore.
	st2, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	blob, err := st2.GetFacts(ctx, nodeID)
	require.NoError(t, st2.Close())
	require.NoError(t, err)
	require.NotEmpty(t, blob, "facts must survive the restore")
	var storedFacts agentv1.Facts
	require.NoError(t, proto.Unmarshal(blob, &storedFacts))
	require.Equal(t, hostname, storedFacts.Hostname)
	require.Equal(t, int32(4), storedFacts.CpuCores)

	// Clean shutdown of the reconnect session and the restored control
	// plane.
	ta.close()
	require.NoError(t, srv2.Close())
}
