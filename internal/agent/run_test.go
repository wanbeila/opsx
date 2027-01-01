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

package agent

import (
	"context"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/metrics"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// fastTiming is the short heartbeat configuration shared by the test
// control plane and the test agent; both sides must use the same values.
var fastTiming = wire.Timing{Interval: 50 * time.Millisecond, Misses: 3}

// runFixture bundles a running control plane, a joined agent's on-disk
// state and a store handle for assertions.
type runFixture struct {
	srv      *server.Server
	srvOpts  server.Options
	store    *store.Store
	nodeID   string
	config   Config
	features identity.Features
	agentDir string
}

// newRunFixture starts a control plane in a temp dir, creates a join
// token and joins an agent with fixed identity features. mutate may
// adjust the server options before New (e.g. CertTTL).
func newRunFixture(t *testing.T, mutate func(*server.Options)) *runFixture {
	t.Helper()
	t.Setenv("OPSX_MASTER_KEY", "")
	ctx := context.Background()

	dir := t.TempDir()
	o := server.Options{
		DataDir:       dir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
		Timing:        fastTiming,
		DenySweep:     100 * time.Millisecond,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mutate != nil {
		mutate(&o)
	}
	srv, err := server.New(ctx, o)
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { srv.Close() })

	// A second handle on the same WAL database for token creation and
	// assertions; the server keeps its own connection.
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })

	svc := &enroll.Service{Store: st}
	token, err := svc.CreateToken(ctx, "default", 0)
	require.NoError(t, err)

	agentDir := t.TempDir()
	features := identity.Features{
		MachineID:   "machine-run-test",
		MACs:        []string{"aa:bb:cc:dd:ee:01"},
		Hostname:    "test-host",
		DiskSerials: []string{"disk-run-test"},
	}
	res, err := Join(ctx, JoinOptions{
		Server:       "https://" + srv.Addr(),
		Token:        token,
		CAPin:        srv.CAFingerprint(),
		ConfigPath:   filepath.Join(agentDir, "agent.yaml"),
		PKIDir:       filepath.Join(agentDir, "pki"),
		Identity:     features,
		AgentVersion: "0.1.0",
	})
	require.NoError(t, err)

	cfg, err := LoadConfig(filepath.Join(agentDir, "agent.yaml"))
	require.NoError(t, err)

	return &runFixture{
		srv:      srv,
		srvOpts:  o,
		store:    st,
		nodeID:   res.NodeID,
		config:   cfg,
		features: features,
		agentDir: agentDir,
	}
}

// fakeFacts is a Collector returning a fixed hostname.
type fakeFacts struct{ hostname string }

func (f fakeFacts) Collect(context.Context) (*agentv1.Facts, error) {
	return &agentv1.Facts{Hostname: f.hostname, Os: "linux", CpuCores: 4}, nil
}

// fixedIdentity returns an Identity function yielding constant features.
func fixedIdentity(f identity.Features) func() (identity.Features, error) {
	return func() (identity.Features, error) { return f, nil }
}

// runOptions builds fast-timing Run options for the fixture. The
// metrics WAL lives in the fixture's temp dir so tests never touch the
// default state dir.
func (fx *runFixture) runOptions() Options {
	return Options{
		Config:          fx.config,
		Policy:          DefaultPolicy(),
		Facts:           fakeFacts{hostname: "test-host"},
		Identity:        fixedIdentity(fx.features),
		Version:         "0.1.0",
		Timing:          fastTiming,
		FactsInterval:   100 * time.Millisecond,
		RenewCheck:      200 * time.Millisecond,
		MetricsInterval: 100 * time.Millisecond,
		WALDir:          filepath.Join(fx.agentDir, "wal"),
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Rand:            rand.New(rand.NewSource(1)),
	}
}

// startRun runs Run in a goroutine and returns its result channel.
func startRun(ctx context.Context, o Options) <-chan error {
	done := make(chan error, 1)
	go func() { done <- Run(ctx, o) }()
	return done
}

// requireRunStops waits for Run to return nil.
func requireRunStops(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancellation")
	}
}

// requireNodeStatus polls the store until the node reaches want.
func requireNodeStatus(t *testing.T, st *store.Store, nodeID, want string, timeout time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool {
		n, err := st.GetNode(context.Background(), nodeID)
		return err == nil && n.Status == want
	}, timeout, 20*time.Millisecond, "node %s never reached status %q", nodeID, want)
}

func TestRunRefusesWhenIdentityChanged(t *testing.T) {
	fx := newRunFixture(t, nil)
	o := fx.runOptions()
	changed := fx.features
	changed.MachineID = "a-different-machine-id"
	o.Identity = fixedIdentity(changed)

	err := Run(context.Background(), o)
	require.ErrorIs(t, err, ErrIdentityChanged)
	require.Contains(t, err.Error(), "请在本机重新执行 opsx-agent join")

	// No connection was ever made: the node stays pending and the
	// control plane has no session for it.
	n, err := fx.store.GetNode(context.Background(), fx.nodeID)
	require.NoError(t, err)
	require.Equal(t, store.StatusPending, n.Status)
	_, ok := fx.srv.Session(fx.nodeID)
	require.False(t, ok)
}

func TestRunConnectsAndReportsFacts(t *testing.T) {
	fx := newRunFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, fx.runOptions())

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)

	// The control plane can call GetFacts on the agent.
	var sess *server.Session
	require.Eventually(t, func() bool {
		var ok bool
		sess, ok = fx.srv.Session(fx.nodeID)
		return ok
	}, 2*time.Second, 20*time.Millisecond)
	rpcCtx, rpcCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer rpcCancel()
	f, err := sess.Agent.GetFacts(rpcCtx, &agentv1.FactsRequest{})
	require.NoError(t, err)
	require.Equal(t, "test-host", f.Hostname)

	// The immediately reported facts are stored.
	require.Eventually(t, func() bool {
		blob, err := fx.store.GetFacts(context.Background(), fx.nodeID)
		if err != nil {
			return false
		}
		var stored agentv1.Facts
		return proto.Unmarshal(blob, &stored) == nil && stored.Hostname == "test-host"
	}, 2*time.Second, 20*time.Millisecond)

	cancel()
	requireRunStops(t, done)
}

func TestRunFailsOverToNextServer(t *testing.T) {
	fx := newRunFixture(t, nil)
	o := fx.runOptions()
	o.Config.Servers = []string{"https://127.0.0.1:1", "https://" + fx.srv.Addr()}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, o)

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)
	cancel()
	requireRunStops(t, done)
}

func TestRunReconnectsAfterServerRestart(t *testing.T) {
	fx := newRunFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, fx.runOptions())

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)

	// Restart the control plane on the same data dir and port.
	addr := fx.srv.Addr()
	require.NoError(t, fx.srv.Close())
	o := fx.srvOpts
	o.Listen = addr
	srv2, err := server.New(context.Background(), o)
	require.NoError(t, err)
	require.NoError(t, srv2.Start())
	t.Cleanup(func() { srv2.Close() })
	fx.srv = srv2

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 5*time.Second)
	cancel()
	requireRunStops(t, done)
}

func TestRunRenewsCertificate(t *testing.T) {
	fx := newRunFixture(t, func(o *server.Options) { o.CertTTL = 6 * time.Second })
	o := fx.runOptions()
	o.RenewCheck = 200 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, o)

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)

	certPath := filepath.Join(o.Config.PKIDir, CertFile)
	origPEM, err := os.ReadFile(certPath)
	require.NoError(t, err)
	origCert, err := pki.ParseCertPEM(origPEM)
	require.NoError(t, err)

	// Within 8s the on-disk certificate must carry a new serial that
	// matches the control plane's record.
	require.Eventually(t, func() bool {
		pemBytes, err := os.ReadFile(certPath)
		if err != nil {
			return false
		}
		cert, err := pki.ParseCertPEM(pemBytes)
		if err != nil {
			return false
		}
		if cert.SerialNumber.Cmp(origCert.SerialNumber) == 0 {
			return false
		}
		n, err := fx.store.GetNode(context.Background(), fx.nodeID)
		return err == nil && n.CertSerial == cert.SerialNumber.String()
	}, 8*time.Second, 50*time.Millisecond, "node.crt was not renewed")

	cancel()
	requireRunStops(t, done)
}

func TestGracefulStopMarksStopped(t *testing.T) {
	fx := newRunFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, fx.runOptions())

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)

	cancel()
	requireRunStops(t, done)
	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusStopped, 3*time.Second)
}

// countWALSamples reads the agent WAL and counts host versus scrape-target
// samples. Host batches use target "agent" or an empty target.
func countWALSamples(t *testing.T, dir string) (hostCount, targetCount int) {
	t.Helper()
	r, err := metrics.NewWALReader(dir)
	require.NoError(t, err)
	batches, err := r.ReadAll(context.Background(), time.Now(), 2*time.Hour)
	require.NoError(t, err)
	for _, b := range batches {
		if b.Target == "" || b.Target == "agent" {
			hostCount += len(b.Samples)
			continue
		}
		targetCount += len(b.Samples)
	}
	return hostCount, targetCount
}

// TestRunCollectsWhileDisconnected checks that host collection and scrape
// keep running after the control plane disappears, buffering both kinds of
// samples in the WAL until the process itself stops.
func TestRunCollectsWhileDisconnected(t *testing.T) {
	fx := newRunFixture(t, nil)

	var hits atomic.Int32
	metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("# TYPE up gauge\nup 1\n"))
	}))
	t.Cleanup(metricsSrv.Close)

	require.NoError(t, fx.store.ReplaceScrapeTargets(context.Background(), "dep-1", fx.nodeID, []store.ScrapeTarget{{
		ID: "dep-1/" + fx.nodeID + "/0", DeploymentID: "dep-1", NodeID: fx.nodeID,
		Job: "app", Instance: "web", Version: "1.0.0", URL: metricsSrv.URL, IntervalSeconds: 5,
	}}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startRun(ctx, fx.runOptions())

	requireNodeStatus(t, fx.store, fx.nodeID, store.StatusOnline, 3*time.Second)
	require.Eventually(t, func() bool { return hits.Load() > 0 }, 8*time.Second, 50*time.Millisecond,
		"scrape target was never pulled before the disconnect")

	require.NoError(t, fx.srv.Close())

	walDir := filepath.Join(fx.agentDir, "wal")
	require.Eventually(t, func() bool {
		hostCount, targetCount := countWALSamples(t, walDir)
		return hostCount > 0 && targetCount > 0
	}, 12*time.Second, 100*time.Millisecond, "disconnected agent stopped collecting host or target samples")

	hostCount, targetCount := countWALSamples(t, walDir)
	require.Greater(t, hostCount, 0)
	require.Greater(t, targetCount, 0)

	cancel()
	requireRunStops(t, done)
}
