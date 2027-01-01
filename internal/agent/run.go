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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/artifact"
	"github.com/suaniao-tech/opsx/internal/agent/execd"
	"github.com/suaniao-tech/opsx/internal/agent/facts"
	"github.com/suaniao-tech/opsx/internal/agent/metrics"
	"github.com/suaniao-tech/opsx/internal/agent/probe"
	"github.com/suaniao-tech/opsx/internal/agent/task"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/fsutil"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/relay"
	"github.com/suaniao-tech/opsx/internal/version"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// ErrIdentityChanged is returned when the current machine identity no
// longer matches the identity recorded at join time (suspected
// whole-machine clone). Run refuses to connect in that case.
var ErrIdentityChanged = errors.New("identity changed")

const (
	defaultFactsInterval = 5 * time.Minute
	defaultRenewCheck    = time.Hour

	// rpcTimeout bounds each individual control-plane RPC.
	rpcTimeout = 10 * time.Second
	// shutdownTimeout bounds the final shutting-down heartbeat.
	shutdownTimeout = 2 * time.Second
)

// Options configures Run. Zero-valued fields fall back to safe defaults
// (see withDefaults).
type Options struct {
	Config        Config
	ConfigPath    string
	Policy        Policy
	Facts         facts.Collector
	Identity      func() (identity.Features, error)
	Version       string
	Timing        wire.Timing
	FactsInterval time.Duration
	RenewCheck    time.Duration
	Logger        *slog.Logger
	Rand          *rand.Rand

	// MetricsInterval is the host metrics collection period (default
	// 15s). WALDir holds the offline metrics backlog (default
	// <StateDir>/wal); WALMaxBytes (default 512MB) and WALMaxDuration
	// (default 24h) cap it, evicting the oldest data first.
	MetricsInterval time.Duration
	WALDir          string
	WALMaxBytes     int64
	WALMaxDuration  time.Duration

	// ArtifactCacheDir holds the sha256-addressed artifact cache used
	// by artifact.fetch (default /opt/opsx/cache/artifacts);
	// ArtifactCacheMaxBytes (default 10GiB) caps it, evicting the oldest
	// entries first.
	ArtifactCacheDir      string
	ArtifactCacheMaxBytes int64

	// ExecSocket is the execution process socket. Empty uses
	// execd.DefaultSocket. ExecDial, when set, replaces the dial
	// (tests inject a net.Pipe listener). The network process never
	// runs a module locally when the dial fails.
	ExecSocket string
	ExecDial   func(context.Context) (net.Conn, error)
}

// withDefaults fills zero-valued options.
func (o Options) withDefaults() Options {
	if o.Identity == nil {
		o.Identity = identity.Collect
	}
	if o.Version == "" {
		o.Version = version.Version
	}
	def := wire.DefaultTiming()
	if o.Timing.Interval <= 0 {
		o.Timing.Interval = def.Interval
	}
	if o.Timing.Misses <= 0 {
		o.Timing.Misses = def.Misses
	}
	if o.FactsInterval <= 0 {
		o.FactsInterval = defaultFactsInterval
	}
	if o.RenewCheck <= 0 {
		o.RenewCheck = defaultRenewCheck
	}
	if o.MetricsInterval <= 0 {
		o.MetricsInterval = metrics.DefaultInterval
	}
	if o.Config.StateDir == "" {
		o.Config.StateDir = DefaultStateDir
	}
	if o.WALDir == "" {
		o.WALDir = filepath.Join(o.Config.StateDir, "wal")
	}
	if o.WALMaxBytes <= 0 {
		o.WALMaxBytes = metrics.DefaultWALMaxBytes
	}
	if o.WALMaxDuration <= 0 {
		o.WALMaxDuration = metrics.DefaultWALMaxDuration
	}
	if o.ArtifactCacheDir == "" {
		o.ArtifactCacheDir = DefaultArtifactCacheDir
	}
	if o.ArtifactCacheMaxBytes <= 0 {
		o.ArtifactCacheMaxBytes = artifact.DefaultMaxBytes
	}
	if o.Facts == nil {
		o.Facts = facts.NewHost()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Rand == nil {
		o.Rand = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	return o
}

// Run is the agent main loop. It first compares the recorded identity
// with the current machine and refuses to connect when they differ
// (ErrIdentityChanged). Otherwise it keeps a connection to the first
// reachable server: serving AgentService, sending Hello, reporting facts,
// heartbeating, and renewing the node certificate when due. Disconnections
// trigger reconnects with exponential backoff; when ctx is cancelled Run
// announces an orderly shutdown and returns nil.
func Run(ctx context.Context, o Options) error {
	o = o.withDefaults()
	if len(o.Config.Servers) == 0 {
		return errors.New("agent: run: no servers configured")
	}
	if o.Config.PKIDir == "" {
		return errors.New("agent: run: PKI dir is required")
	}
	r := &runner{opts: o, log: o.Logger, activeRelay: -1}

	// 1. Identity check before any connection: a cloned machine must not
	// be able to use the original's certificate.
	recorded, err := identity.Load(filepath.Join(o.Config.PKIDir, IdentityFile))
	if err != nil {
		return fmt.Errorf("agent: load recorded identity: %w (请先执行 opsx-agent join)", err)
	}
	current, err := o.Identity()
	if err != nil {
		return fmt.Errorf("agent: collect current identity: %w", err)
	}
	if changed, reason := identity.Changed(recorded, current); changed {
		return fmt.Errorf("%w: %s，请在本机重新执行 opsx-agent join", ErrIdentityChanged, reason)
	}

	// 2. Load the PKI material written by Join.
	if err := r.loadPKI(); err != nil {
		return err
	}
	if err := r.listenRelay(ctx); err != nil {
		return err
	}

	// 3. Task engine: the registry enforces the local policy and the
	// executor persists task state under StateDir. Both are shared
	// across reconnects so running tasks stay cancellable and
	// idempotency records survive session changes. Steps are dispatched
	// to the execution process; this process does not call Execute.
	p := o.Policy
	reg, fetcher, artifactCache, err := buildTaskRegistry(o)
	if err != nil {
		return err
	}
	r.fetcher = fetcher
	if r.role == pki.RoleRelay {
		listen := o.Config.RelayListen
		if listen == "" {
			listen = ":7443"
		}
		art, err := relay.ArtifactAddr(listen)
		if err != nil {
			return err
		}
		go func() {
			if err := relay.ServeArtifacts(ctx, art, artifactCache, fetcher.FillCache); err != nil && ctx.Err() == nil {
				r.log.Error("agent: relay artifacts", "err", err)
			}
		}()
	}
	maxConcurrent := p.MaxConcurrentTasks
	if maxConcurrent <= 0 {
		maxConcurrent = 2
	}
	r.exec = task.NewExecutor(reg, o.Config.StateDir, maxConcurrent, r.log)
	// Tasks received on the network are written to the execution
	// process. Module.Execute is not called in this process.
	r.exec.SetStepRunner(r.dispatchStep)

	// 4. Metrics pipeline: one process-level collector, scraper and WAL
	// live until Run returns. Sessions only attach a sender. The node ID
	// is the certificate's common name, assigned by the control plane
	// at join time.
	hostname, err := os.Hostname()
	if err != nil {
		r.log.Warn("agent: hostname lookup failed", "err", err)
	}
	nodeID := r.cert.Leaf.Subject.CommonName
	r.collector = metrics.NewHostCollector(nodeID, hostname)
	r.wal, err = metrics.OpenWAL(o.WALDir, o.WALMaxBytes, o.WALMaxDuration)
	if err != nil {
		return fmt.Errorf("agent: open metrics WAL: %w", err)
	}
	defer r.wal.Close()

	// One process-level collect, scrape and WAL pipeline lives until
	// Run returns. Sessions only attach a sender after Hello.
	r.pusher = metrics.NewPusher(nil, r.collector, r.wal, o.MetricsInterval, r.log)
	if r.fwd != nil {
		r.pusher.Forward = func() (string, int64) { return string(pki.RoleRelay), r.fwd.ForwardBytes() }
	}
	r.scraper = metrics.NewScraper(nodeID, r.pusher, r.log)
	collectCtx, collectCancel := context.WithCancel(ctx)
	var collectWG sync.WaitGroup
	collectWG.Add(2)
	go func() {
		defer collectWG.Done()
		_ = r.pusher.Run(collectCtx)
	}()
	go func() {
		defer collectWG.Done()
		_ = r.scraper.Run(collectCtx)
	}()
	defer func() {
		collectCancel()
		waitGroupTimeout(&collectWG, time.Second)
	}()

	// 5. Connection loop: try every server in order, back off when all
	// fail, and reset the attempt counter after each successful connect.
	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		sess, ok := r.dialAny(ctx)
		if !ok {
			if ctx.Err() != nil {
				return nil
			}
			wait := wire.Backoff(attempt, o.Rand)
			r.log.Warn("agent: all servers unreachable, backing off",
				"attempt", attempt, "wait", wait)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			attempt++
			continue
		}
		attempt = 0
		if err := r.serve(ctx, sess); err != nil {
			r.log.Warn("agent: session ended, reconnecting", "err", err)
			continue
		}
		return nil // orderly shutdown
	}
}

// runner holds the state shared across reconnects: the node key, the
// current certificate (swapped on renewal), the last reported facts,
// the metrics pipeline (collector + offline WAL) and the task executor.
type runner struct {
	opts Options
	log  *slog.Logger

	key    *ecdsa.PrivateKey
	roots  *x509.CertPool
	tlsCfg *tls.Config

	certMu sync.Mutex

	relayMu       sync.Mutex
	activeRelay   int
	activeServer  int
	lastPreferred time.Time
	now           func() time.Time
	// serverDial, when set, replaces dialServer. Tests use it to record
	// which control-plane address would be dialed.
	serverDial func(context.Context, string) (*yamux.Session, error)
	// session is the yamux session already in use. A preferred-address
	// retry must not close it.
	session *yamux.Session
	role    pki.Role
	fwd     *relay.Server
	fetcher *Fetcher
	cert    *tls.Certificate // Leaf is always set

	lastFacts []byte // deterministic serialization of the last reported facts

	collector metrics.Collector
	wal       *metrics.WAL
	pusher    *metrics.Pusher
	scraper   *metrics.Scraper
	exec      *task.Executor
}

// dialExec opens the execution process. A missing listener is reported
// by dispatchStep as 执行进程不可用; this process does not run the step.
func (r *runner) dialExec(ctx context.Context) (net.Conn, error) {
	if r.opts.ExecDial != nil {
		return r.opts.ExecDial(ctx)
	}
	socket := r.opts.ExecSocket
	if socket == "" {
		socket = execd.DefaultSocket
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", socket)
}

// dispatchStep is the network process step body. It writes the step to
// the execution socket and waits for the result. It does not call the
// module registered in this process.
func (r *runner) dispatchStep(ctx context.Context, taskID string, step *agentv1.Step, emit func(string)) (json.RawMessage, error) {
	conn, err := r.dialExec(ctx)
	if err != nil {
		return nil, execd.ErrExecUnavailable
	}
	defer conn.Close()
	spec := &agentv1.TaskSpec{TaskId: taskID, Steps: []*agentv1.Step{step}}
	if err := execd.Dispatch(ctx, conn, spec); err != nil {
		return nil, err
	}
	return execd.ReadStepResult(ctx, conn, emit)
}

// loadPKI reads ca.crt, node.crt and node.key from the PKI dir and builds
// the client TLS config. GetClientCertificate always reads the current
// certificate so renewals take effect on the next connection.
func (r *runner) loadPKI() error {
	dir := r.opts.Config.PKIDir
	caPEM, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		return fmt.Errorf("agent: read %s: %w (请先执行 opsx-agent join)", CAFile, err)
	}
	caCert, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return fmt.Errorf("agent: parse %s: %w", CAFile, err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return fmt.Errorf("agent: read %s: %w (请先执行 opsx-agent join)", CertFile, err)
	}
	cert, err := pki.ParseCertPEM(certPEM)
	if err != nil {
		return fmt.Errorf("agent: parse %s: %w", CertFile, err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return fmt.Errorf("agent: read %s: %w (请先执行 opsx-agent join)", KeyFile, err)
	}
	key, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("agent: parse %s: %w", KeyFile, err)
	}
	_, role, err := pki.NodeFromCert(cert)
	if err != nil {
		return fmt.Errorf("agent: node certificate: %w", err)
	}
	if err := relay.ValidateRole(role, r.opts.Config.Relays); err != nil {
		return err
	}
	r.role = role
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(key.Public()) {
		return errors.New("agent: node key does not match node certificate")
	}

	r.key = key
	r.cert = &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
	r.roots = x509.NewCertPool()
	r.roots.AddCert(caCert)
	tlsCfg, err := openStdConfig(tls.Certificate{})
	if err != nil {
		return err
	}
	tlsCfg.RootCAs = r.roots
	tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return r.currentCert(), nil
	}
	r.tlsCfg = tlsCfg
	return nil
}

// currentCert returns the certificate currently in use.
func (r *runner) currentCert() *tls.Certificate {
	r.certMu.Lock()
	defer r.certMu.Unlock()
	return r.cert
}

// dialAny tries every configured server in order, returning the first
// successful session.
func (r *runner) relays() []string {
	r.relayMu.Lock()
	defer r.relayMu.Unlock()
	return append([]string(nil), r.opts.Config.Relays...)
}

func (r *runner) setRelays(addrs []string) {
	r.relayMu.Lock()
	r.opts.Config.Relays = append([]string(nil), addrs...)
	r.relayMu.Unlock()
}

func (r *runner) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *runner) dialAny(ctx context.Context) (*yamux.Session, bool) {
	// A live session stays up. The preferred-address decision is recorded
	// for the next dial and does not close the session that is already open.
	if r.session != nil && !r.session.IsClosed() {
		if len(r.relays()) == 0 {
			_, _ = relay.DialOrder(r.opts.Config.Servers, r.activeServer, r.clock(), r.lastPreferred)
		}
		return r.session, true
	}
	if relays := r.relays(); len(relays) > 0 {
		order, next := relay.DialOrder(relays, r.activeRelay, r.clock(), r.lastPreferred)
		r.lastPreferred = next
		for _, i := range order {
			sess, err := r.dialRelay(ctx, relays[i])
			if err != nil {
				if ctx.Err() != nil {
					return nil, false
				}
				r.logDialError(relays[i], err)
				continue
			}
			if ctx.Err() != nil {
				sess.Close()
				return nil, false
			}
			r.activeRelay = i
			r.session = sess
			if r.fetcher != nil {
				_ = r.fetcher.UseRelay(relays[i])
			}
			r.log.Info("agent: connected", "relay", relays[i])
			return sess, true
		}
		return nil, false
	}
	servers := r.opts.Config.Servers
	order, next := relay.DialOrder(servers, r.activeServer, r.clock(), r.lastPreferred)
	r.lastPreferred = next
	for _, i := range order {
		server := servers[i]
		sess, err := r.dialServer(ctx, server)
		if err != nil {
			if ctx.Err() != nil {
				return nil, false
			}
			r.logDialError(server, err)
			continue
		}
		if ctx.Err() != nil {
			sess.Close()
			return nil, false
		}
		r.activeServer = i
		r.session = sess
		r.log.Info("agent: connected", "server", server)
		return sess, true
	}
	return nil, false
}

// dialRelay reaches the control plane through one relay. The session is
// dialled on a detached context, same as dialServer, so cancellation can
// still send the shutting-down heartbeat.
func (r *runner) dialRelay(ctx context.Context, relayAddr string) (*yamux.Session, error) {
	if len(r.opts.Config.Servers) == 0 {
		return nil, errors.New("agent: no servers configured")
	}
	return r.dialDetached(ctx, func(ctx context.Context) (*yamux.Session, error) {
		return wire.DialVia(ctx, r.opts.Config.Servers[0], r.tlsCfg, r.opts.Version, func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", relayAddr)
		})
	})
}

func (r *runner) listenRelay(ctx context.Context) error {
	if r.role != pki.RoleRelay {
		return nil
	}
	listen := r.opts.Config.RelayListen
	if listen == "" {
		listen = ":7443"
	}
	up, err := controlTCP(r.opts.Config.Servers[0])
	if err != nil {
		return err
	}
	r.fwd = &relay.Server{}
	go func() {
		if err := r.fwd.Serve(ctx, listen, up); err != nil && ctx.Err() == nil {
			r.log.Error("agent: relay listen", "err", err)
		}
	}()
	return nil
}

func controlTCP(serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", fmt.Errorf("agent: control address: %w", err)
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	port := "443"
	if u.Scheme == "http" {
		port = "80"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// dialServer dials one server. wire.Dial ties the websocket net.Conn
// lifetime to the context it is given, so the session is dialled with a
// context detached from ctx: the connection must stay usable after ctx
// cancellation long enough to send the shutting-down heartbeat, and is
// torn down explicitly instead. ctx still bounds the dial attempt itself.
func (r *runner) dialServer(ctx context.Context, server string) (*yamux.Session, error) {
	if r.serverDial != nil {
		return r.serverDial(ctx, server)
	}
	return r.dialDetached(ctx, func(ctx context.Context) (*yamux.Session, error) {
		return wire.Dial(ctx, server, r.tlsCfg, r.opts.Version)
	})
}

// dialDetached runs dial on a context that outlives ctx. wire.Dial ties
// the websocket lifetime to the context it is given, and the connection
// must stay usable after cancellation long enough to send the
// shutting-down heartbeat. ctx still bounds the dial attempt itself.
func (r *runner) dialDetached(ctx context.Context, dial func(context.Context) (*yamux.Session, error)) (*yamux.Session, error) {
	type dialResult struct {
		sess *yamux.Session
		err  error
	}
	ch := make(chan dialResult, 1)
	go func() {
		sess, err := dial(context.WithoutCancel(ctx))
		ch <- dialResult{sess: sess, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.sess != nil {
				res.sess.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-ch:
		return res.sess, res.err
	}
}

// logDialError logs a failed connection attempt, calling out revocation
// (403) and certificate-in-use (409) explicitly; both keep retrying with
// backoff.
func (r *runner) logDialError(server string, err error) {
	var he *wire.HandshakeError
	if errors.As(err, &he) {
		switch he.StatusCode {
		case http.StatusForbidden:
			r.log.Error("agent: 本机已被吊销，需重新加入", "server", server)
			return
		case http.StatusConflict:
			r.log.Error("agent: 证书正在其他地址使用", "server", server)
			return
		}
	}
	r.log.Warn("agent: connect failed", "server", server, "err", err)
}

// serve runs one connected session until ctx is cancelled (returns nil
// after announcing shutdown) or the connection breaks (returns an error
// so Run reconnects).
func (r *runner) serve(ctx context.Context, sess *yamux.Session) error {
	defer sess.Close()

	cc, err := wire.ClientConn(sess)
	if err != nil {
		return fmt.Errorf("agent: grpc client: %w", err)
	}
	defer cc.Close()
	control := agentv1.NewControlServiceClient(cc)

	// Serve AgentService towards the control plane on the same yamux
	// session: RunTask/CancelTask delegate to the shared task executor,
	// GetFacts keeps the facts collector and Probe runs preflight
	// probes. Policy denials are reported over this session's control
	// client.
	reportDenial := func(d *agentv1.PolicyDenial) {
		rpcCtx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		defer cancel()
		if _, err := control.ReportPolicyDenial(rpcCtx, d); err != nil {
			r.log.Warn("agent: report policy denial failed",
				"task_id", d.GetTaskId(), "step_id", d.GetStepId(), "module", d.GetModule(), "err", err)
		}
	}
	taskSvc := task.NewService(r.exec, reportDenial, r.log)
	agentSrv := grpc.NewServer(
		grpc.MaxRecvMsgSize(wire.MaxMessageBytes),
		grpc.MaxSendMsgSize(wire.MaxMessageBytes),
	)
	agentv1.RegisterAgentServiceServer(agentSrv, &agentService{
		Service: taskSvc, collector: r.opts.Facts, scraper: r.scraper,
		configPath:  r.opts.ConfigPath,
		applyRelays: r.setRelays,
		policy:      r.opts.Policy,
		deny:        reportDenial,
	})
	go func() { _ = agentSrv.Serve(sess) }()
	defer agentSrv.Stop()

	if err := r.hello(ctx, control); err != nil {
		if ctx.Err() != nil {
			return r.gracefulStop(control)
		}
		return err
	}

	// Attach a session sender after Hello. Live pushes use this
	// cancellable context; collection and scrape keep running. A
	// failed or offline send lands in the process WAL. Replay starts
	// in the background after the live stream is attached, and only
	// one backfill runs at a time.
	pushCtx, pushCancel := context.WithCancel(ctx)
	detach := r.pusher.Attach(pushCtx, control)
	var pushWG sync.WaitGroup
	if r.wal.TotalBytes() > 0 {
		pushWG.Add(1)
		go func() {
			defer pushWG.Done()
			if err := r.pusher.Backfill(pushCtx); err != nil && pushCtx.Err() == nil {
				r.log.Warn("agent: metrics backfill failed", "err", err)
			}
		}()
	}
	defer func() {
		pushCancel()
		detach()
		waitGroupTimeout(&pushWG, time.Second)
	}()

	// Re-report task events persisted while disconnected (and fail any
	// running tasks left over from a previous process). The scan is
	// bound to this session and stops when serve returns; the next
	// connection starts a fresh one.
	replayCtx, replayCancel := context.WithCancel(ctx)
	var replayWG sync.WaitGroup
	replayWG.Add(1)
	go func() {
		defer replayWG.Done()
		if err := task.Replay(replayCtx, control, r.exec, r.log); err != nil && replayCtx.Err() == nil {
			r.log.Warn("agent: task event replay failed", "err", err)
		}
	}()
	defer func() {
		replayCancel()
		waitGroupTimeout(&replayWG, time.Second)
	}()

	if err := r.reportFacts(ctx, control, true); err != nil {
		if ctx.Err() != nil {
			return r.gracefulStop(control)
		}
		return err
	}

	monCtx, monCancel := context.WithCancel(ctx)
	defer monCancel()
	monitorDone := make(chan error, 1)
	go func() { monitorDone <- wire.Monitor(monCtx, sess, r.opts.Timing) }()

	heartbeatTick := time.NewTicker(r.opts.Timing.Interval)
	defer heartbeatTick.Stop()
	factsTick := time.NewTicker(r.opts.FactsInterval)
	defer factsTick.Stop()
	renewTick := time.NewTicker(r.opts.RenewCheck)
	defer renewTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return r.gracefulStop(control)
		case err := <-monitorDone:
			if ctx.Err() != nil {
				return r.gracefulStop(control)
			}
			return fmt.Errorf("agent: session monitor: %w", err)
		case <-sess.CloseChan():
			if ctx.Err() != nil {
				return r.gracefulStop(control)
			}
			return errors.New("agent: session closed by peer")
		case <-heartbeatTick.C:
			if err := r.heartbeat(ctx, control); err != nil {
				if ctx.Err() != nil {
					return r.gracefulStop(control)
				}
				return err
			}
		case <-factsTick.C:
			if err := r.reportFacts(ctx, control, false); err != nil {
				if ctx.Err() != nil {
					return r.gracefulStop(control)
				}
				return err
			}
		case <-renewTick.C:
			if err := r.renewIfDue(ctx, control); err != nil {
				// The current certificate is still valid; retry on the
				// next tick instead of tearing down the session.
				r.log.Warn("agent: certificate renewal failed", "err", err)
			}
		}
	}
}

// waitGroupTimeout waits for wg or gives up after d. A stuck metrics
// replay must not delay closing the control-plane session.
func waitGroupTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// gracefulStop announces an orderly shutdown with a bounded heartbeat and
// always reports success so Run returns nil.
func (r *runner) gracefulStop(control agentv1.ControlServiceClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	_, err := control.Heartbeat(ctx, &agentv1.HeartbeatRequest{
		AgentTime:    timestamppb.Now(),
		ShuttingDown: true,
	})
	if err != nil {
		r.log.Warn("agent: shutdown heartbeat failed", "err", err)
	}
	return nil
}

// hello introduces the agent and its local policy summary.
func (r *runner) hello(ctx context.Context, control agentv1.ControlServiceClient) error {
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	resp, err := control.Hello(ctx, &agentv1.HelloRequest{
		AgentVersion: r.opts.Version,
		Policy: &agentv1.PolicySummary{
			Mode:              r.opts.Policy.Mode,
			Terminal:          r.opts.Policy.Terminal,
			PortForward:       r.opts.Policy.PortForward,
			Scripts:           r.opts.Policy.Scripts.Enabled,
			ReadonlyAllowlist: r.opts.Policy.AdhocCommand.ReadonlyAllowlist,
		},
	})
	if err != nil {
		return fmt.Errorf("agent: hello: %w", err)
	}
	if resp.GetOutdated() {
		r.log.Warn("agent: version is outdated",
			"agent_version", r.opts.Version, "server_version", resp.GetServerVersion())
	}
	return nil
}

// heartbeat refreshes last_seen on the control plane.
func (r *runner) heartbeat(ctx context.Context, control agentv1.ControlServiceClient) error {
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	_, err := control.Heartbeat(ctx, &agentv1.HeartbeatRequest{AgentTime: timestamppb.Now()})
	if err != nil {
		return fmt.Errorf("agent: heartbeat: %w", err)
	}
	return nil
}

// reportFacts collects and reports host facts. With force=false the
// report is skipped when the deterministic serialization is unchanged.
func (r *runner) reportFacts(ctx context.Context, control agentv1.ControlServiceClient, force bool) error {
	f, err := r.opts.Facts.Collect(ctx)
	if err != nil {
		return fmt.Errorf("agent: collect facts: %w", err)
	}
	blob, err := proto.MarshalOptions{Deterministic: true}.Marshal(f)
	if err != nil {
		return fmt.Errorf("agent: marshal facts: %w", err)
	}
	if !force && bytes.Equal(blob, r.lastFacts) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	if _, err := control.ReportFacts(ctx, f); err != nil {
		return fmt.Errorf("agent: report facts: %w", err)
	}
	r.lastFacts = blob
	return nil
}

// renewIfDue checks pki.RenewDue and, when due, renews the certificate
// with the same key, atomically writes node.crt and only then swaps the
// in-memory certificate used for future connections.
func (r *runner) renewIfDue(ctx context.Context, control agentv1.ControlServiceClient) error {
	cur := r.currentCert()
	if !pki.RenewDue(cur.Leaf, time.Now()) {
		return nil
	}
	csr, err := pki.NewCSR(r.key)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}
	rpcCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	resp, err := control.RenewCertificate(rpcCtx, &agentv1.RenewRequest{CsrDer: csr})
	if err != nil {
		return fmt.Errorf("renew RPC: %w", err)
	}
	cert, err := x509.ParseCertificate(resp.GetCertDer())
	if err != nil {
		return fmt.Errorf("parse renewed certificate: %w", err)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(r.key.Public()) {
		return errors.New("renewed certificate does not match the node key")
	}
	if cert.Subject.CommonName != cur.Leaf.Subject.CommonName {
		return errors.New("renewed certificate belongs to a different node")
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := fsutil.WriteFileAtomic(filepath.Join(r.opts.Config.PKIDir, CertFile), certPEM, 0o644); err != nil {
		return fmt.Errorf("write renewed certificate: %w", err)
	}
	r.certMu.Lock()
	r.cert = &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: r.key, Leaf: cert}
	r.certMu.Unlock()
	r.log.Info("agent: certificate renewed",
		"serial", cert.SerialNumber.String(), "not_after", cert.NotAfter)
	return nil
}

// agentService implements the control-plane-facing AgentService.
// RunTask and CancelTask are delegated to the task engine, GetFacts
// keeps the facts collector, Probe runs the preflight probes, and
// TailLogs streams host logs.
type agentService struct {
	*task.Service
	collector   facts.Collector
	scraper     *metrics.Scraper
	configPath  string
	applyRelays func([]string)
	policy      Policy
	// deny reports a policy refusal to the control plane.
	deny func(*agentv1.PolicyDenial)
}

// SetRelays writes the relay addresses into agent.yaml and the running
// config. The current session stays up; the next dial uses the new list.
func (s *agentService) SetRelays(_ context.Context, req *agentv1.RelayList) (*agentv1.Ack, error) {
	addrs := append([]string(nil), req.GetAddresses()...)
	if s.configPath != "" {
		cfg, err := LoadConfig(s.configPath)
		if err != nil {
			return nil, err
		}
		cfg.Relays = addrs
		if err := SaveConfig(s.configPath, cfg); err != nil {
			return nil, err
		}
	}
	if s.applyRelays != nil {
		s.applyRelays(addrs)
	}
	return &agentv1.Ack{}, nil
}

// ReloadScrapeTargets replaces the agent's scrape set. An empty list
// stops scraping.
func (s *agentService) ReloadScrapeTargets(_ context.Context, req *agentv1.ScrapeTargets) (*agentv1.Ack, error) {
	if s.scraper != nil {
		s.scraper.Replace(req.GetTargets())
	}
	return &agentv1.Ack{}, nil
}

func (s *agentService) GetFacts(ctx context.Context, _ *agentv1.FactsRequest) (*agentv1.Facts, error) {
	return s.collector.Collect(ctx)
}

// TailLogs streams journald/container log lines to the control plane.
// The stream context bounds the underlying log command: cancelling it
// (e.g. the SSE client disconnecting) kills the child process.
func (s *agentService) TailLogs(req *agentv1.LogRequest, stream agentv1.AgentService_TailLogsServer) error {
	return TailLogs(req, stream)
}

// Probe executes the requested preflight items on the agent host. Each
// item yields its own outcome (a failing item never aborts the rest) and
// the result carries the agent wall clock for skew computation.
func (s *agentService) Probe(ctx context.Context, req *agentv1.ProbeRequest) (*agentv1.ProbeResult, error) {
	return probe.RunWithPolicy(ctx, req, s.policy.Mode, s.policy.Modules.Allow), nil
}
