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

// Package server assembles the opsx control plane: it bootstraps the master
// key, site CA and server certificate, serves the enrollment endpoints and
// the WebSocket gateway, and tracks one live session per node.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/adoption"
	"github.com/suaniao-tech/opsx/internal/alert"
	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/crypto/suite"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/drift"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/ha"
	"github.com/suaniao-tech/opsx/internal/install"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
	"github.com/suaniao-tech/opsx/internal/task"
	"github.com/suaniao-tech/opsx/internal/tsdb"
	"github.com/suaniao-tech/opsx/internal/ui"
	"github.com/suaniao-tech/opsx/internal/version"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// Options configures the control-plane server. Zero-valued fields fall back
// to safe defaults (see withDefaults).
type Options struct {
	DataDir       string        // directory holding opsx.db (required)
	Listen        string        // TCP listen address, e.g. "127.0.0.1:8443"
	AgentListen   string        // optional dedicated agent-only TLS listen address, e.g. ":9443" (no Web UI / admin API)
	Advertise     []string      // addresses agents should connect to
	MasterKeyFile string        // path of the base64 master key file
	Timing        wire.Timing   // session heartbeat parameters
	DenySweep     time.Duration // interval of the revocation sweep
	CertTTL       time.Duration // validity of issued node certificates
	Version       string        // control-plane version reported to agents
	Logger        *slog.Logger

	// ReconcileWindow is how long a running task may go without fresh
	// events after its node reconnects before it is marked unknown.
	// It defaults to task.DefaultReconcileWindow (10s).
	ReconcileWindow time.Duration

	TSDBDir              string        // metrics storage directory, default <DataDir>/tsdb
	TSDBRetention        time.Duration // how long metrics are kept, default 15 days
	OOOWindow            time.Duration // out-of-order write window, default 24h
	SeriesLimitPerTarget int           // active-series ceiling per scrape target, default 10000
	SeriesLimitPerNode   int           // active-series ceiling per node, default 50000

	// UIEnabled serves the embedded management interface (internal/ui) on
	// the same HTTPS port as the API. It defaults to true (nil); set it to
	// a false pointer for a headless control plane. The REST API is always
	// mounted regardless of this setting.
	UIEnabled *bool

	// AllowUnsignedPackages seeds the allow_unsigned_packages setting to
	// "true" when that setting is not stored yet. The importer reads the
	// setting on each import. Unsigned packages carrying scripts/ are
	// rejected regardless. The zero value leaves an unset setting false.
	AllowUnsignedPackages bool

	// AgentStage replaces one agent binary when a person calls
	// POST /api/v1/agents/upgrade. Nil leaves that endpoint at 501.
	// The server does not call it until the request arrives.
	AgentStage api.AgentStageFunc

	// Standby runs this process in active/standby mode. MetaDSN must be
	// an external PostgreSQL URL; otherwise Start returns before it listens.
	Standby bool
	MetaDSN string

	// PauseInstanceBackups disables scheduling and pruning during maintenance.
	PauseInstanceBackups bool

	// TLSCertFile and TLSKeyFile optionally configure an external PEM
	// certificate/key pair (with hot reload on file mtime change) for the
	// Web UI / management API listener. When AgentListen is also set, the
	// dedicated Agent listener continues presenting the site-CA certificate
	// so Agent mTLS keeps working independently of public Web certificates.
	TLSCertFile string
	TLSKeyFile  string

	// TrustedProxies lists reverse-proxy IP addresses or CIDRs whose
	// X-Forwarded-For / X-Real-IP headers are trusted for real client IP
	// resolution. Empty ignores forwarded headers (secure default).
	TrustedProxies []string

	// BinDir optionally points to the directory holding cross-arch
	// opsx-linux-<arch> and opsx-agent-linux-<arch> binaries for offline
	// store export and SSH agent bootstrap.
	BinDir string
}

// withDefaults fills zero-valued options.
func (o Options) withDefaults() Options {
	if o.Timing == (wire.Timing{}) {
		o.Timing = wire.DefaultTiming()
	} else {
		def := wire.DefaultTiming()
		if o.Timing.Interval <= 0 {
			o.Timing.Interval = def.Interval
		}
		if o.Timing.Misses <= 0 {
			o.Timing.Misses = def.Misses
		}
	}
	if o.DenySweep <= 0 {
		o.DenySweep = 10 * time.Second
	}
	if o.ReconcileWindow <= 0 {
		o.ReconcileWindow = task.DefaultReconcileWindow
	}
	if o.CertTTL <= 0 {
		o.CertTTL = pki.NodeCertTTL
	}
	if o.Version == "" {
		o.Version = version.Version
	}
	if o.MasterKeyFile == "" {
		o.MasterKeyFile = "/etc/opsx/master.key"
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.TSDBDir == "" {
		o.TSDBDir = filepath.Join(o.DataDir, "tsdb")
	}
	if o.TSDBRetention <= 0 {
		o.TSDBRetention = tsdb.DefaultRetention
	}
	if o.OOOWindow <= 0 {
		o.OOOWindow = tsdb.DefaultOOOWindow
	}
	if o.SeriesLimitPerTarget <= 0 {
		o.SeriesLimitPerTarget = tsdb.DefaultSeriesLimitPerTarget
	}
	if o.SeriesLimitPerNode <= 0 {
		o.SeriesLimitPerNode = tsdb.DefaultSeriesLimitPerNode
	}
	if o.UIEnabled == nil {
		enabled := true
		o.UIEnabled = &enabled
	}
	return o
}

// Server is the assembled control plane. Create it with New, begin serving
// with Start and tear everything down with Close.
type Server struct {
	opts         Options
	store        *store.Store
	masterKey    seal.Key
	ca           *pki.CA
	tlsCfg       *tls.Config
	agentTLSCfg  *tls.Config
	handler      http.Handler
	agentHandler http.Handler
	logger       *slog.Logger
	sessions     *registry
	statusMu     sync.Mutex // serializes online/offline writes against the session registry
	tasks        *task.Service
	deployments  *deployment.Service
	artifacts    *artifact.Service
	importer     *pkgimport.Importer
	portForwards *api.PortForwardManager
	sshTunnels   *sshtunnel.Manager
	tsdb         *tsdb.DB
	limiter      *tsdb.SeriesLimiter
	initToken    string // pending initialization token, empty once initialized

	walMu      sync.Mutex // guards walBacklog
	walBacklog map[string]WALBacklog

	// OnSeriesDrop is invoked when a metric batch exceeds D-20. Nil
	// drops the series without an alert; the alert evaluator installs it.
	OnSeriesDrop func(nodeID, target string, dropped int)

	// OnScrapeObserve is invoked for a successfully written live
	// opsx_scrape_up sample. Replay and stale timestamps skip it.
	OnScrapeObserve func(nodeID, target string, at time.Time, ok bool)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // serve loop, deny sweep and session goroutines

	leaseDB    *sql.DB
	instanceID string
	leader     atomic.Bool
	leaderMu   sync.Mutex
	leaderCtx  context.Context
	endTerm    context.CancelFunc

	mu           sync.Mutex // guards started/closed/addr/httpSrv/agentAddr/agentHTTPSrv
	started      bool
	closed       bool
	addr         string
	httpSrv      *http.Server
	agentAddr    string
	agentHTTPSrv *http.Server
}

// New bootstraps the control plane without listening yet:
//
//  1. open <DataDir>/opsx.db and the metrics TSDB (with its series limiter);
//  2. load or create the master key (creation only while no sealed data exists);
//  3. load or create the site CA;
//  4. load or reissue the server certificate for Advertise ∪ {localhost, 127.0.0.1};
//  5. persist the advertise setting;
//  6. while no admin user exists, issue a fresh one-time initialization
//     token (available via InitToken for console printing).
func New(ctx context.Context, o Options) (*Server, error) {
	o = o.withDefaults()
	if o.DataDir == "" {
		return nil, errors.New("server: DataDir is required")
	}
	if _, err := os.Stat(filepath.Join(o.DataDir, backup.DrillMarker)); err == nil {
		return nil, errors.New("这是恢复演练目录，不会监听，也不会连接 agent")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("server: create data dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(o.MasterKeyFile), 0o700); err != nil {
		return nil, fmt.Errorf("server: create master key dir: %w", err)
	}

	metaDSN := strings.TrimSpace(o.MetaDSN)
	if metaDSN == "" {
		metaDSN = strings.TrimSpace(os.Getenv("OPSX_META_DSN"))
	}
	st, err := store.Open(ctx, filepath.Join(o.DataDir, "opsx.db"), metaDSN)
	if err != nil {
		return nil, err
	}
	// Register embedded built-in packages (trust "builtin") right after
	// migrations; idempotent across restarts.
	if err := builtin.Register(ctx, st); err != nil {
		st.Close()
		return nil, err
	}
	db, err := tsdb.Open(o.TSDBDir, o.TSDBRetention, o.OOOWindow)
	if err != nil {
		st.Close()
		return nil, err
	}
	s := &Server{
		opts:       o,
		store:      st,
		logger:     o.Logger,
		sessions:   newRegistry(),
		tsdb:       db,
		limiter:    tsdb.NewSeriesLimiter(o.SeriesLimitPerTarget, o.SeriesLimitPerNode),
		walBacklog: make(map[string]WALBacklog),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	ev := alert.NewEvaluator(st, db, alert.NewNotifier(st), o.Logger)
	s.OnSeriesDrop = ev.NoteSeriesDrop
	s.OnScrapeObserve = ev.ObserveScrape
	s.wg.Add(1)
	go s.runAlerts(ev)
	s.tasks = task.NewService(st, taskSessionLookup{srv: s}, o.Logger, task.WithReconcileWindow(o.ReconcileWindow))
	s.artifacts = artifact.NewService(filepath.Join(o.DataDir, "artifacts"), st)
	fail := func(err error) (*Server, error) {
		s.cancel()
		db.Close()
		st.Close()
		return nil, err
	}
	// Auto-import any offline App Store bundles dropped into <DataDir>/preload
	// (or <exeDir>/preload) so offline-distributed opsx instances boot ready.
	preloadDirs := []string{filepath.Join(o.DataDir, "preload")}
	if exe, exeErr := os.Executable(); exeErr == nil {
		exePreload := filepath.Join(filepath.Dir(exe), "preload")
		if exePreload != preloadDirs[0] {
			preloadDirs = append(preloadDirs, exePreload)
		}
	}
	for _, dir := range preloadDirs {
		if _, perr := storebundle.ImportPreloadDir(ctx, st, s.artifacts, dir, o.Logger); perr != nil {
			o.Logger.Warn("failed to import preload app store bundles", "dir", dir, "error", perr)
		}
	}
	if o.AllowUnsignedPackages {
		_, getErr := st.GetSetting(ctx, api.SettingAllowUnsignedPackages)
		if errors.Is(getErr, store.ErrNotFound) {
			if putErr := st.PutSetting(ctx, api.SettingAllowUnsignedPackages, "true"); putErr != nil {
				return fail(putErr)
			}
		} else if getErr != nil {
			return fail(getErr)
		}
	}
	s.importer = pkgimport.NewDynamicImporter(st, s.artifacts, func(c context.Context) bool {
		v, getErr := st.GetSetting(c, api.SettingAllowUnsignedPackages)
		return getErr == nil && v == "true"
	})

	key, err := loadMasterKey(ctx, st, o.MasterKeyFile)
	if err != nil {
		return fail(err)
	}
	s.masterKey = key

	// Binding-resolution services share the master key: sitesecret seals
	// site/instance secrets, config serves referenced config groups and
	// external registers/rechecks bound external services. The deployment
	// service resolves them into the full rendering context at deploy time.
	secrets := sitesecret.NewService(st, key)
	cfgSvc := config.NewService(st)
	extSvc := external.NewService(st, secrets)
	s.deployments = deployment.NewService(st, s.tasks, taskSessionLookup{srv: s}, secrets, cfgSvc, extSvc, o.Logger)
	s.deployments.SetOnlinePull(true, key)
	// The gateway route registry backs the deployment route-conflict
	// precheck (D-32) and the custom-route API; the product service
	// orchestrates installed bundles over the deployment service.
	gw := gateway.NewService(st)
	s.deployments.SetGateway(gw)
	products := product.NewService(st, s.deployments, o.Logger)
	products.SetTaskCreator(s.tasks)
	changeGate := func(ctx context.Context) error {
		return change.CheckOverride(ctx, st, time.Now())
	}
	s.deployments.SetChangeGate(changeGate)
	products.SetChangeGate(changeGate)
	driftSvc := drift.NewService(st, s.tasks, taskSessionLookup{srv: s}, s.deployments, o.Logger)
	go driftSvc.Start(s.ctx, driftInterval(ctx, st))

	ca, err := loadOrCreateCA(ctx, st, key)
	if err != nil {
		return fail(err)
	}
	s.ca = ca

	certPEM, keyPEM, err := loadOrIssueServerCert(ctx, st, key, ca, serverHosts(o.Advertise))
	if err != nil {
		return fail(err)
	}
	if err := st.PutSetting(ctx, settingAdvertise, strings.Join(o.Advertise, ",")); err != nil {
		return fail(err)
	}

	// First-startup detection: while the users table is empty, issue a
	// fresh one-time initialization token. Only its hash is persisted;
	// the plaintext is returned once for console printing and consumed
	// by POST /api/v1/init.
	token, err := CreateInitToken(ctx, st)
	if err != nil && !errors.Is(err, ErrAlreadyInitialized) {
		return fail(err)
	}
	s.initToken = token

	certFile := strings.TrimSpace(o.TLSCertFile)
	keyFile := strings.TrimSpace(o.TLSKeyFile)
	if (certFile == "") != (keyFile == "") {
		return fail(errors.New("server: --tls-cert and --tls-key must both be set"))
	}
	if _, err := api.ParseTrustedProxies(o.TrustedProxies); err != nil {
		return fail(fmt.Errorf("server: invalid trusted proxies: %w", err))
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fail(fmt.Errorf("server: load server key pair: %w", err))
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.Cert)
	cryptoSuite, err := suite.Open("std")
	if err != nil {
		return fail(err)
	}
	agentTLSCfg, err := cryptoSuite.ServerTLS(pair)
	if err != nil {
		return fail(err)
	}
	agentTLSCfg.ClientAuth = tls.VerifyClientCertIfGiven
	agentTLSCfg.ClientCAs = clientCAs
	s.agentTLSCfg = agentTLSCfg

	if certFile != "" {
		reloader, err := newCertReloader(certFile, keyFile, s.logger)
		if err != nil {
			return fail(err)
		}
		webTLSCfg := agentTLSCfg.Clone()
		webTLSCfg.Certificates = nil
		webTLSCfg.GetCertificate = reloader.GetCertificate
		s.tlsCfg = webTLSCfg
	} else {
		s.tlsCfg = agentTLSCfg
	}

	if !o.Standby {
		if nTasks, nDeps, rerr := st.RecoverOrphanSSHTasks(ctx, time.Now()); rerr != nil {
			s.logger.Warn("server: recover orphan ssh tasks failed", "err", rerr)
		} else if nTasks > 0 || nDeps > 0 {
			s.logger.Warn("server: recovered orphaned in-flight ssh work from previous run",
				"tasks", nTasks, "deployments", nDeps)
		}
	}

	enrollSvc := &enroll.Service{Store: st, CA: ca, CertTTL: o.CertTTL}
	enrollHandler := enrollSvc.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := st.DB().PingContext(pingCtx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready","reason":"database unavailable"}`))
			return
		}
		if o.Standby && !s.leader.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready","leader":false,"reason":"standby"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready","leader":true}`))
	})
	mux.Handle("/api/v1/agent/ca", enrollHandler)
	mux.Handle("/api/v1/agent/join", enrollHandler)
	mux.HandleFunc(wire.WSPath, s.handleConnect)

	// Management REST API on the same port. The agent endpoints above are
	// exact patterns, so ServeMux routes them ahead of this subtree; the
	// SPA fallback below never sees /api/ paths. Built before the artifact
	// routes so the exact artifact path and DELETE under the download
	// prefix share this router's session, CSRF and RBAC middleware.
	agentUpgrade := api.NewAgentUpgrader(time.Now, o.AgentStage)
	agentUpgrade.SetStoreAndDispatcher(st, s.dispatchAgentUpgrade)
	instBackups := s.newInstanceBackupService()
	if !instBackups.SchedulerPaused() {
		s.wg.Add(1)
		go s.runInstanceBackups(instBackups)
	}
	s.portForwards = api.NewPortForwardManager(taskSessionLookup{srv: s})
	s.sshTunnels = sshtunnel.NewManager(s.localDialAddr)

	apiRouter := api.NewRouter(st, api.RouterOptions{
		CSRFEnabled:      true,
		Enroll:           enrollSvc,
		TSDB:             db,
		Tasks:            s.tasks,
		Deployments:      s.deployments,
		Adoptions:        adoption.NewService(st, s.deployments),
		Products:         products,
		Drift:            driftSvc,
		GatewayRoutes:    gw,
		ConfigGroups:     cfgSvc,
		ExternalServices: extSvc,
		SiteSecrets:      secrets,
		Packages:         s.importer,
		Artifacts:        s.artifacts,
		Sessions:         taskSessionLookup{srv: s},
		PushRelays:       s.pushRelayAddresses,
		DataDir:          o.DataDir,
		MasterKeyFile:    o.MasterKeyFile,
		MasterKey:        s.masterKey,
		Limiter:          s.limiter,
		OnSeriesDrop: func(nodeID, target string, dropped int) {
			if s.OnSeriesDrop != nil {
				s.OnSeriesDrop(nodeID, target, dropped)
			}
		},
		AgentUpgrade:      agentUpgrade,
		InstanceBackups:   instBackups,
		CA:                ca,
		PortForwards:      s.portForwards,
		SSHTunnels:        s.sshTunnels,
		TrustedProxies:    o.TrustedProxies,
		StoreBundleBinDir: o.BinDir,
	})

	// Content-addressed artifact downloads (mTLS + Range). GET and HEAD
	// stay on the artifact handler. DELETE is an admin operation and is
	// dispatched to the management router. The trailing-slash subtree is
	// more specific than "/api/v1/", so ServeMux prefers it for
	// /api/v1/artifacts/{sha256}.
	download := s.artifacts.Handler()
	mux.Handle("/api/v1/artifacts/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			apiRouter.ServeHTTP(w, r)
			return
		}
		download.ServeHTTP(w, r)
	}))
	// The exact path must be registered on its own. Without it ServeMux
	// would 301-redirect "/api/v1/artifacts" onto the download subtree.
	// Sending it to the management router keeps list and upload on the
	// admin session, CSRF and RBAC chain.
	mux.Handle("/api/v1/artifacts", apiRouter)
	mux.Handle("/api/v1/", apiRouter)
	mux.Handle("/mcp", apiRouter)

	if *o.UIEnabled {
		uiHandler := newUIHandler()
		// /init serves the SPA initialization wizard only while the
		// control plane is uninitialized; once an admin user exists the
		// page returns 404 so initialization cannot be repeated. The
		// check runs per request because init may complete while the
		// server is running.
		mux.HandleFunc("/init", func(w http.ResponseWriter, r *http.Request) {
			n, err := st.CountUsers(r.Context())
			if err != nil {
				s.logger.Error("server: count users for /init", "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if n > 0 {
				http.NotFound(w, r)
				return
			}
			uiHandler.ServeHTTP(w, r)
		})
		mux.Handle("/", uiHandler)
	}
	s.handler = api.SecurityHeaders(mux)

	// Dedicated agent-only mux for Options.AgentListen: exposes strictly
	// /health, /api/v1/agent/{ca,join,connect} and mTLS GET/HEAD artifact
	// downloads — zero Web UI, login, or management REST endpoints.
	agentMux := http.NewServeMux()
	agentMux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	agentMux.Handle("/api/v1/agent/ca", enrollHandler)
	agentMux.Handle("/api/v1/agent/join", enrollHandler)
	agentMux.HandleFunc(wire.WSPath, s.handleConnect)
	agentMux.HandleFunc("/api/v1/artifacts", http.NotFound)
	agentMux.Handle("/api/v1/artifacts/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		download.ServeHTTP(w, r)
	}))
	s.agentHandler = agentMux
	if o.Standby {
		s.handler = ha.Guard(s.leader.Load, s.handler)
		s.agentHandler = ha.Guard(s.leader.Load, s.agentHandler)
	}

	return s, nil
}

// driftInterval reads the drift_interval setting (seconds). A missing or
// invalid value falls back to five minutes; the drift service raises
// anything under 30s to that floor.
func driftInterval(ctx context.Context, st *store.Store) time.Duration {
	const fallback = 5 * time.Minute
	raw, err := st.GetSetting(ctx, "drift_interval")
	if err != nil {
		return fallback
	}
	sec, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || sec <= 0 {
		return fallback
	}
	return time.Duration(sec) * time.Second
}

// newUIHandler serves the embedded frontend from internal/ui. Real static
// files are served as-is; every other non-API path falls back to
// index.html so the SPA's client-side routes survive a page refresh. API
// paths are never served from the static filesystem.
func newUIHandler() http.Handler {
	dist, err := fs.Sub(ui.Dist, "dist")
	if err != nil {
		// dist is embedded at compile time; a missing subtree would be a
		// build error. Fall back to the raw FS rather than panic.
		dist = ui.Dist
	}
	files := http.FileServer(http.FS(dist))
	index, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		index = []byte("<!DOCTYPE html><html><body>opsx UI not built</body></html>")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		// Serve a real static file when the path maps to one.
		if name := strings.TrimPrefix(path.Clean(r.URL.Path), "/"); name != "" && name != "." {
			if f, err := dist.Open(name); err == nil {
				info, statErr := f.Stat()
				f.Close()
				if statErr == nil && !info.IsDir() {
					files.ServeHTTP(w, r)
					return
				}
			}
		}
		// SPA fallback: the root and any client-side route get index.html.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(index)
	})
}

// Start begins listening and serving. It is non-blocking; the actual
// listen address is available via Addr afterwards.
// Standby mode without an external PostgreSQL DSN returns before listen.
func (s *Server) Start() error {
	if err := ha.RequireExternal(s.opts.MetaDSN, s.opts.Standby); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("server: already closed")
	}
	if s.started {
		return errors.New("server: already started")
	}
	if err := s.acquireLease(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.opts.Listen)
	if err != nil {
		return fmt.Errorf("server: listen: %w", err)
	}
	var agentLn net.Listener
	if strings.TrimSpace(s.opts.AgentListen) != "" {
		agentLn, err = net.Listen("tcp", strings.TrimSpace(s.opts.AgentListen))
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("server: agent listen: %w", err)
		}
	}
	s.addr = ln.Addr().String()
	s.httpSrv = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelError),
	}
	tlsLn := tls.NewListener(ln, s.tlsCfg)
	workers := 5
	if s.opts.Standby {
		workers++
	}
	if agentLn != nil {
		s.agentAddr = agentLn.Addr().String()
		s.agentHTTPSrv = &http.Server{
			Handler:           s.agentHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelError),
		}
		workers++
	}
	s.wg.Add(workers)
	go func() {
		defer s.wg.Done()
		if err := s.httpSrv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("server: serve", "err", err)
		}
	}()
	if agentLn != nil {
		agentTLSLn := tls.NewListener(agentLn, s.agentTLSCfg)
		go func() {
			defer s.wg.Done()
			if err := s.agentHTTPSrv.Serve(agentTLSLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("server: agent serve", "err", err)
			}
		}()
	}
	go s.denySweepLoop()
	go s.offlineSweepLoop()
	go s.auditMaintainLoop()
	if s.opts.Standby {
		go s.leaseLoop()
	}
	go s.metricsForwardLoop()
	s.started = true
	return nil
}

// Each leadership term has its own cancellation signal. Renewals must not
// restart work, and a quick re-election must not revive a demoted task.
func (s *Server) setLeader(leader bool) {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if leader && s.leaderCtx == nil {
		s.leaderCtx, s.endTerm = context.WithCancel(s.ctx)
	}
	if !leader && s.leaderCtx != nil {
		s.endTerm()
		s.leaderCtx, s.endTerm = nil, nil
	}
	s.leader.Store(leader)
}

func (s *Server) leadershipContext() context.Context {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if !s.leader.Load() {
		return nil
	}
	return s.leaderCtx
}

// acquireLease takes the lease before the process listens. Without
// --standby the process is the only control plane and stays the leader.
func (s *Server) acquireLease() error {
	if !s.opts.Standby {
		s.setLeader(true)
		return nil
	}
	id, err := ha.InstanceID(s.opts.DataDir)
	if err != nil {
		return err
	}
	db, err := ha.OpenPostgres(s.opts.MetaDSN)
	if err != nil {
		return err
	}
	s.instanceID = id
	s.leaseDB = db
	if err := s.refreshLeadership(time.Now()); err != nil {
		return err
	}
	return nil
}

// leaseLoop renews the lease. A failed renew demotes this process so it
// cannot keep accepting writes after the database becomes unreachable.
func (s *Server) leaseLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(ha.LeaseRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			if err := s.refreshLeadership(now); err != nil && s.ctx.Err() == nil {
				s.logger.Error("server: lease", "err", err)
			}
		}
	}
}

// Bound a stalled renewal so a disconnected leader cancels ongoing work
// before its lease expires. Recover orphans before admitting any new work.
func (s *Server) refreshLeadership(now time.Time) error {
	ctx, cancel := context.WithDeadline(s.ctx, now.Add(ha.LeaseRefresh))
	defer cancel()
	leader, err := ha.Acquire(ctx, s.leaseDB, s.instanceID, now)
	if !s.leader.Load() && leader && err == nil {
		var nTasks, nDeps int
		nTasks, nDeps, err = s.store.RecoverOrphanSSHTasksExcept(ctx, now, func(id string) bool {
			return s.tasks.RunningLocally(id) || api.SSHDeployRunning(id)
		})
		if nTasks > 0 || nDeps > 0 {
			s.logger.Warn("server: recovered orphan ssh tasks on leadership acquire", "tasks", nTasks, "deployments", nDeps)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	s.setLeader(leader && err == nil)
	return err
}

// auditMaintainLoop writes the audit chain head and forwards new records
// once a minute. It exits when the server context is cancelled.
func (s *Server) auditMaintainLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if err := audit.Maintain(s.ctx, s.store); err != nil && s.ctx.Err() == nil {
				s.logger.Error("server: audit maintain", "err", err)
			}
		}
	}
}

// metricsForwardLoop retries outward remote_write once a minute. Samples
// already stored locally are not removed when a send fails.
func (s *Server) metricsForwardLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if err := s.writeMetrics(s.ctx, nil); err != nil && s.ctx.Err() == nil {
				s.logger.Warn("server: metrics forward", "err", err)
			}
		}
	}
}

// Addr returns the actual listen address (useful with port 0). It is empty
// before Start.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// CAFingerprint returns the SHA-256 fingerprint of the site CA certificate
// ("sha256:<hex>"), used by agents to pin trust at join time.
func (s *Server) CAFingerprint() string {
	return pki.Fingerprint(s.ca.Cert)
}

// InitToken returns the pending one-time initialization token issued at
// startup while the users table was empty, or "" once the control plane
// is initialized. The CLI prints it so an operator can complete
// initialization at https://<advertise>/init.
func (s *Server) InitToken() string {
	return s.initToken
}

// runAlerts evaluates builtin rules until the server context is cancelled.
// The interval is read each round from settings key alert_interval (seconds,
// minimum 15) and defaults to 30.
func (s *Server) runAlerts(ev *alert.Evaluator) {
	defer s.wg.Done()
	timer := time.NewTimer(s.alertInterval())
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
			if err := ev.RunOnce(s.ctx, time.Now()); err != nil && s.ctx.Err() == nil {
				s.logger.Warn("server: alert evaluation", "err", err)
			}
			timer.Reset(s.alertInterval())
		}
	}
}

func (s *Server) alertInterval() time.Duration {
	const fallback = 30 * time.Second
	if s.ctx.Err() != nil {
		return fallback
	}
	raw, err := s.store.GetSetting(s.ctx, "alert_interval")
	if err != nil || raw == "" {
		return fallback
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < 15 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}
func (s *Server) Session(nodeID string) (*Session, bool) {
	return s.sessions.get(nodeID)
}

// pushRelayAddresses tells every connected node in group about the
// current relay addresses. Offline nodes learn them on the next Hello.
func (s *Server) pushRelayAddresses(ctx context.Context, group string, addrs []string) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.logger.Warn("server: list nodes for relay push", "err", err)
		return
	}
	for _, n := range nodes {
		if n.RelayGroup != group {
			continue
		}
		sess, ok := s.Session(n.ID)
		if !ok {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := sess.AgentClient().SetRelays(cctx, &agentv1.RelayList{Addresses: addrs})
		cancel()
		if err != nil {
			s.logger.Warn("server: push relays", "node", n.ID, "err", err)
		}
	}
}

// AgentClient returns the session's agent gRPC client, adapting the
// session to task.AgentSession.
func (sess *Session) AgentClient() agentv1.AgentServiceClient {
	return sess.Agent
}

// taskSessionLookup adapts the server's session registry to the
// task.Service session interface without exposing *Session itself.
type taskSessionLookup struct{ srv *Server }

func (l taskSessionLookup) Session(nodeID string) (task.AgentSession, bool) {
	sess, ok := l.srv.sessions.get(nodeID)
	if !ok {
		return nil, false
	}
	return sess, true
}

// Tasks returns the task orchestration service.
func (s *Server) Tasks() *task.Service {
	return s.tasks
}

// Artifacts returns the content-addressed artifact service.
func (s *Server) Artifacts() *artifact.Service {
	return s.artifacts
}

// Importer returns the package/bundle importer. Whether unsigned
// packages are accepted follows the allow_unsigned_packages setting.
// Options.AllowUnsignedPackages seeds that setting to "true" when it
// is not stored yet.
func (s *Server) Importer() *pkgimport.Importer {
	return s.importer
}

// Close shuts down all sessions, the HTTP server, the TSDB and the store.
// It is idempotent and blocks until session goroutines have finished their
// final status writes.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	httpSrv := s.httpSrv
	agentHTTPSrv := s.agentHTTPSrv
	s.mu.Unlock()

	s.cancel()
	if s.portForwards != nil {
		s.portForwards.Close()
	}
	if s.sshTunnels != nil {
		s.sshTunnels.Close()
	}
	s.sessions.closeAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if httpSrv != nil {
		if err := httpSrv.Shutdown(shutCtx); err != nil {
			_ = httpSrv.Close()
		}
	}
	if agentHTTPSrv != nil {
		if err := agentHTTPSrv.Shutdown(shutCtx); err != nil {
			_ = agentHTTPSrv.Close()
		}
	}
	shutCancel()
	s.wg.Wait()
	var leaseErr error
	if s.leaseDB != nil {
		leaseErr = s.leaseDB.Close()
	}
	return errors.Join(leaseErr, s.tsdb.Close(), s.store.Close())
}

// TSDB returns the embedded metrics storage, for querying and tests.
func (s *Server) TSDB() *tsdb.DB {
	return s.tsdb
}

// AgentAddr returns the bound address of the dedicated agent-only listener,
// or empty string when --agent-listen was not configured.
func (s *Server) AgentAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.agentAddr
}

// localDialAddr returns a loopback host:port pointing at the agent-facing
// HTTPS listener (preferring AgentAddr when --agent-listen is enabled so
// SSH reverse tunnels never expose the management UI/API).
func (s *Server) localDialAddr() string {
	addr := s.AgentAddr()
	if addr == "" {
		addr = s.Addr()
	}
	if addr == "" {
		addr = s.opts.AgentListen
	}
	if addr == "" {
		addr = s.opts.Listen
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// WALBacklog is the agent-side offline WAL backlog last reported by a node
// through PushMetrics, used to schedule backfill.
type WALBacklog struct {
	Bytes    int64     // WAL size reported by the agent
	OldestTS time.Time // timestamp of the oldest backlogged sample, zero when unknown
}

// WALBacklog returns the node's last reported WAL backlog, if any. A
// report of zero bytes clears the record.
func (s *Server) WALBacklog(nodeID string) (WALBacklog, bool) {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	b, ok := s.walBacklog[nodeID]
	return b, ok
}

// recordWALBacklog stores the backlog reported with a metrics batch. A
// positive byte count records (or refreshes) the backlog; a zero count
// means the agent's WAL is drained and removes the record.
func (s *Server) recordWALBacklog(nodeID string, walBytes, walOldestTS int64) {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if walBytes <= 0 {
		delete(s.walBacklog, nodeID)
		return
	}
	b := WALBacklog{Bytes: walBytes}
	if walOldestTS > 0 {
		b.OldestTS = time.UnixMilli(walOldestTS)
	}
	s.walBacklog[nodeID] = b
	s.logger.Warn("server: agent reports WAL backlog",
		"node", nodeID, "wal_bytes", walBytes, "wal_oldest_ts", walOldestTS)
}

// setNodeStatus writes a session status while preserving the node's
// recorded agent version and outdated flag.
func (s *Server) setNodeStatus(ctx context.Context, nodeID, status string, seen time.Time) error {
	n, err := s.store.GetNode(ctx, nodeID)
	if err != nil {
		return err
	}
	return s.store.UpdateNodeSession(ctx, nodeID, store.SessionUpdate{
		Status:   status,
		Seen:     seen,
		Outdated: n.Outdated,
	})
}

// dispatchAgentUpgrade pushes a verified opsx-agent binary artifact to node
// over the live gRPC task stream and runs agent.upgrade to atomically replace
// the binary and schedule a detached service restart.
func (s *Server) dispatchAgentUpgrade(ctx context.Context, node store.Node, artifactID string) error {
	art, err := s.store.GetArtifactMeta(ctx, artifactID)
	if err != nil {
		return fmt.Errorf("agent upgrade: lookup artifact %q: %w", artifactID, err)
	}
	binPath := path.Join(install.DefaultBinDir, "opsx-agent")
	nextPath := path.Join(install.DefaultBinDir, ".opsx-agent.next")

	fetchArgs, err := json.Marshal(map[string]any{
		"sha256": art.SHA256,
		"size":   art.Size,
		"dest":   nextPath,
	})
	if err != nil {
		return fmt.Errorf("agent upgrade: marshal fetch args: %w", err)
	}
	upgradeArgs, err := json.Marshal(map[string]any{
		"bin_path":      binPath,
		"next_path":     nextPath,
		"delay_seconds": 2,
	})
	if err != nil {
		return fmt.Errorf("agent upgrade: marshal upgrade args: %w", err)
	}

	steps := []*agentv1.Step{
		{
			Id:             "fetch-agent",
			IdempotencyKey: fmt.Sprintf("agent-upgrade-fetch-%s-%d", artifactID[:min(12, len(artifactID))], time.Now().UnixNano()),
			Module:         "artifact.fetch",
			Args:           fetchArgs,
		},
		{
			Id:             "apply-agent",
			IdempotencyKey: fmt.Sprintf("agent-upgrade-apply-%s-%d", artifactID[:min(12, len(artifactID))], time.Now().UnixNano()),
			Module:         "agent.upgrade",
			Args:           upgradeArgs,
		},
	}

	tRec, err := s.tasks.Create(ctx, node.ID, "agent-upgrade", steps)
	if err != nil {
		return fmt.Errorf("agent upgrade: create task on %s: %w", node.ID, err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		cur, gerr := s.store.GetTask(waitCtx, tRec.ID)
		if gerr != nil {
			return fmt.Errorf("agent upgrade: poll task %s: %w", tRec.ID, gerr)
		}
		switch cur.Status {
		case store.TaskStatusSucceeded:
			return nil
		case store.TaskStatusFailed, store.TaskStatusCancelled:
			return fmt.Errorf("agent upgrade task %s %s", tRec.ID, cur.Status)
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("agent upgrade task %s timed out: %w", tRec.ID, waitCtx.Err())
		case <-ticker.C:
		}
	}
}
