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

// Package api implements the REST API of the opsx management interface:
// Chi routing plus session authentication, CSRF protection and audit
// logging middleware. Agent-facing endpoints (/api/v1/agent/*) are served
// elsewhere and are not part of this router.
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/suaniao-tech/opsx/internal/adoption"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/drift"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
	"github.com/suaniao-tech/opsx/internal/task"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// Paths of the authentication endpoints. They are exempt from session
// authentication (login must be reachable without a session) and from
// CSRF protection (login is how a client obtains its first CSRF token).
const (
	loginPath        = "/api/v1/auth/login"
	loginTotpPath    = "/api/v1/auth/login/totp"
	logoutPath       = "/api/v1/auth/logout"
	externalAuthPath = "/api/v1/auth/external"
	oidcStartPath    = "/api/v1/auth/oidc/start"
	oidcCallbackPath = "/api/v1/auth/oidc/callback"
	ldapLoginPath    = "/api/v1/auth/ldap"
)

// RouterOptions configures NewRouter.
type RouterOptions struct {
	// SessionIdleTimeout is how long a session may stay inactive before
	// requests carrying it are rejected with 401. Zero or negative means
	// the default auth.SessionIdleTimeout (30 minutes).
	SessionIdleTimeout time.Duration
	// CSRFEnabled turns on double-submit-cookie CSRF protection for
	// mutating requests. It should be true in production.
	CSRFEnabled bool
	// Enroll backs POST /api/v1/tokens. When nil, that endpoint returns
	// 501 until the enrollment service is wired in.
	Enroll *enroll.Service
	// TSDB backs the metrics query endpoints. When nil, they return 501
	// until the metrics storage is wired in.
	TSDB *tsdb.DB
	// Tasks backs the task management, baseline and package deploy
	// endpoints. When nil, they return 501 until the task service is
	// wired in. The deploy preview works without it (no task creation).
	Tasks *task.Service
	// Deployments backs the deployment instance management endpoints
	// (create/list/get/delete, deploy/upgrade/rollback, preview). When
	// nil, they return 501 until the deployment service is wired in.
	Deployments *deployment.Service
	// Products backs the installed-product endpoints (list/get/install/
	// delete, upgrade/resume/plan, pending-backups/confirm-backup and
	// per-component rollback). When nil, they return 501 until the
	// product service is wired in. The bundle list is store-backed and
	// works without it.
	Products *product.Service
	// GatewayRoutes backs the custom gateway route endpoints (list/
	// register/delete, check-conflicts). When nil, they return 501 until
	// the gateway route service is wired in.
	GatewayRoutes *gateway.Service
	// ConfigGroups backs the config group endpoints (CRUD plus apply).
	// When nil, they return 501 until the config service is wired in;
	// apply additionally requires Deployments.
	ConfigGroups *config.Service
	// ExternalServices backs the external service endpoints (register/
	// list/get/delete, check, sql-script) and deployment bind-target
	// validation. When nil, they return 501 until the external service
	// is wired in.
	ExternalServices *external.Service
	// SiteSecrets backs the site secret endpoints (metadata list, rotate,
	// clear-previous). When nil, they return 501 until the sitesecret
	// service is wired in.
	SiteSecrets *sitesecret.Service
	// Packages backs POST /api/v1/packages/import and
	// POST /api/v1/packages/build when mode is import. When nil, those
	// import paths return 501 until the package importer is wired in.
	// Download builds do not use it.
	Packages *pkgimport.Importer
	// Artifacts backs GET /api/v1/artifacts (metadata list). When nil,
	// that endpoint returns 501 until the artifact service is wired in.
	Artifacts *artifact.Service
	// Sessions backs GET /api/v1/nodes/{id}/logs (live agent session
	// lookup for the TailLogs SSE stream). When nil, that endpoint
	// returns 501 until the session registry is wired in.
	Sessions task.SessionLookup
	// PushRelays is called after a relay group is saved, with the group
	// name and its addresses. Nil means nobody is connected to notify.
	PushRelays func(ctx context.Context, group string, addresses []string)
	// Adoptions backs the migration-plan endpoints. When nil, they return
	// 501 until the adoption service is wired in.
	Adoptions *adoption.Service
	// Drift backs the configuration-drift and file-patch endpoints.
	// When nil, they return 501 until the drift service is wired in.
	Drift *drift.Service
	// DataDir is the control-plane data directory, used by the backup
	// endpoints to locate opsx.db/tsdb and store backup archives. When
	// empty, the backup endpoints return 501.
	DataDir string
	// MasterKeyFile is the master key path, used by the key-escrow status
	// endpoint. When empty, that endpoint returns 501.
	MasterKeyFile string
	// MasterKey seals and opens TOTP secrets. The zero key makes those
	// routes answer 500.
	MasterKey seal.Key
	// Limiter enforces D-20 on remote_write. Nil writes every series.
	Limiter *tsdb.SeriesLimiter
	// OnSeriesDrop is called when a remote_write or agent batch drops
	// series. Nil only logs at the caller.
	OnSeriesDrop func(nodeID, target string, dropped int)
	// StoreBundlePuller optionally overrides the OCI image puller used by
	// POST /api/v1/store/offline/export (defaults to HTTPS OCI puller).
	StoreBundlePuller *storebundle.OCIPuller
	// StoreBundleBinDir optionally overrides where offline opsx binaries are
	// located when include_opsx_binaries is requested.
	StoreBundleBinDir string
	// AgentUpgrade backs POST /api/v1/agents/upgrade. When nil, that
	// endpoint returns 501. Nothing stages a binary until the endpoint
	// is called.
	AgentUpgrade *AgentUpgrader
	// InstanceBackups backs /api/v1/instance-backups/* endpoints. When nil,
	// those endpoints return 501 until the service is wired in.
	InstanceBackups *instancebackup.Service
	// CA signs offline license activation requests on
	// GET /api/v1/license/activation-request. When nil, that endpoint
	// returns 501.
	CA *pki.CA
	// PortForwards manages control-plane TCP listeners forwarding to remote
	// agents. When nil, /api/v1/port-forwards endpoints return 501.
	PortForwards *PortForwardManager
	// SSHTunnels manages outbound SSH reverse tunnels so remote cloud hosts
	// can reach a local control plane over 127.0.0.1:<port>.
	SSHTunnels *sshtunnel.Manager
	// TrustedProxies lists reverse-proxy IP addresses or CIDRs whose
	// X-Forwarded-For / X-Real-IP headers are trusted for client IP resolution.
	// Empty means forwarded headers are ignored (secure default).
	TrustedProxies []string
}

// NewRouter assembles the management REST API. The middleware chain is
// Recoverer → Logger → CSRF → SessionAuth → AuditLog; login is exempt
// from CSRF and session authentication inside those middlewares.
//
// openapi.json is registered outside the authenticated group: the API
// documentation is public. Token creation, metrics queries, task
// management, package import and the artifact list additionally require
// RouterOptions.Enroll, RouterOptions.TSDB, RouterOptions.Tasks,
// RouterOptions.Packages and RouterOptions.Artifacts respectively; the
// baseline endpoints and batch package deployment also require
// RouterOptions.Tasks (the deploy preview only needs the store), the
// deployment instance endpoints require RouterOptions.Deployments and
// the node log stream requires RouterOptions.Sessions. The config group,
// external service and site secret endpoints require
// RouterOptions.ConfigGroups, RouterOptions.ExternalServices and
// RouterOptions.SiteSecrets respectively (config group apply additionally
// requires RouterOptions.Deployments). The installed-product endpoints
// require RouterOptions.Products (the bundle list is store-backed) and
// the custom gateway route endpoints require RouterOptions.GatewayRoutes.
func NewRouter(st *store.Store, opts RouterOptions) http.Handler {
	idleTimeout := opts.SessionIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = auth.SessionIdleTimeout
	}

	trustedPrefixes, _ := ParseTrustedProxies(opts.TrustedProxies)

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(RealIP(trustedPrefixes))
	r.Use(requestLogger)
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})

	authHandlers := &authAPI{st: st, key: opts.MasterKey}

	// Public API documentation: registered on the root router so it
	// bypasses the session/CSRF/audit middleware of the /api/v1 group.
	// Chi matches this static route before the group's catch-all mount.
	r.Get("/api/v1/openapi.json", openAPIHandler)

	ingest := &ingestAPI{st: st, db: opts.TSDB, limiter: opts.Limiter, onDrop: opts.OnSeriesDrop}
	r.Post("/api/v1/remote_write", ingest.remoteWrite)
	r.Post("/api/v1/otlp/v1/metrics", ingest.otlpMetrics)
	r.Get("/api/v1/prom/api/v1/query", ingest.promQuery)
	r.Post("/api/v1/prom/api/v1/query", ingest.promQuery)
	r.Get("/api/v1/prom/api/v1/query_range", ingest.promQueryRange)
	r.Post("/api/v1/prom/api/v1/query_range", ingest.promQueryRange)

	// App Store submission & cloud MCP endpoints: accept either a scoped
	// Bearer API token (store.submit) for CI/AI Agents OR an authenticated
	// console session cookie. Approval/rejection stays strictly inside the
	// session+CSRF+RBAC /api/v1 group below.
	r.Post("/mcp", storeMCPHandler(st))
	r.Post("/api/v1/mcp", storeMCPHandler(st))
	r.Get("/api/v1/store/spec", storeSpecHandler(st))
	r.Post("/api/v1/store/submissions/validate", validateStoreSubmissionHandler(st))
	r.Post("/api/v1/store/submissions", createStoreSubmissionHandler(st))
	r.Get("/api/v1/store/submissions", listStoreSubmissionsHandler(st))
	r.Get("/api/v1/store/submissions/{id}", getStoreSubmissionHandler(st))

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(CSRF(opts.CSRFEnabled))
		r.Use(SessionAuth(st, idleTimeout))
		r.Use(AuditLog(st))
		r.Use(rejectEnrollSession)

		r.Post("/init", initHandler(st))

		r.Post("/auth/login", authHandlers.login)
		r.Post("/auth/login/totp", authHandlers.loginTotp)
		r.Post("/auth/logout", authHandlers.logout)
		r.Get("/auth/external", authHandlers.externalMethods)
		r.Get("/auth/oidc/start", authHandlers.oidcStart)
		r.Get("/auth/oidc/callback", authHandlers.oidcCallback)
		r.Post("/auth/ldap", authHandlers.ldapLogin)
		r.Get("/auth/me", authHandlers.me)
		r.Get("/auth/totp", authHandlers.totpStatus)
		r.Post("/auth/totp/begin", authHandlers.totpBegin)
		r.Post("/auth/totp/confirm", authHandlers.totpConfirm)
		r.Post("/auth/totp/disable", authHandlers.totpDisable)
		r.Get("/totp/policy", authHandlers.totpPolicy)
		r.Post("/totp/policy", requireAction(st, "user.manage", http.HandlerFunc(authHandlers.setTotpPolicy)).ServeHTTP)

		r.Get("/nodes", requireAction(st, "node.read", listNodesHandler(st)).ServeHTTP)
		r.Post("/nodes/ssh", requireAction(st, "node.write", createSSHNodeHandler(st, opts.MasterKey)).ServeHTTP)
		r.Get("/nodes/{id}", requireAction(st, "node.read", getNodeHandler(st)).ServeHTTP)
		r.Put("/nodes/{id}/ssh", requireAction(st, "node.write", updateSSHNodeHandler(st, opts.MasterKey)).ServeHTTP)
		r.Post("/nodes/{id}/test-ssh", requireAction(st, "node.write", testSSHNodeHandler(st, opts.MasterKey)).ServeHTTP)
		r.Post("/nodes/{id}/install-agent", requireAction(st, "node.write", installAgentHandler(st, opts.MasterKey, opts.SSHTunnels, opts.Enroll, opts.Artifacts, opts.DataDir)).ServeHTTP)
		r.Post("/nodes/{id}/uninstall-agent", requireAction(st, "node.write", uninstallAgentHandler(st, opts.Tasks, opts.MasterKey)).ServeHTTP)
		r.Get("/nodes/{id}/ssh-compose/status", requireAction(st, "deployment.read", sshComposeStatusHandler(st, opts.MasterKey)).ServeHTTP)
		r.Post("/nodes/{id}/ssh-compose/status", requireAction(st, "deployment.read", sshComposeStatusHandler(st, opts.MasterKey)).ServeHTTP)
		r.Get("/nodes/{id}/ssh-compose/logs", requireAction(st, "deployment.read", sshComposeLogsHandler(st, opts.MasterKey)).ServeHTTP)
		r.Post("/nodes/{id}/ssh-compose/logs", requireAction(st, "deployment.read", sshComposeLogsHandler(st, opts.MasterKey)).ServeHTTP)
		r.Delete("/nodes/{id}", requireAction(st, "node.write", deleteNodeHandler(st)).ServeHTTP)
		r.Post("/agents/upgrade", requireAction(st, "node.write", agentUpgradeHandler(opts.AgentUpgrade)).ServeHTTP)
		r.Get("/nodes/{id}/facts", requireAction(st, "node.read", requireNodeScope(st, nodeFactsHandler(st))).ServeHTTP)
		r.Get("/nodes/{id}/facts-history", requireAction(st, "node.read", requireNodeScope(st, nodeFactsHistoryHandler(st))).ServeHTTP)
		r.Get("/nodes/{id}/installed-apps", requireAction(st, "node.read", requireNodeScope(st, nodeInstalledAppsHandler(st))).ServeHTTP)
		// SSE log stream: GET is CSRF-exempt; the handler forwards the
		// node's TailLogs stream and stores nothing.
		r.Get("/nodes/{id}/logs", requireAction(st, "node.read", requireNodeScope(st, logsHandler(opts.Sessions))).ServeHTTP)
		// Port forwarding: WebSocket bridge for CLI ("opsx port-forward") and
		// control-plane managed TCP listeners for the Web console.
		r.Get("/nodes/{id}/port-forward/ws", requireAction(st, "terminal.open", portForwardWSHandler(st, opts.Sessions)).ServeHTTP)
		r.Get("/port-forwards", requireAction(st, "terminal.open", listPortForwardsHandler(st, opts.PortForwards)).ServeHTTP)
		r.Post("/port-forwards", requireAction(st, "terminal.open", createPortForwardHandler(st, opts.PortForwards)).ServeHTTP)
		r.Delete("/port-forwards/{id}", requireAction(st, "terminal.open", deletePortForwardHandler(st, opts.PortForwards)).ServeHTTP)
		r.Get("/ssh-tunnels", requireAction(st, "terminal.open", listSSHTunnelsHandler(opts.SSHTunnels)).ServeHTTP)
		r.Post("/ssh-tunnels", requireAction(st, "terminal.open", createSSHTunnelHandler(st, opts.SSHTunnels)).ServeHTTP)
		r.Post("/ssh-tunnels/bootstrap", requireAction(st, "terminal.open", bootstrapSSHTunnelHandler(st, opts.SSHTunnels, opts.Enroll, opts.Artifacts, opts.DataDir)).ServeHTTP)
		r.Delete("/ssh-tunnels/{id}", requireAction(st, "terminal.open", deleteSSHTunnelHandler(opts.SSHTunnels)).ServeHTTP)

		r.Post("/relay-groups", requireAction(st, "user.manage", createRelayGroupHandler(st, opts.PushRelays)).ServeHTTP)
		r.Get("/relay-groups", requireAction(st, "user.manage", listRelayGroupsHandler(st)).ServeHTTP)
		r.Delete("/relay-groups/{name}", requireAction(st, "user.manage", deleteRelayGroupHandler(st)).ServeHTTP)

		r.Get("/separation", requireAction(st, "node.read", getSeparationHandler(st)).ServeHTTP)
		r.Post("/separation/enable", requireAction(st, "user.manage", enableSeparationHandler(st)).ServeHTTP)
		r.Post("/separation/disable", requireAction(st, "user.manage", disableSeparationHandler(st)).ServeHTTP)

		r.Get("/users", requireAction(st, "user.manage", listUsersHandler(st)).ServeHTTP)
		r.Post("/users", requireAction(st, "user.manage", createUserHandler(st)).ServeHTTP)
		r.Post("/vendor-accounts", requireAction(st, "user.manage", createVendorAccountHandler(st)).ServeHTTP)
		r.Patch("/users/{username}", requireAction(st, "user.manage", patchUserHandler(st)).ServeHTTP)
		r.Post("/users/{username}/totp/reset", requireAction(st, "user.manage", http.HandlerFunc(authHandlers.totpReset)).ServeHTTP)

		r.Post("/tokens", requireAction(st, "user.manage", createTokenHandler(st, opts.Enroll)).ServeHTTP)
		r.Get("/tokens", requireAction(st, "user.manage", listTokensHandler(st)).ServeHTTP)
		r.Delete("/tokens/{id}", requireAction(st, "user.manage", deleteTokenHandler(st)).ServeHTTP)

		r.Post("/api-tokens", requireAction(st, "user.manage", createAPITokenHandler(st)).ServeHTTP)
		r.Get("/api-tokens", requireAction(st, "user.manage", listAPITokensHandler(st)).ServeHTTP)
		r.Delete("/api-tokens/{id}", requireAction(st, "user.manage", deleteAPITokenHandler(st)).ServeHTTP)

		r.Get("/license", requireAction(st, "node.read", getLicenseHandler(st)).ServeHTTP)
		r.Post("/license/import", requireAction(st, "user.manage", importLicenseHandler(st)).ServeHTTP)
		r.Get("/license/activation-request", requireAction(st, "user.manage", exportActivationHandler(st, opts.CA)).ServeHTTP)
		r.Get("/alerts", requireAction(st, "node.read", listAlertsHandler(st)).ServeHTTP)
		r.Get("/maintenance", requireAction(st, "node.read", listMaintenanceHandler(st)).ServeHTTP)
		r.Post("/alert-channels", requireAction(st, "alert.write", createAlertChannelHandler(st)).ServeHTTP)
		r.Get("/alert-channels", requireAction(st, "node.read", listAlertChannelsHandler(st)).ServeHTTP)
		r.Put("/alert-channels/{id}", requireAction(st, "alert.write", updateAlertChannelHandler(st)).ServeHTTP)
		r.Delete("/alert-channels/{id}", requireAction(st, "alert.write", deleteAlertChannelHandler(st)).ServeHTTP)
		r.Post("/alert-silences", requireAction(st, "alert.write", createSilenceHandler(st)).ServeHTTP)
		r.Get("/alert-silences", requireAction(st, "node.read", listSilencesHandler(st)).ServeHTTP)
		r.Delete("/alert-silences/{id}", requireAction(st, "alert.write", deleteSilenceHandler(st)).ServeHTTP)
		r.Post("/nodes/{id}/maintenance", requireAction(st, "node.write", requireNodeScope(st, setMaintenanceHandler(st, "node"))).ServeHTTP)
		r.Delete("/nodes/{id}/maintenance", requireAction(st, "node.write", requireNodeScope(st, clearMaintenanceHandler(st, "node"))).ServeHTTP)
		r.Post("/deployments/{id}/maintenance", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, setMaintenanceHandler(st, "deployment"))).ServeHTTP)
		r.Delete("/deployments/{id}/maintenance", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, clearMaintenanceHandler(st, "deployment"))).ServeHTTP)

		r.Get("/metrics/query", requireAction(st, "node.read", metricsQueryHandler(opts.TSDB)).ServeHTTP)
		r.Get("/metrics/query_range", requireAction(st, "node.read", metricsQueryRangeHandler(opts.TSDB)).ServeHTTP)
		r.Get("/audit/logs", requireAction(st, "audit.read", listAuditLogsHandler(st)).ServeHTTP)
		r.Post("/audit/verify", requireAction(st, "audit.read", verifyAuditChainHandler(st)).ServeHTTP)

		r.Post("/tasks", requireAction(st, "node.exec", createTaskHandler(opts.Tasks, st)).ServeHTTP)
		r.Post("/commands", requireAction(st, "node.exec", createCommandHandler(opts.Tasks, st)).ServeHTTP)
		r.Get("/tasks", requireAction(st, "deployment.read", listTasksHandler(opts.Tasks, st)).ServeHTTP)
		r.Get("/package-jobs", requireAction(st, "deployment.read", listPackageJobsHandler(st)).ServeHTTP)
		r.Post("/package-jobs", requireAction(st, "deployment.apply", http.HandlerFunc(rejectPackageJobCron)).ServeHTTP)
		r.Get("/tasks/{id}", requireAction(st, "deployment.read", getTaskHandler(opts.Tasks, st)).ServeHTTP)
		r.Post("/tasks/{id}/cancel", requireAction(st, "node.exec", cancelTaskHandler(opts.Tasks, st)).ServeHTTP)
		r.Post("/files", requireAction(st, "node.exec", distributeHandler(opts.Tasks, st)).ServeHTTP)

		r.Post("/baseline/apply", requireAction(st, "node.write", baselineApplyHandler(opts.Tasks, st)).ServeHTTP)
		r.Get("/baseline/params", requireAction(st, "node.read", baselineParamsHandler(opts.Tasks, st)).ServeHTTP)

		r.Get("/catalog", requireAction(st, "package.read", catalogHandler(st)).ServeHTTP)
		r.Post("/catalog/apps", requireAction(st, "package.upload", createCatalogAppHandler(st)).ServeHTTP)
		r.Get("/catalog/apps/{id}", requireAction(st, "package.read", getCatalogAppHandler(st)).ServeHTTP)
		r.Put("/catalog/apps/{id}", requireAction(st, "package.upload", updateCatalogAppHandler(st)).ServeHTTP)
		r.Post("/catalog/apps/{id}/delivery-bundle", requireAction(st, "package.read", exportDeliveryBundleHandler(st, opts.Artifacts, opts.MasterKey, opts.StoreBundlePuller)).ServeHTTP)
		r.Post("/store/submissions/{id}/approve", requireAction(st, "package.upload", approveStoreSubmissionHandler(st, opts.MasterKey)).ServeHTTP)
		r.Post("/store/submissions/{id}/reject", requireAction(st, "package.upload", rejectStoreSubmissionHandler(st)).ServeHTTP)
		r.Post("/store/offline/export", requireAction(st, "package.read", exportOfflineStoreHandler(st, opts.Artifacts, opts.MasterKey, opts.StoreBundlePuller, opts.StoreBundleBinDir)).ServeHTTP)
		r.Post("/store/offline/import", requireAction(st, "package.upload", importOfflineStoreHandler(st, opts.Artifacts)).ServeHTTP)
		r.Get("/packages", requireAction(st, "package.read", listPackagesHandler(st)).ServeHTTP)
		r.Get("/packages/{id}", requireAction(st, "package.read", getPackageHandler(st)).ServeHTTP)
		r.Delete("/packages/{id}", requireAction(st, "package.upload", deletePackageHandler(st)).ServeHTTP)
		r.Post("/packages/import", requireAction(st, "package.upload", importPackageHandler(opts.Packages, st)).ServeHTTP)
		r.Post("/packages/validate", requireAction(st, "package.read", validatePackageHandler(st)).ServeHTTP)
		r.Post("/packages/build", requireAction(st, "package.upload", buildPackageHandler(opts.Packages, st, opts.MasterKey)).ServeHTTP)
		r.Post("/packages/sign", requireAction(st, "package.upload", signPackageHandler(st, opts.MasterKey)).ServeHTTP)
		// Batch deployment creates one preflighted task per node (agent or SSH);
		// the preview renders steps/files/preflight without side effects.
		r.Post("/packages/deploy", requireAction(st, "deployment.apply", deployHandler(opts.Tasks, st, opts.Artifacts, opts.MasterKey)).ServeHTTP)
		r.Post("/packages/deploy/preview", requireAction(st, "deployment.apply", deployPreviewHandler(opts.Tasks, st, opts.MasterKey)).ServeHTTP)
		r.Post("/packages/push-bundle", requireAction(st, "deployment.apply", pushBundleHandler(st, opts.Artifacts, opts.MasterKey, opts.StoreBundlePuller)).ServeHTTP)
		// External OCI container registries (Huawei SWR, Harbor, etc.) for
		// online docker.pull; opsx never stores images as a registry itself.
		r.Get("/registries", requireAction(st, "deployment.read", listRegistriesHandler(st)).ServeHTTP)
		r.Post("/registries", requireAction(st, "deployment.apply", createRegistryHandler(st, opts.MasterKey)).ServeHTTP)
		r.Put("/registries/{id}", requireAction(st, "deployment.apply", updateRegistryHandler(st, opts.MasterKey)).ServeHTTP)
		r.Delete("/registries/{id}", requireAction(st, "deployment.apply", deleteRegistryHandler(st)).ServeHTTP)
		r.Post("/registries/{id}/test", requireAction(st, "deployment.apply", testRegistryHandler(st, opts.MasterKey)).ServeHTTP)
		// Deployment instances bind one package to a set of targets;
		// deploy/upgrade/rollback run asynchronously (202) and the UI
		// polls the per-node state. Preview projects the plan read-only.
		r.Post("/deployments", requireDeploymentAction(st, "deployment.apply", createDeploymentHandler(opts.Deployments, opts.ExternalServices, st)).ServeHTTP)
		r.Get("/deployments", requireDeploymentAction(st, "deployment.read", listDeploymentsHandler(opts.Deployments, st)).ServeHTTP)
		r.Get("/deployments/{id}", requireDeploymentAction(st, "deployment.read", requireDeploymentScope(st, getDeploymentHandler(opts.Deployments, st))).ServeHTTP)
		r.Delete("/deployments/{id}", requireDeploymentAction(st, "deployment.delete", requireDeploymentScope(st, deleteDeploymentHandler(opts.Deployments, st))).ServeHTTP)
		r.Post("/deployments/{id}/deploy", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, deployDeploymentHandler(opts.Deployments, st))).ServeHTTP)
		r.Post("/deployments/{id}/upgrade", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, upgradeDeploymentHandler(opts.Deployments, opts.ExternalServices, opts.Artifacts, st, opts.MasterKey))).ServeHTTP)
		r.Post("/deployments/{id}/rollback", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, rollbackDeploymentHandler(opts.Deployments, st, opts.MasterKey))).ServeHTTP)
		r.Post("/deployments/{id}/actions", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, deploymentActionHandler(opts.Deployments, opts.Tasks, st, opts.MasterKey))).ServeHTTP)
		r.Post("/deployments/{id}/sync-status", requireDeploymentAction(st, "deployment.read", requireDeploymentScope(st, syncDeploymentStatusHandler(st, opts.MasterKey))).ServeHTTP)
		r.Get("/deployments/{id}/preview", requireDeploymentAction(st, "deployment.read", requireDeploymentScope(st, deploymentPreviewHandler(opts.Deployments))).ServeHTTP)
		r.Get("/deployments/{id}/patches", requireDeploymentAction(st, "deployment.read", requireDeploymentScope(st, listPatchesHandler(opts.Drift, opts.Deployments))).ServeHTTP)
		r.Delete("/deployments/{id}/patches/*", requireDeploymentAction(st, "deployment.apply", requireDeploymentScope(st, deletePatchHandler(opts.Drift))).ServeHTTP)
		r.Post("/adoptions", requireAction(st, "deployment.apply", createAdoptionHandler(opts.Adoptions, st)).ServeHTTP)
		r.Get("/adoptions", requireAction(st, "deployment.read", listAdoptionsHandler(opts.Adoptions, st)).ServeHTTP)
		r.Get("/adoptions/{name}", requireAction(st, "deployment.read", getAdoptionHandler(opts.Adoptions, st)).ServeHTTP)
		r.Get("/adoptions/{name}/preview", requireAction(st, "deployment.read", previewAdoptionHandler(opts.Adoptions, st)).ServeHTTP)
		r.Post("/adoptions/{name}/advance", requireAction(st, "deployment.apply", advanceAdoptionHandler(opts.Adoptions, st)).ServeHTTP)
		r.Post("/adoptions/{name}/abort", requireAction(st, "deployment.delete", abortAdoptionHandler(opts.Adoptions, st)).ServeHTTP)
		// Configuration drift: list and detail are read-only; accept is
		// synchronous (204); overwrite and check-now answer 202.
		r.Get("/drift", requireAction(st, "deployment.read", listDriftHandler(opts.Drift, opts.Deployments)).ServeHTTP)
		r.Post("/drift/check-now", requireAction(st, "deployment.apply", checkDriftHandler(opts.Drift)).ServeHTTP)
		r.Get("/drift/{id}", requireAction(st, "deployment.read", getDriftHandler(opts.Drift, opts.Deployments)).ServeHTTP)
		r.Post("/drift/{id}/accept", requireAction(st, "deployment.apply", acceptDriftHandler(opts.Drift)).ServeHTTP)
		r.Post("/drift/{id}/overwrite", requireAction(st, "deployment.apply", overwriteDriftHandler(opts.Drift, opts.Deployments, st)).ServeHTTP)
		// Product versions (Bundles): the bundle list is store-backed;
		// install expands a bundle synchronously (201), upgrade/resume/
		// component rollback run asynchronously (202) and the UI polls
		// the product state. Plan previews an upgrade read-only;
		// pending-backups/confirm-backup drive the D-35 backup pause.
		r.Get("/bundles", requireAction(st, "deployment.read", listBundlesHandler(st)).ServeHTTP)
		r.Post("/bundles/import", requireAction(st, "package.upload", importBundleHandler(opts.Packages, st)).ServeHTTP)
		r.Get("/products", requireAction(st, "deployment.read", listProductsHandler(opts.Products)).ServeHTTP)
		r.Post("/products/install", requireAction(st, "deployment.apply", installProductHandler(opts.Products, st)).ServeHTTP)
		r.Get("/products/{name}", requireAction(st, "deployment.read", getProductHandler(opts.Products)).ServeHTTP)
		r.Delete("/products/{name}", requireAction(st, "deployment.delete", deleteProductHandler(opts.Products)).ServeHTTP)
		r.Post("/products/{name}/upgrade", requireAction(st, "deployment.apply", upgradeProductHandler(opts.Products, st)).ServeHTTP)
		r.Post("/products/{name}/resume", requireAction(st, "deployment.apply", resumeProductHandler(opts.Products, st)).ServeHTTP)
		r.Get("/products/{name}/plan", requireAction(st, "deployment.read", productPlanHandler(opts.Products)).ServeHTTP)
		r.Get("/products/{name}/pending-backups", requireAction(st, "deployment.read", pendingBackupsHandler(opts.Products)).ServeHTTP)
		r.Post("/products/{name}/confirm-backup", requireAction(st, "deployment.confirm_backup", confirmProductBackupHandler(opts.Products, st)).ServeHTTP)
		r.Post("/products/{name}/components/{component}/rollback", requireAction(st, "deployment.apply", rollbackProductComponentHandler(opts.Products, st)).ServeHTTP)
		// Custom gateway routes: register parses the GatewayRoute YAML
		// manifest (nested overlaps warn via the response's warnings
		// field); check-conflicts previews the pairwise route overlap.
		r.Get("/gateway-routes", requireAction(st, "deployment.read", listGatewayRoutesHandler(opts.GatewayRoutes)).ServeHTTP)
		r.Post("/gateway-routes", requireAction(st, "deployment.apply", registerGatewayRouteHandler(opts.GatewayRoutes)).ServeHTTP)
		r.Delete("/gateway-routes/{name}", requireAction(st, "deployment.apply", deleteGatewayRouteHandler(opts.GatewayRoutes)).ServeHTTP)
		r.Post("/gateway-routes/check-conflicts", requireAction(st, "deployment.apply", checkGatewayRouteConflictsHandler(opts.GatewayRoutes)).ServeHTTP)
		// Shared configuration groups: CRUD plus apply, which redeploys
		// every affected deployment asynchronously (202).
		r.Get("/config-groups", requireAction(st, "deployment.read", listConfigGroupsHandler(opts.ConfigGroups)).ServeHTTP)
		r.Post("/config-groups", requireAction(st, "deployment.apply", createConfigGroupHandler(opts.ConfigGroups)).ServeHTTP)
		r.Get("/config-groups/{name}", requireAction(st, "deployment.read", getConfigGroupHandler(opts.ConfigGroups)).ServeHTTP)
		r.Put("/config-groups/{name}", requireAction(st, "deployment.apply", updateConfigGroupHandler(opts.ConfigGroups)).ServeHTTP)
		r.Delete("/config-groups/{name}", requireAction(st, "deployment.apply", deleteConfigGroupHandler(opts.ConfigGroups)).ServeHTTP)
		r.Post("/config-groups/{name}/apply", requireAction(st, "deployment.apply", applyConfigGroupHandler(opts.ConfigGroups, opts.Deployments, st)).ServeHTTP)
		// External services: register validates with plaintext secrets
		// before sealing; outputs are masked in every response. Check
		// revalidates on demand; sql-script generates the DBA provisioning
		// script per consumer.
		r.Get("/external-services", requireAction(st, "deployment.read", listExternalServicesHandler(opts.ExternalServices)).ServeHTTP)
		r.Post("/external-services", requireAction(st, "deployment.apply", registerExternalServiceHandler(opts.ExternalServices)).ServeHTTP)
		r.Get("/external-services/{name}", requireAction(st, "deployment.read", getExternalServiceHandler(opts.ExternalServices)).ServeHTTP)
		r.Delete("/external-services/{name}", requireAction(st, "deployment.apply", deleteExternalServiceHandler(opts.ExternalServices)).ServeHTTP)
		r.Post("/external-services/{name}/check", requireAction(st, "deployment.apply", checkExternalServiceHandler(opts.ExternalServices)).ServeHTTP)
		r.Get("/external-services/{name}/sql-script", requireAction(st, "deployment.read", externalServiceSQLScriptHandler(opts.ExternalServices)).ServeHTTP)
		// Site secrets: metadata only (never values), rotate:dual rotation
		// and explicit previous-value cleanup, keyed by siteKey.
		r.Get("/site-secrets", requireAction(st, "secret.use", listSiteSecretsHandler(opts.SiteSecrets)).ServeHTTP)
		r.Post("/site-secrets/{key}/rotate", requireAction(st, "secret.use", rotateSiteSecretHandler(opts.SiteSecrets, st)).ServeHTTP)
		r.Post("/site-secrets/{key}/clear-previous", requireAction(st, "secret.use", clearPreviousSiteSecretHandler(opts.SiteSecrets, st)).ServeHTTP)
		// Exact-path metadata list and upload. Artifact bytes are downloaded
		// via the mTLS endpoint /api/v1/artifacts/{sha256}. The server's
		// root mux sends the exact path here (so ServeMux does not
		// slash-redirect it) and dispatches DELETE under the download
		// prefix here as well; GET and HEAD stay on the downloader.
		r.Get("/artifacts", requireAction(st, "package.read", listArtifactsHandler(opts.Artifacts)).ServeHTTP)
		r.Post("/artifacts", requireAction(st, "package.upload", uploadArtifactHandler(opts.Artifacts)).ServeHTTP)
		r.Delete("/artifacts/{sha256}", requireAction(st, "package.upload", deleteArtifactHandler(st, opts.Artifacts)).ServeHTTP)
		r.Get("/trusted-keys", requireAction(st, "package.read", listTrustedKeysHandler(st)).ServeHTTP)
		r.Post("/trusted-keys", requireAction(st, "package.upload", addTrustedKeyHandler(st)).ServeHTTP)
		r.Delete("/trusted-keys/{key_id}", requireAction(st, "package.upload", removeTrustedKeyHandler(st)).ServeHTTP)
		r.Get("/signing-keys", requireAction(st, "package.read", listSigningKeysHandler(st)).ServeHTTP)
		r.Post("/signing-keys", requireAction(st, "package.upload", createSigningKeyHandler(st, opts.MasterKey)).ServeHTTP)
		r.Delete("/signing-keys/{key_id}", requireAction(st, "package.upload", deleteSigningKeyHandler(st, opts.MasterKey)).ServeHTTP)

		r.Post("/backup", requireAction(st, "user.manage", createBackupHandler(opts.DataDir)).ServeHTTP)
		r.Get("/backups", requireAction(st, "user.manage", listBackupsHandler(opts.DataDir)).ServeHTTP)
		r.Get("/backups/{name}/download", requireAction(st, "user.manage", downloadBackupHandler(opts.DataDir)).ServeHTTP)
		r.Get("/key-escrow/status", requireAction(st, "user.manage", keyEscrowStatusHandler(opts.MasterKeyFile)).ServeHTTP)

		r.Get("/instance-backups/sources", requireBackupAction(st, "deployment.read", listInstanceBackupSourcesHandler(opts.InstanceBackups)).ServeHTTP)
		r.Get("/instance-backups/schedules", requireBackupAction(st, "deployment.read", listInstanceBackupSchedulesHandler(opts.InstanceBackups)).ServeHTTP)
		r.Post("/instance-backups/schedules", requireBackupAction(st, "deployment.apply", saveInstanceBackupScheduleHandler(opts.InstanceBackups)).ServeHTTP)
		r.Delete("/instance-backups/schedules/{id}", requireBackupAction(st, "deployment.delete", deleteInstanceBackupScheduleHandler(opts.InstanceBackups)).ServeHTTP)
		r.Post("/instance-backups/schedules/{id}/run", requireBackupAction(st, "deployment.apply", runInstanceBackupScheduleHandler(opts.InstanceBackups)).ServeHTTP)
		r.Get("/instance-backups", requireBackupAction(st, "deployment.read", listInstanceBackupsHandler(opts.InstanceBackups)).ServeHTTP)
		r.Post("/instance-backups/{id}/verify", requireBackupAction(st, "deployment.apply", verifyInstanceBackupHandler(opts.InstanceBackups)).ServeHTTP)
		r.Post("/instance-backups/{id}/restore", requireBackupAction(st, "deployment.apply", restoreInstanceBackupHandler(opts.InstanceBackups, st)).ServeHTTP)

		r.Get("/settings", requireAction(st, "node.read", getSettingsHandler(st)).ServeHTTP)
		r.Put("/settings", requireAction(st, "user.manage", putSettingsHandler(st, opts.MasterKey)).ServeHTTP)
		r.Get("/environments", requireAction(st, "node.read", listEnvironmentsHandler(st)).ServeHTTP)
		r.Post("/environments", requireAction(st, "user.manage", createEnvironmentHandler(st)).ServeHTTP)
		r.Put("/environments/{name}", requireAction(st, "user.manage", updateEnvironmentHandler(st)).ServeHTTP)

		r.Post("/approvals", createApprovalHandler(st).ServeHTTP)
		r.Get("/approvals", listApprovalsHandler(st).ServeHTTP)
		r.Get("/approvals/policy", getApprovalPolicyHandler(st).ServeHTTP)
		r.Put("/approvals/policy", requireAction(st, "user.manage", putApprovalPolicyHandler(st)).ServeHTTP)
		r.Post("/approvals/{id}/approve", approveApprovalHandler(st).ServeHTTP)
		r.Post("/approvals/{id}/reject", rejectApprovalHandler(st).ServeHTTP)
	})
	return r
}

// writeError sends a JSON error body {"error": msg}, the error shape used
// by all management API endpoints.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeJSON sends v as a JSON response body with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
