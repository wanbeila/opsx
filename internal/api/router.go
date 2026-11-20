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

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/config"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/drift"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/external"
	"github.com/suaniao-tech/opsx/internal/gateway"
	"github.com/suaniao-tech/opsx/internal/pkgimport"
	"github.com/suaniao-tech/opsx/internal/product"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
	"github.com/suaniao-tech/opsx/internal/tsdb"
)

// Paths of the authentication endpoints. They are exempt from session
// authentication (login must be reachable without a session) and from
// CSRF protection (login is how a client obtains its first CSRF token).
const (
	loginPath  = "/api/v1/auth/login"
	logoutPath = "/api/v1/auth/logout"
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
	// Packages backs POST /api/v1/packages/import. When nil, that
	// endpoint returns 501 until the package importer is wired in.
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
	// Limiter enforces D-20 on remote_write. Nil writes every series.
	Limiter *tsdb.SeriesLimiter
	// OnSeriesDrop is called when a remote_write or agent batch drops
	// series. Nil only logs at the caller.
	OnSeriesDrop func(nodeID, target string, dropped int)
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

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(requestLogger)
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	})

	authHandlers := &authAPI{st: st}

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

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(CSRF(opts.CSRFEnabled))
		r.Use(SessionAuth(st, idleTimeout))
		r.Use(AuditLog(st))

		r.Post("/init", initHandler(st))

		r.Post("/auth/login", authHandlers.login)
		r.Post("/auth/logout", authHandlers.logout)
		r.Get("/auth/me", authHandlers.me)

		r.Get("/nodes", requireAction(st, "node.read", listNodesHandler(st)).ServeHTTP)
		r.Get("/nodes/{id}", requireAction(st, "node.read", getNodeHandler(st)).ServeHTTP)
		r.Delete("/nodes/{id}", requireAction(st, "node.write", deleteNodeHandler(st)).ServeHTTP)
		r.Get("/nodes/{id}/facts", requireAction(st, "node.read", nodeFactsHandler(st)).ServeHTTP)
		r.Get("/nodes/{id}/facts-history", requireAction(st, "node.read", nodeFactsHistoryHandler(st)).ServeHTTP)
		// SSE log stream: GET is CSRF-exempt; the handler forwards the
		// node's TailLogs stream and stores nothing.
		r.Get("/nodes/{id}/logs", requireAction(st, "node.read", logsHandler(opts.Sessions)).ServeHTTP)

		r.Post("/relay-groups", createRelayGroupHandler(st, opts.PushRelays))
		r.Get("/relay-groups", listRelayGroupsHandler(st))
		r.Delete("/relay-groups/{name}", deleteRelayGroupHandler(st))

		r.Post("/tokens", createTokenHandler(opts.Enroll))
		r.Get("/tokens", listTokensHandler(st))
		r.Delete("/tokens/{id}", deleteTokenHandler(st))

		r.Post("/api-tokens", createAPITokenHandler(st))
		r.Get("/api-tokens", listAPITokensHandler(st))
		r.Delete("/api-tokens/{id}", deleteAPITokenHandler(st))

		r.Get("/alerts", requireAction(st, "node.read", listAlertsHandler(st)).ServeHTTP)
		r.Get("/maintenance", requireAction(st, "node.read", listMaintenanceHandler(st)).ServeHTTP)
		r.Post("/alert-channels", createAlertChannelHandler(st))
		r.Get("/alert-channels", listAlertChannelsHandler(st))
		r.Put("/alert-channels/{id}", updateAlertChannelHandler(st))
		r.Delete("/alert-channels/{id}", deleteAlertChannelHandler(st))
		r.Post("/alert-silences", createSilenceHandler(st))
		r.Get("/alert-silences", listSilencesHandler(st))
		r.Delete("/alert-silences/{id}", deleteSilenceHandler(st))
		r.Post("/nodes/{id}/maintenance", requireAction(st, "node.write", setMaintenanceHandler(st, "node")).ServeHTTP)
		r.Delete("/nodes/{id}/maintenance", requireAction(st, "node.write", clearMaintenanceHandler(st, "node")).ServeHTTP)
		r.Post("/deployments/{id}/maintenance", setMaintenanceHandler(st, "deployment"))
		r.Delete("/deployments/{id}/maintenance", clearMaintenanceHandler(st, "deployment"))

		r.Get("/metrics/query", requireAction(st, "node.read", metricsQueryHandler(opts.TSDB)).ServeHTTP)
		r.Get("/metrics/query_range", requireAction(st, "node.read", metricsQueryRangeHandler(opts.TSDB)).ServeHTTP)
		r.Get("/audit/logs", requireAction(st, "audit.read", listAuditLogsHandler(st)).ServeHTTP)
		r.Post("/audit/verify", requireAction(st, "audit.read", verifyAuditChainHandler(st)).ServeHTTP)

		r.Post("/tasks", createTaskHandler(opts.Tasks, st))
		r.Get("/tasks", listTasksHandler(opts.Tasks))
		r.Get("/tasks/{id}", getTaskHandler(opts.Tasks))
		r.Post("/tasks/{id}/cancel", cancelTaskHandler(opts.Tasks))

		r.Post("/baseline/apply", requireAction(st, "node.write", baselineApplyHandler(opts.Tasks, st)).ServeHTTP)
		r.Get("/baseline/params", baselineParamsHandler(opts.Tasks, st))

		r.Get("/catalog", catalogHandler(st))
		r.Get("/packages", listPackagesHandler(st))
		r.Get("/packages/{id}", getPackageHandler(st))
		r.Post("/packages/import", importPackageHandler(opts.Packages, st))
		// Batch deployment creates one preflighted task per node; the
		// preview renders steps/files/preflight without side effects.
		r.Post("/packages/deploy", deployHandler(opts.Tasks, st))
		r.Post("/packages/deploy/preview", deployPreviewHandler(st))
		// Deployment instances bind one package to a set of targets;
		// deploy/upgrade/rollback run asynchronously (202) and the UI
		// polls the per-node state. Preview projects the plan read-only.
		r.Post("/deployments", createDeploymentHandler(opts.Deployments, opts.ExternalServices))
		r.Get("/deployments", listDeploymentsHandler(opts.Deployments))
		r.Get("/deployments/{id}", getDeploymentHandler(opts.Deployments))
		r.Delete("/deployments/{id}", deleteDeploymentHandler(opts.Deployments))
		r.Post("/deployments/{id}/deploy", deployDeploymentHandler(opts.Deployments, st))
		r.Post("/deployments/{id}/upgrade", upgradeDeploymentHandler(opts.Deployments, opts.ExternalServices, st))
		r.Post("/deployments/{id}/rollback", rollbackDeploymentHandler(opts.Deployments, st))
		r.Get("/deployments/{id}/preview", deploymentPreviewHandler(opts.Deployments))
		r.Get("/deployments/{id}/patches", listPatchesHandler(opts.Drift, opts.Deployments))
		r.Delete("/deployments/{id}/patches/*", deletePatchHandler(opts.Drift))
		// Configuration drift: list and detail are read-only; accept is
		// synchronous (204); overwrite and check-now answer 202.
		r.Get("/drift", listDriftHandler(opts.Drift, opts.Deployments))
		r.Post("/drift/check-now", checkDriftHandler(opts.Drift))
		r.Get("/drift/{id}", getDriftHandler(opts.Drift, opts.Deployments))
		r.Post("/drift/{id}/accept", acceptDriftHandler(opts.Drift))
		r.Post("/drift/{id}/overwrite", overwriteDriftHandler(opts.Drift, opts.Deployments, st))
		// Product versions (Bundles): the bundle list is store-backed;
		// install expands a bundle synchronously (201), upgrade/resume/
		// component rollback run asynchronously (202) and the UI polls
		// the product state. Plan previews an upgrade read-only;
		// pending-backups/confirm-backup drive the D-35 backup pause.
		r.Get("/bundles", listBundlesHandler(st))
		r.Get("/products", listProductsHandler(opts.Products))
		r.Post("/products/install", installProductHandler(opts.Products, st))
		r.Get("/products/{name}", getProductHandler(opts.Products))
		r.Delete("/products/{name}", deleteProductHandler(opts.Products))
		r.Post("/products/{name}/upgrade", upgradeProductHandler(opts.Products, st))
		r.Post("/products/{name}/resume", resumeProductHandler(opts.Products, st))
		r.Get("/products/{name}/plan", productPlanHandler(opts.Products))
		r.Get("/products/{name}/pending-backups", pendingBackupsHandler(opts.Products))
		r.Post("/products/{name}/confirm-backup", confirmProductBackupHandler(opts.Products, st))
		r.Post("/products/{name}/components/{component}/rollback", rollbackProductComponentHandler(opts.Products, st))
		// Custom gateway routes: register parses the GatewayRoute YAML
		// manifest (nested overlaps warn via the response's warnings
		// field); check-conflicts previews the pairwise route overlap.
		r.Get("/gateway-routes", listGatewayRoutesHandler(opts.GatewayRoutes))
		r.Post("/gateway-routes", registerGatewayRouteHandler(opts.GatewayRoutes))
		r.Delete("/gateway-routes/{name}", deleteGatewayRouteHandler(opts.GatewayRoutes))
		r.Post("/gateway-routes/check-conflicts", checkGatewayRouteConflictsHandler(opts.GatewayRoutes))
		// Shared configuration groups: CRUD plus apply, which redeploys
		// every affected deployment asynchronously (202).
		r.Get("/config-groups", listConfigGroupsHandler(opts.ConfigGroups))
		r.Post("/config-groups", createConfigGroupHandler(opts.ConfigGroups))
		r.Get("/config-groups/{name}", getConfigGroupHandler(opts.ConfigGroups))
		r.Put("/config-groups/{name}", updateConfigGroupHandler(opts.ConfigGroups))
		r.Delete("/config-groups/{name}", deleteConfigGroupHandler(opts.ConfigGroups))
		r.Post("/config-groups/{name}/apply", applyConfigGroupHandler(opts.ConfigGroups, opts.Deployments, st))
		// External services: register validates with plaintext secrets
		// before sealing; outputs are masked in every response. Check
		// revalidates on demand; sql-script generates the DBA provisioning
		// script per consumer.
		r.Get("/external-services", listExternalServicesHandler(opts.ExternalServices))
		r.Post("/external-services", registerExternalServiceHandler(opts.ExternalServices))
		r.Get("/external-services/{name}", getExternalServiceHandler(opts.ExternalServices))
		r.Delete("/external-services/{name}", deleteExternalServiceHandler(opts.ExternalServices))
		r.Post("/external-services/{name}/check", checkExternalServiceHandler(opts.ExternalServices))
		r.Get("/external-services/{name}/sql-script", externalServiceSQLScriptHandler(opts.ExternalServices))
		// Site secrets: metadata only (never values), rotate:dual rotation
		// and explicit previous-value cleanup, keyed by siteKey.
		r.Get("/site-secrets", listSiteSecretsHandler(opts.SiteSecrets))
		r.Post("/site-secrets/{key}/rotate", rotateSiteSecretHandler(opts.SiteSecrets))
		r.Post("/site-secrets/{key}/clear-previous", clearPreviousSiteSecretHandler(opts.SiteSecrets))
		// Exact-path metadata list; artifact bytes are downloaded via
		// the mTLS endpoint /api/v1/artifacts/{sha256} served elsewhere.
		// The server's root mux must also register this exact path (see
		// ArtifactsListHandler) to override ServeMux's slash redirect.
		r.Get("/artifacts", listArtifactsHandler(opts.Artifacts))
		r.Get("/trusted-keys", listTrustedKeysHandler(st))
		r.Post("/trusted-keys", addTrustedKeyHandler(st))
		r.Delete("/trusted-keys/{key_id}", removeTrustedKeyHandler(st))

		r.Post("/backup", createBackupHandler(opts.DataDir))
		r.Get("/backups", listBackupsHandler(opts.DataDir))
		r.Get("/backups/{name}/download", downloadBackupHandler(opts.DataDir))
		r.Get("/key-escrow/status", keyEscrowStatusHandler(opts.MasterKeyFile))

		r.Get("/settings", requireAction(st, "node.read", getSettingsHandler(st)).ServeHTTP)
		r.Put("/settings", putSettingsHandler(st))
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
