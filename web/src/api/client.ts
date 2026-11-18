import axios from 'axios'

// Names must match internal/auth/csrf.go on the control plane.
const CSRF_COOKIE = '_csrf'
const CSRF_HEADER = 'X-CSRF-Token'

function readCookie(name: string): string | undefined {
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`))
  return match ? decodeURIComponent(match[1]) : undefined
}

const client = axios.create({
  baseURL: '/api/v1',
  withCredentials: true,
})

// Double-submit-cookie CSRF protection: echo the JS-readable _csrf cookie
// in the X-CSRF-Token header. Login and safe methods are exempt on the
// backend, so attaching the token to every request is harmless.
client.interceptors.request.use((config) => {
  const token = readCookie(CSRF_COOKIE)
  if (token) {
    config.headers.set(CSRF_HEADER, token)
  }
  return config
})

export interface LoginResponse {
  username: string
  csrf_token: string
}

export function login(username: string, password: string) {
  return client.post<LoginResponse>('/auth/login', { username, password })
}

// ---- First-run initialization (internal/api/init.go) ----

export interface InitResponse {
  username: string
}

// initSystem consumes the one-time initialization token printed at first
// startup and creates the admin account with the chosen password.
export function initSystem(token: string, password: string) {
  return client.post<InitResponse>('/init', { token, password })
}

// Maps backend error responses ({"error": msg}) to user-facing text.
export function apiErrorMessage(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err)) {
    const serverMsg = (err.response?.data as { error?: string } | undefined)?.error
    if (serverMsg) return serverMsg
    if (!err.response) return '无法连接服务器，请稍后重试'
  }
  return fallback
}

// ---- Nodes (internal/api/nodes.go) ----

export interface NodeView {
  id: string
  hostname: string
  role: string
  group: string
  status: string // "online" | "offline"
  agent_version: string
  outdated: boolean
  last_addr: string
  last_seen: string | null // RFC3339; null while never connected
  clock_skew_ms: number
  suspected_copy: boolean
  cert_serial: string
  cert_not_after: string
  created_at: string
}

export function listNodes() {
  return client.get<{ nodes: NodeView[] }>('/nodes')
}

export function deleteNode(id: string) {
  return client.delete(`/nodes/${encodeURIComponent(id)}`)
}

// ---- Join tokens (internal/api/tokens.go) ----

export interface TokenView {
  id: string
  group: string
  expires_at: string
  used_at: string | null
}

export interface CreateTokenResponse {
  token: string
  ca_fingerprint: string // "sha256:<hex>"
}

export function listTokens() {
  return client.get<{ tokens: TokenView[] }>('/tokens')
}

// ttl is a Go duration string such as "1h"; empty selects the backend default.
export function createToken(group: string, ttl: string) {
  return client.post<CreateTokenResponse>('/tokens', { group, ttl })
}

export function deleteToken(id: string) {
  return client.delete(`/tokens/${encodeURIComponent(id)}`)
}

// ---- Metrics (internal/api/metrics.go, Prometheus HTTP API shape) ----

// Instant-vector sample: value is [unixSeconds, "<number>"].
export interface VectorSample {
  metric: Record<string, string>
  value: [number, string]
}

export interface QueryResponse {
  status: string
  data: {
    resultType: string
    result: VectorSample[]
  }
}

export function queryMetrics(query: string) {
  return client.get<QueryResponse>('/metrics/query', { params: { query } })
}

// ---- Tasks (internal/api/tasks.go) ----

export interface TaskStepView {
  id: string
  idempotency_key: string
  module: string
  args: Record<string, unknown>
  timeout_seconds: number
}

export interface TaskView {
  id: string
  node_id: string
  instance: string
  status: string // pending|running|succeeded|failed|cancelled|unknown
  steps: TaskStepView[]
  created_at: string
  updated_at: string
}

export interface TaskEventView {
  task_id: string
  step_id: string
  seq: number
  type: string
  timestamp: string
  message: string
  exit_code: number
  result?: Record<string, unknown>
}

export function listTasks(nodeID?: string, status?: string) {
  return client.get<{ tasks: TaskView[] }>('/tasks', {
    params: { node_id: nodeID || undefined, status: status || undefined },
  })
}

export function getTask(id: string) {
  return client.get<{ task: TaskView; events: TaskEventView[] }>(
    `/tasks/${encodeURIComponent(id)}`,
  )
}

export function cancelTask(id: string) {
  return client.post(`/tasks/${encodeURIComponent(id)}/cancel`)
}

// ---- Packages & deployment (internal/api/packages.go, deploy.go) ----

export interface PackageView {
  id: string
  name: string
  version: string
  revision: number
  trust: string // builtin|signed|unsigned
  created_at: string
}

export function listPackages() {
  return client.get<{ packages: PackageView[] }>('/packages')
}

export interface DeployTargetResult {
  node_id: string
  task_id: string
  status: string
  error: string
  note?: string
}

export interface DeployRequest {
  package_id: string
  node_ids?: string[]
  group?: string
  params?: Record<string, unknown>
  instance?: string
}

export function deployPackage(req: DeployRequest) {
  return client.post<{ tasks: DeployTargetResult[] }>('/packages/deploy', req)
}

export interface PreviewFile {
  path: string
  content: string
  mode: string
}

export interface DeployPreview {
  steps: { id: string; module: string; args: Record<string, unknown> }[]
  files: PreviewFile[]
  preflight: { type: string; args: Record<string, unknown> }[]
}

export function deployPreview(packageID: string, nodeID: string, params?: Record<string, unknown>) {
  return client.post<DeployPreview>('/packages/deploy/preview', {
    package_id: packageID,
    node_id: nodeID,
    params: params ?? {},
  })
}

// PackageDetail is served by GET /api/v1/packages/{id}: the summary plus
// the original package.yaml (manifest) and artifacts.lock (lock) text.
export interface PackageDetail {
  package: PackageView
  manifest: string
  lock: string
}

export function getPackage(id: string) {
  return client.get<PackageDetail>(`/packages/${encodeURIComponent(id)}`)
}

// ---- Deployments (internal/api/deployments.go, M3-P1 Task 10 contract) ----

export interface DeploymentNodeView {
  node_id: string
  current_version: string
  previous_version: string
  status: string // pending|deploying|running|failed|rolled_back
  release_dir: string
  updated_at: string
}

export interface DeploymentTargets {
  group?: string
  nodes?: string[]
}

export interface DeploymentRollout {
  batch: number
  max_failures: number
}

export interface DeploymentView {
  id: string
  name: string
  package_id: string
  runtime: string // systemd|compose
  targets: DeploymentTargets
  values: Record<string, unknown>
  // bind maps a package dependency name (requires) to a target name:
  // another deployment or a registered external service (M3-P2).
  bind?: Record<string, string>
  rollout: DeploymentRollout
  replicas: number
  created_at: string
  updated_at: string
  nodes: DeploymentNodeView[]
}

export function listDeployments() {
  return client.get<{ deployments: DeploymentView[] }>('/deployments')
}

// getDeployment returns the deployment object directly (no wrapper),
// including per-node state.
export function getDeployment(id: string) {
  return client.get<DeploymentView>(`/deployments/${encodeURIComponent(id)}`)
}

export interface CreateDeploymentRequest {
  name: string
  package_id: string
  runtime: string
  targets: DeploymentTargets
  values?: Record<string, unknown>
  // bind resolves package requires: dependency name -> deployment or
  // external service name. Secret values inside values are write-only.
  bind?: Record<string, string>
  rollout?: DeploymentRollout
  replicas?: number
}

export function createDeployment(req: CreateDeploymentRequest) {
  return client.post<DeploymentView>('/deployments', req)
}

export function deleteDeployment(id: string) {
  return client.delete(`/deployments/${encodeURIComponent(id)}`)
}

// deploy/upgrade/rollback are asynchronous: the backend answers 202 and
// the UI polls deployment node state until the rollout settles.
export function deployDeployment(id: string) {
  return client.post(`/deployments/${encodeURIComponent(id)}/deploy`)
}

// extra carries optional bind/values updates alongside the target package
// (M3-P2 binding editor). Secret values are write-only: omit a key to keep
// its current value.
export function upgradeDeployment(
  id: string,
  packageID: string,
  extra?: { bind?: Record<string, string>; values?: Record<string, unknown> },
) {
  return client.post(`/deployments/${encodeURIComponent(id)}/upgrade`, {
    package_id: packageID,
    ...(extra?.bind && Object.keys(extra.bind).length > 0 ? { bind: extra.bind } : {}),
    ...(extra?.values && Object.keys(extra.values).length > 0 ? { values: extra.values } : {}),
  })
}

export function rollbackDeployment(id: string) {
  return client.post(`/deployments/${encodeURIComponent(id)}/rollback`)
}

export interface DeploymentPreview {
  steps: { id: string; module: string; args: Record<string, unknown> }[]
  files: PreviewFile[]
  changes: string[]
  preflight: { type: string; args: Record<string, unknown> }[]
}

export function deploymentPreview(id: string, packageID: string) {
  return client.get<DeploymentPreview>(`/deployments/${encodeURIComponent(id)}/preview`, {
    params: { package_id: packageID },
  })
}

// ---- Logs SSE (internal/api/logs.go) ----

// logStreamURL builds the SSE endpoint URL; EventSource sends the
// session cookie automatically (same origin).
export function logStreamURL(
  nodeID: string,
  source: 'journald' | 'container',
  target: string,
  tail: number,
): string {
  const params = new URLSearchParams({ source, tail: String(tail), follow: 'true' })
  if (source === 'journald') params.set('unit', target)
  else params.set('container', target)
  return `/api/v1/nodes/${encodeURIComponent(nodeID)}/logs?${params.toString()}`
}

export interface LogLine {
  timestamp: number // Unix ms
  stream: string // stdout|stderr
  message: string
}

// ---- Audit (internal/api/audit.go) ----

export interface AuditLogView {
  id: number
  timestamp: string
  actor: string
  source_ip: string
  action: string
  target_type: string
  target_id: string
  params: string
  result: string // success|failure|denied
}

export function listAuditLogs(params?: { start?: string; end?: string; limit?: number }) {
  return client.get<{ logs: AuditLogView[] }>('/audit/logs', { params })
}

export function verifyAuditChain() {
  return client.post<{ valid: boolean; error?: string }>('/audit/verify')
}

// ---- Node detail (internal/api/nodes.go, node_facts.go) ----

export interface NodeIdentity {
  machine_id: string
  macs: string[]
  hostname: string
  disk_serials: string[]
}

export interface NodeDetail {
  id: string
  hostname: string
  role: string
  group: string
  identity: NodeIdentity
  status: string
  agent_version: string
  outdated: boolean
  last_addr: string
  last_seen: string | null
  clock_skew_ms: number
  suspected_copy: boolean
  cert_serial: string
  cert_not_after: string
  created_at: string
}

// getNode returns the node object directly (no wrapper).
export function getNode(id: string) {
  return client.get<NodeDetail>(`/nodes/${encodeURIComponent(id)}`)
}

export interface DiskView {
  mountpoint: string
  device: string
  fstype: string
  total_bytes: number
}

export interface NicView {
  name: string
  mac: string
  addrs: string[]
}

export interface FactsView {
  hostname: string
  os: string
  os_version: string
  kernel: string
  arch: string
  cpu_cores: number
  memory_bytes: number
  disks: DiskView[]
  nics: NicView[]
  timezone: string
  docker_version: string
  containerd_version: string
  selinux: string
  firewall: string
}

export function getNodeFacts(id: string) {
  return client.get<FactsView>(`/nodes/${encodeURIComponent(id)}/facts`)
}

export function getNodeFactsHistory(id: string) {
  return client.get<{ history: { changed_at: string; facts: FactsView }[] }>(
    `/nodes/${encodeURIComponent(id)}/facts-history`,
  )
}

// ---- Baseline (internal/api/baseline.go) ----

export function getBaselineParams(nodeID: string) {
  return client.get('/baseline/params', { params: { node_id: nodeID } })
}

export function applyBaseline(nodeID: string, params: Record<string, unknown>) {
  return client.post<{ task_id: string; status: string; error?: string }>('/baseline/apply', {
    node_id: nodeID,
    params,
  })
}

// ---- Metrics range (internal/api/metrics.go, Prometheus matrix shape) ----

export interface MatrixSample {
  metric: Record<string, string>
  values: [number, string][]
}

export interface RangeQueryResponse {
  status: string
  data: { resultType: string; result: MatrixSample[] }
}

export function queryMetricsRange(query: string, start: string, end: string, step: string) {
  return client.get<RangeQueryResponse>('/metrics/query_range', {
    params: { query, start, end, step },
  })
}

// ---- Backup & key escrow (internal/api/backup.go) ----

export interface BackupView {
  name: string
  size: number
  created_at: string
}

export function createBackup() {
  return client.post<BackupView>('/backup')
}

export function listBackups() {
  return client.get<{ backups: BackupView[] }>('/backups')
}

export function backupDownloadURL(name: string) {
  return `/api/v1/backups/${encodeURIComponent(name)}/download`
}

export function keyEscrowStatus() {
  return client.get<{ master_key_present: boolean; master_key_file: string }>('/key-escrow/status')
}

// ---- Settings (internal/api/settings.go) ----

export type SettingsMap = Record<string, string>

export function getSettings() {
  return client.get<{ settings: SettingsMap; defaults: SettingsMap }>('/settings')
}

export function putSettings(settings: SettingsMap) {
  return client.put<{ settings: SettingsMap; defaults: SettingsMap }>('/settings', { settings })
}

// ---- Config groups (internal/api/configgroups.go, M3-P2 Task 10 contract) ----

export interface ConfigGroupView {
  name: string
  // schema is a JSON Schema subset; the API may hand it back as an object
  // or as the stored YAML text. Both spellings are accepted on write.
  schema: unknown
  values: Record<string, unknown>
  created_at: string
  updated_at: string
}

export function listConfigGroups() {
  return client.get<{ config_groups: ConfigGroupView[] }>('/config-groups')
}

// getConfigGroup returns the group object directly (no wrapper).
export function getConfigGroup(name: string) {
  return client.get<ConfigGroupView>(`/config-groups/${encodeURIComponent(name)}`)
}

export function createConfigGroup(req: {
  name: string
  schema?: unknown
  values: Record<string, unknown>
}) {
  return client.post<ConfigGroupView>('/config-groups', req)
}

export function updateConfigGroup(
  name: string,
  req: { schema?: unknown; values: Record<string, unknown> },
) {
  return client.put<ConfigGroupView>(`/config-groups/${encodeURIComponent(name)}`, req)
}

export function deleteConfigGroup(name: string) {
  return client.delete(`/config-groups/${encodeURIComponent(name)}`)
}

// applyConfigGroup answers 202: referencing deployments are re-rendered
// asynchronously (config-only redeploy), the UI polls deployment state.
export function applyConfigGroup(name: string) {
  return client.post(`/config-groups/${encodeURIComponent(name)}/apply`)
}

// ---- External services (internal/api/externalservices.go, M3-P2) ----

export interface ExternalServiceView {
  name: string
  provides: string // postgres|mysql|redis|http|...
  version: string
  // outputs/health may arrive as objects or as the stored JSON text;
  // secret outputs are masked to "******" (or kept as secretRef markers).
  outputs: Record<string, unknown> | string
  health: { tcp?: { host: string; port: number }; http?: { url: string } } | string
  created_at: string
  updated_at: string
}

export interface ExternalCheckResult {
  reachable: boolean
  database_exists: boolean
  missing_privileges: string[]
  error: string
}

// normalizeCheckResult accepts the snake_case API contract and the raw
// Go-struct PascalCase spelling, so the panel works with either backend
// serialization.
export function normalizeCheckResult(raw: unknown): ExternalCheckResult {
  const r = (raw ?? {}) as Record<string, unknown>
  const pick = <T,>(snake: string, pascal: string, fallback: T): T => {
    if (r[snake] !== undefined) return r[snake] as T
    if (r[pascal] !== undefined) return r[pascal] as T
    return fallback
  }
  return {
    reachable: pick('reachable', 'Reachable', false),
    database_exists: pick('database_exists', 'DatabaseExists', false),
    missing_privileges: pick('missing_privileges', 'MissingPrivileges', [] as string[]),
    error: pick('error', 'Error', ''),
  }
}

export function listExternalServices() {
  return client.get<{ external_services: ExternalServiceView[] }>('/external-services')
}

export function getExternalService(name: string) {
  return client.get<ExternalServiceView>(`/external-services/${encodeURIComponent(name)}`)
}

// registerExternalService posts the ExternalService YAML manifest plus the
// write-only secret plaintexts. Success answers 201 with the stored record;
// a failed validation answers 400 with the CheckResult (nothing stored).
export function registerExternalService(manifest: string, secrets: Record<string, string>) {
  return client.post<ExternalServiceView>('/external-services', { manifest, secrets })
}

export function deleteExternalService(name: string) {
  return client.delete(`/external-services/${encodeURIComponent(name)}`)
}

export function checkExternalService(name: string) {
  return client.post<ExternalCheckResult>(
    `/external-services/${encodeURIComponent(name)}/check`,
  )
}

export function externalServiceSQLScript(name: string, consumers: string[]) {
  return client.get<{ script: string }>(
    `/external-services/${encodeURIComponent(name)}/sql-script`,
    { params: { consumers: consumers.join(',') } },
  )
}

// ---- Site secrets (internal/api/sitesecrets.go, M3-P2) ----

// SiteSecretMeta is metadata only: secret values are never returned.
export interface SiteSecretMeta {
  name: string
  generate: string // random32|random64|hex64|pkcs12|tls-cert|...
  immutable: boolean
  dual: boolean
  has_previous: boolean
  created_at: string
  rotated_at: string | null
}

export function listSiteSecrets() {
  return client.get<{ secrets: SiteSecretMeta[] }>('/site-secrets')
}

export function rotateSiteSecret(key: string) {
  return client.post(`/site-secrets/${encodeURIComponent(key)}/rotate`)
}

export function clearSiteSecretPrevious(key: string) {
  return client.post(`/site-secrets/${encodeURIComponent(key)}/clear-previous`)
}

export default client