import axios, { type AxiosError } from 'axios'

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

let authRedirectStarted = false

function isAuthRequest(url: string | undefined): boolean {
  if (!url) return false
  return (
    url.includes('/auth/login') ||
    url.includes('/auth/ldap') ||
    url.includes('/auth/oidc') ||
    url.includes('/init')
  )
}

function markSilent(err: unknown) {
  if (axios.isAxiosError(err)) {
    ;(err as AxiosError & { opsxSilent?: boolean }).opsxSilent = true
  }
}

export function isSilentAuthError(err: unknown): boolean {
  return axios.isAxiosError(err) && Boolean((err as AxiosError & { opsxSilent?: boolean }).opsxSilent)
}

// redirectToLogin sends an expired session to the login page once.
// The original path is kept so a successful login can return there.
export function redirectToLogin() {
  if (typeof window === 'undefined' || authRedirectStarted) return
  const path = window.location.pathname
  if (path === '/login' || path === '/init') return
  authRedirectStarted = true
  const from = window.location.pathname + window.location.search
  window.location.assign(`/login?from=${encodeURIComponent(from)}`)
}

// loginRedirectTarget is the in-app path to open after a successful login.
export function loginRedirectTarget(from: string | null): string {
  if (!from || !from.startsWith('/') || from.startsWith('//') || from.startsWith('/login') || from.startsWith('/init')) {
    return '/overview'
  }
  return from
}

client.interceptors.response.use(
  (response) => response,
  (err: unknown) => {
    if (axios.isAxiosError(err) && err.response?.status === 401 && !isAuthRequest(err.config?.url)) {
      const serverMsg = (err.response.data as { error?: string } | undefined)?.error
      if (serverMsg === 'unauthorized') {
        markSilent(err)
        redirectToLogin()
      }
    }
    return Promise.reject(err)
  },
)

export interface LoginResponse {
  username?: string
  csrf_token?: string
  totp_required?: boolean
  challenge?: string
  enrollment_required?: boolean
}

export function login(username: string, password: string) {
  return client.post<LoginResponse>('/auth/login', { username, password })
}

export function loginTotp(challenge: string, code: string) {
  return client.post<LoginResponse>('/auth/login/totp', { challenge, code })
}

export function externalLoginMethods() {
  return client.get<{ oidc: boolean; ldap: boolean }>('/auth/external')
}

export function loginLDAP(username: string, password: string) {
  return client.post<LoginResponse>('/auth/ldap', { username, password })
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
  if (isSilentAuthError(err)) return ''
  if (axios.isAxiosError(err)) {
    const serverMsg = (err.response?.data as { error?: string } | undefined)?.error
    if (serverMsg === 'unauthorized') return ''
    if (serverMsg) return serverMsg
    if (!err.response) return '无法连接服务器，请稍后重试'
  }
  return fallback
}

// notifyError surfaces an API failure unless the session just expired
// and the page is already leaving for the login screen.
export function notifyError(api: { error: (content: string) => void }, err: unknown, fallback: string) {
  if (isSilentAuthError(err)) return
  const text = apiErrorMessage(err, fallback)
  if (!text) return
  api.error(text)
}

// ---- Nodes (internal/api/nodes.go, ssh_nodes.go) ----

export type NodeAccessMode = 'ssh' | 'agent'

export interface NodeSSHView {
  host: string
  port: number
  user: string
  auth_type: 'key' | 'password'
  credential_mode: 'stored' | 'ephemeral'
  has_credential: boolean
  host_key_fp: string
  deploy_root: string
  jump_host?: string
  jump_port?: number
  jump_user?: string
  jump_auth_type?: 'key' | 'password'
  jump_host_key_fp?: string
}

export interface NodeView {
  id: string
  hostname: string
  role: string
  group: string
  status: string // "online" | "offline" | "stopped" | "pending"
  agent_version: string
  outdated: boolean
  last_addr: string
  last_seen: string | null // RFC3339; null while never connected
  clock_skew_ms: number
  suspected_copy: boolean
  cert_serial: string
  cert_not_after: string
  created_at: string
  access_mode: NodeAccessMode
  ssh?: NodeSSHView
}

export interface UpsertSSHNodeRequest {
  id?: string
  hostname?: string
  group?: string
  host: string
  port?: number
  user: string
  auth_type: 'key' | 'password'
  credential_mode: 'stored' | 'ephemeral'
  password?: string
  private_key_pem?: string
  passphrase?: string
  clear_credential?: boolean
  host_key_fp?: string
  deploy_root?: string
  jump_host?: string
  jump_port?: number
  jump_user?: string
  jump_auth_type?: 'key' | 'password'
  jump_password?: string
  jump_private_key_pem?: string
  jump_passphrase?: string
  jump_host_key_fp?: string
}

export interface SSHOneShotCredentials {
  auth_type?: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
  host_key_fp?: string
  host_key_fingerprint?: string
  jump_password?: string
  jump_private_key_pem?: string
  jump_passphrase?: string
}

export interface TestSSHNodeResult {
  ok: boolean
  status: string
  os?: string
  arch?: string
  docker_version?: string
  host_key_fingerprint?: string
  message: string
}

export interface InstallNodeAgentRequest extends SSHOneShotCredentials {
  server_url?: string
  use_reverse_tunnel?: boolean
  remote_bind_port?: number
  enable_port_forward?: boolean
  enable_manage?: boolean
  artifact_sha256?: string
}

export interface InstallNodeAgentResult {
  node: NodeView
  result: BootstrapResult
  tunnel?: SSHTunnelView | null
}

export interface UninstallNodeAgentRequest {
  purge?: boolean
  delete_node?: boolean
}

export interface UninstallNodeAgentResult {
  task_id: string
  deleted: boolean
  node?: NodeView
}

export function listNodes() {
  return client.get<{ nodes: NodeView[] }>('/nodes')
}

export function createSSHNode(req: UpsertSSHNodeRequest) {
  return client.post<{ node: NodeView }>('/nodes/ssh', req)
}

export function updateSSHNode(id: string, req: UpsertSSHNodeRequest) {
  return client.put<{ node: NodeView }>(`/nodes/${encodeURIComponent(id)}/ssh`, req)
}

export function testSSHNode(id: string, req?: SSHOneShotCredentials) {
  return client.post<TestSSHNodeResult>(`/nodes/${encodeURIComponent(id)}/test-ssh`, req ?? {}, {
    timeout: 30_000,
  })
}

export function installNodeAgent(id: string, req?: InstallNodeAgentRequest) {
  return client.post<InstallNodeAgentResult>(
    `/nodes/${encodeURIComponent(id)}/install-agent`,
    req ?? {},
    { timeout: 180_000 },
  )
}

export function uninstallNodeAgent(id: string, req?: UninstallNodeAgentRequest) {
  return client.post<UninstallNodeAgentResult>(
    `/nodes/${encodeURIComponent(id)}/uninstall-agent`,
    req ?? {},
  )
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

export interface PackageJobView {
  name: string
  next_run: string
}

export function listPackageJobs() {
  return client.get<{ jobs: PackageJobView[] }>('/package-jobs')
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
  signer_key_id: string
  created_at: string
}

export function listPackages() {
  return client.get<{ packages: PackageView[] }>('/packages')
}

export interface RuntimeReadiness {
  ready: boolean
  mode: 'online' | 'offline' | 'missing'
  missing_artifacts?: string[]
}

export interface CatalogInstalledNode {
  node_id: string
  hostname: string
  instance: string
  package_id: string
  version: string
  previous_version?: string
  pending_version?: string
  status: string
  params?: Record<string, unknown>
  updated_at: string
}

export interface CatalogItem {
  package_id: string
  name: string
  version: string
  title?: string
  category?: string
  description?: string
  readme?: string
  platforms?: string[]
  provides?: string[]
  scope?: string
  trust?: string
  runtimes: string[]
  recommended: string
  params?: Record<string, unknown>
  runtime_status?: Record<string, RuntimeReadiness>
  installed_nodes?: CatalogInstalledNode[]
}

export function listCatalog(arch?: string) {
  return client.get<{ catalog: CatalogItem[] }>('/catalog', { params: arch ? { arch } : undefined })
}

export interface CreateCatalogAppRequest {
  name: string
  version: string
  image: string
  category?: string
  platforms?: string[]
  host_port?: number
  container_port?: number
  data_dir?: string
  container_data?: string
  env?: Record<string, string>
  compose_yaml?: string
}

export function createCatalogApp(req: CreateCatalogAppRequest) {
  return client.post<{ package_id: string; name: string; version: string }>('/catalog/apps', req)
}

export interface EditablePreflightItem {
  type: string
  path?: string
  min?: string
  port?: string
  constraint?: string
  mode?: string
  packages?: string[]
  url?: string
}

export interface CatalogAppDetail {
  package_id: string
  name: string
  version: string
  revision: number
  trust: string
  signer_key_id: string
  title: string
  category: string
  description: string
  readme: string
  manifest_yaml: string
  templates: Record<string, string>
  preflight: EditablePreflightItem[]
}

export interface UpdateCatalogAppRequest {
  title?: string
  category?: string
  description?: string
  readme?: string
  manifest_yaml?: string
  templates?: Record<string, string>
  preflight?: EditablePreflightItem[]
  apply_preflight?: boolean
}

export function getCatalogApp(id: string) {
  return client.get<CatalogAppDetail>(`/catalog/apps/${encodeURIComponent(id)}`)
}

export function updateCatalogApp(id: string, req: UpdateCatalogAppRequest) {
  return client.put<CatalogAppDetail>(`/catalog/apps/${encodeURIComponent(id)}`, req)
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
  runtime?: string
  ignore_soft_preflight?: boolean
  ssh_credentials?: Record<string, SSHOneShotCredentials>
}

export function deployPackage(req: DeployRequest, approvalId?: string) {
  return client.post<{ tasks: DeployTargetResult[] }>('/packages/deploy', req, approvalConfig(approvalId))
}

export interface PreviewFile {
  path: string
  content: string
  mode: string
}

export interface PreflightOutcomeView {
  id: string
  type: string
  args: Record<string, unknown>
  ok: boolean
  message: string
}

export interface DeployPreview {
  runtime?: string
  steps: { id: string; module: string; args: Record<string, unknown> }[]
  files: PreviewFile[]
  preflight: { type: string; args: Record<string, unknown> }[]
  preflight_ok?: boolean
  preflight_error?: string
  preflight_results?: PreflightOutcomeView[]
}

export function deployPreview(
  packageID: string,
  nodeID: string,
  params?: Record<string, unknown>,
  opts?: {
    instance?: string
    runtime?: string
    checkEnv?: boolean
    sshCredentials?: Record<string, SSHOneShotCredentials>
  },
) {
  return client.post<DeployPreview>('/packages/deploy/preview', {
    package_id: packageID,
    node_id: nodeID,
    params: params ?? {},
    ...(opts?.instance ? { instance: opts.instance } : {}),
    ...(opts?.runtime ? { runtime: opts.runtime } : {}),
    ...(opts?.checkEnv ? { check_env: true } : {}),
    ...(opts?.sshCredentials && Object.keys(opts.sshCredentials).length > 0
      ? { ssh_credentials: opts.sshCredentials }
      : {}),
  })
}

export interface SSHComposeContainerStatus {
  name: string
  service: string
  state: string
  status: string
  ports: string
}

export interface SSHComposeStatusResponse {
  instance: string
  instance_dir: string
  containers: SSHComposeContainerStatus[]
}

export interface SSHComposeLogsResponse {
  instance: string
  instance_dir: string
  logs: string
}

export function getSSHComposeStatus(
  nodeID: string,
  instance: string,
  creds?: SSHOneShotCredentials,
) {
  const hasOneShot = Boolean(creds && (creds.password || creds.private_key_pem))
  if (hasOneShot) {
    return client.post<SSHComposeStatusResponse>(
      `/nodes/${encodeURIComponent(nodeID)}/ssh-compose/status`,
      { instance, ...creds },
      { timeout: 30_000 },
    )
  }
  return client.get<SSHComposeStatusResponse>(
    `/nodes/${encodeURIComponent(nodeID)}/ssh-compose/status`,
    { params: { instance }, timeout: 30_000 },
  )
}

export function getSSHComposeLogs(
  nodeID: string,
  instance: string,
  tail = 100,
  creds?: SSHOneShotCredentials,
) {
  const hasOneShot = Boolean(creds && (creds.password || creds.private_key_pem))
  if (hasOneShot) {
    return client.post<SSHComposeLogsResponse>(
      `/nodes/${encodeURIComponent(nodeID)}/ssh-compose/logs`,
      { instance, tail, ...creds },
      { timeout: 30_000 },
    )
  }
  return client.get<SSHComposeLogsResponse>(
    `/nodes/${encodeURIComponent(nodeID)}/ssh-compose/logs`,
    { params: { instance, tail }, timeout: 30_000 },
  )
}

// PackageUsage is the used_by object on GET /api/v1/packages/{id}.
// Each list is always an array (empty when nothing references the package).
export interface PackageUsage {
  deployments: string[]
  adoptions: string[]
  bundles: string[]
}

// PackageDetail is served by GET /api/v1/packages/{id}: the summary plus
// the original package.yaml (manifest), artifacts.lock (lock) text, the
// decoded templates map, and the deployments, adoptions, and bundles that
// reference the package.
export interface PackageDetail {
  package: PackageView
  manifest: string
  lock: string
  templates: Record<string, string>
  used_by: PackageUsage
}

export function getPackage(id: string) {
  return client.get<PackageDetail>(`/packages/${encodeURIComponent(id)}`)
}

// importPackage posts a .opsx archive and an optional detached signature.
// Success is {package}. Re-importing the same id replaces it.
export function importPackage(archive: File, sig?: File | null) {
  const body = new FormData()
  body.append('archive', archive)
  if (sig) body.append('sig', sig)
  return client.post<{ package: PackageView }>('/packages/import', body)
}

// PackageBuildInput is the JSON body of POST /api/v1/packages/validate.
// templates and scripts use archive member names (templates/…, scripts/…).
export interface PackageBuildInput {
  manifest: string
  lock: string
  templates?: Record<string, string>
  scripts?: Record<string, string>
}

export interface PackageBuildSign {
  key_id: string
  totp_code: string
}

export type PackageBuildMode = 'download' | 'import'

export interface PackageBuildRequest extends PackageBuildInput {
  mode: PackageBuildMode
  sign?: PackageBuildSign
}

// PackageExistingStatus is existing_status on a successful validate preview.
export type PackageExistingStatus = 'none' | 'replaceable' | 'in_use' | 'builtin'

export interface PackageValidation {
  valid: boolean
  target_id: string
  errors: string[]
  missing_artifacts: string[]
  rendered_templates: Record<string, string>
  has_scripts: boolean
  existing_status: PackageExistingStatus
  used_by: PackageUsage
}

export type PackageBuildResult =
  | { mode: 'download'; blob: Blob; filename: string }
  | { mode: 'import'; package: PackageView }

function packageSourceBody(input: PackageBuildInput) {
  return {
    manifest: input.manifest,
    lock: input.lock,
    templates: input.templates ?? {},
    scripts: input.scripts ?? {},
  }
}

function filenameFromContentDisposition(header: string): string | null {
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(header)
  if (encoded?.[1]) {
    const raw = encoded[1].trim().replace(/"/g, '')
    try {
      return decodeURIComponent(raw)
    } catch {
      return raw
    }
  }
  const quoted = /filename="([^"]*)"/i.exec(header)
  if (quoted?.[1]) return quoted[1]
  const plain = /filename=([^;]+)/i.exec(header)
  if (plain?.[1]) return plain[1].trim().replace(/^"|"$/g, '')
  return null
}

function contentDispositionFilename(headers: unknown, signed: boolean): string {
  let header = ''
  if (headers && typeof headers === 'object') {
    const record = headers as { get?: (name: string) => unknown } & Record<string, unknown>
    const fromGet = typeof record.get === 'function' ? record.get('content-disposition') : undefined
    const value = fromGet ?? record['content-disposition']
    if (typeof value === 'string') header = value
    else if (Array.isArray(value) && typeof value[0] === 'string') header = value[0]
  }
  const parsed = header ? filenameFromContentDisposition(header) : null
  if (parsed) return parsed
  return signed ? 'package-signed.zip' : 'package.opsx'
}

export function validatePackage(input: PackageBuildInput) {
  return client.post<PackageValidation>('/packages/validate', packageSourceBody(input))
}

// buildPackage posts POST /api/v1/packages/build.
// download is a gzip .opsx, or a zip named <id>-signed.zip when sign is set.
// import is JSON {package}. Download errors are blobs; import errors are JSON.
export async function buildPackage(req: PackageBuildRequest): Promise<PackageBuildResult> {
  const body = {
    ...packageSourceBody(req),
    mode: req.mode,
    ...(req.sign ? { sign: req.sign } : {}),
  }
  switch (req.mode) {
    case 'download': {
      const res = await client.post<Blob>('/packages/build', body, { responseType: 'blob', timeout: 0 })
      return {
        mode: 'download',
        blob: res.data,
        filename: contentDispositionFilename(res.headers, req.sign != null),
      }
    }
    case 'import': {
      const res = await client.post<{ package: PackageView }>('/packages/build', body, { timeout: 0 })
      return { mode: 'import', package: res.data.package }
    }
    default: {
      const unexpected: never = req.mode
      throw new Error(`unexpected package build mode: ${String(unexpected)}`)
    }
  }
}

export function deletePackage(id: string) {
  return client.delete(`/packages/${encodeURIComponent(id)}`)
}

// signPackage posts the .opsx archive plus key_id and totp_code.
// The body is the detached signature bytes, with Content-Disposition set
// by the server.
export function signPackage(archive: File, keyId: string, totpCode: string) {
  const body = new FormData()
  body.append('archive', archive)
  body.append('key_id', keyId)
  body.append('totp_code', totpCode)
  return client.post<Blob>('/packages/sign', body, { responseType: 'blob' })
}

export interface ArtifactView {
  sha256: string
  size: number
  name: string
  created_at: string
}

export function listArtifacts() {
  return client.get<{ artifacts: ArtifactView[] }>('/artifacts')
}

export function uploadArtifact(file: File, name?: string, onProgress?: (pct: number) => void) {
  const body = new FormData()
  body.append('file', file)
  if (name) body.append('name', name)
  return client.post<{ artifact: ArtifactView; deduplicated: boolean }>('/artifacts', body, {
    timeout: 0,
    onUploadProgress: (e) => {
      if (!onProgress || !e.total) return
      onProgress(Math.min(100, Math.round((e.loaded * 100) / e.total)))
    },
  })
}

export function deleteArtifact(sha256: string) {
  return client.delete(`/artifacts/${encodeURIComponent(sha256)}`)
}

// TrustedKeyView is one row of GET /api/v1/trusted-keys.
// pubkey is standard-base64 of the raw ed25519 public key.
export interface TrustedKeyView {
  key_id: string
  name: string
  pubkey: string
  created_at: string
}

export function listTrustedKeys() {
  return client.get<{ keys: TrustedKeyView[] }>('/trusted-keys')
}

export function addTrustedKey(name: string, pubkeyPem: string) {
  return client.post<{ key: { key_id: string; name: string } }>('/trusted-keys', {
    name,
    pubkey_pem: pubkeyPem,
  })
}

export function removeTrustedKey(keyId: string) {
  return client.delete(`/trusted-keys/${encodeURIComponent(keyId)}`)
}

// SigningKeyView is one row of GET /api/v1/signing-keys.
// The sealed private key is never included.
export interface SigningKeyView {
  key_id: string
  name: string
  pubkey_pem: string
  trusted: boolean
  created_at: string
}

export function listSigningKeys() {
  return client.get<{ keys: SigningKeyView[] }>('/signing-keys')
}

export function createSigningKey(req: {
  name: string
  totp_code: string
  private_key_pem?: string
  auto_trust?: boolean
}) {
  return client.post<{ key: SigningKeyView }>('/signing-keys', req)
}

export function deleteSigningKey(keyId: string, totpCode: string) {
  return client.delete(`/signing-keys/${encodeURIComponent(keyId)}`, {
    data: { totp_code: totpCode },
  })
}

// BundleImportResult is POST /api/v1/bundles/import.
// bundle is null when the tar has no kind: Bundle manifest.
export interface BundleImportResult {
  bundle: { name: string; version: string } | null
  packages: PackageView[]
}

export function importBundle(file: File, onProgress?: (pct: number) => void) {
  const body = new FormData()
  body.append('bundle', file)
  return client.post<BundleImportResult>('/bundles/import', body, {
    timeout: 0,
    onUploadProgress: (e) => {
      if (!onProgress || !e.total) return
      onProgress(Math.min(100, Math.round((e.loaded * 100) / e.total)))
    },
  })
}

// ---- Deployments (internal/api/deployments.go, M3-P1 Task 10 contract) ----

export interface DeploymentNodeView {
  lifecycle_task_id?: string
  lifecycle_action?: DeploymentLifecycleAction
  lifecycle_status?: string
  node_id: string
  current_version: string
  previous_version: string
  pending_version?: string
  status: string // pending|deploying|running|stopped|pushed|failed|rolled_back|unknown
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

export function deleteDeployment(id: string, approvalId?: string) {
  return client.delete(`/deployments/${encodeURIComponent(id)}`, approvalConfig(approvalId))
}

// deploy/upgrade/rollback are asynchronous: the backend answers 202 and
// the UI polls deployment node state until the rollout settles.
export function deployDeployment(id: string, override?: boolean, approvalId?: string) {
  return client.post(`/deployments/${encodeURIComponent(id)}/deploy`, null, withOverride(override, approvalId))
}

// extra carries optional bind/values updates alongside the target package
// (M3-P2 binding editor). Secret values are write-only: omit a key to keep
// its current value.
export function upgradeDeployment(
  id: string,
  packageID: string,
  extra?: {
    bind?: Record<string, string>
    values?: Record<string, unknown>
    sshCredentials?: Record<string, SSHOneShotCredentials>
    override?: boolean
    approvalId?: string
  },
) {
  return client.post(
    `/deployments/${encodeURIComponent(id)}/upgrade`,
    {
      package_id: packageID,
      ...(extra?.bind && Object.keys(extra.bind).length > 0 ? { bind: extra.bind } : {}),
      ...(extra?.values && Object.keys(extra.values).length > 0 ? { values: extra.values } : {}),
      ...(extra?.sshCredentials && Object.keys(extra.sshCredentials).length > 0
        ? { ssh_credentials: extra.sshCredentials }
        : {}),
    },
    withOverride(extra?.override, extra?.approvalId),
  )
}

export function rollbackDeployment(
  id: string,
  override?: boolean,
  sshCredentials?: Record<string, SSHOneShotCredentials>,
) {
  const body = sshCredentials && Object.keys(sshCredentials).length > 0 ? { ssh_credentials: sshCredentials } : null
  return client.post<{
    status: string
    results?: { node_id: string; version?: string; status?: string; error?: string }[]
  }>(`/deployments/${encodeURIComponent(id)}/rollback`, body, withOverride(override))
}

export type DeploymentLifecycleAction = 'start' | 'stop' | 'restart' | 'uninstall'

export interface DeploymentActionNodeResult {
  node_id: string
  status?: string
  task_id?: string
  output?: string
  error?: string
}

interface DeploymentActionRequest {
  action: DeploymentLifecycleAction
  node_ids?: string[]
  remove_volumes?: boolean
  ssh_credentials?: Record<string, SSHOneShotCredentials>
}

export function runDeploymentAction(id: string, req: DeploymentActionRequest, approvalId?: string) {
  return client.post<{
    action: string
    results: DeploymentActionNodeResult[]
    deployment_deleted?: boolean
  }>(`/deployments/${encodeURIComponent(id)}/actions`, req, approvalConfig(approvalId))
}

type DeploymentActionOutcome = 'unknown' | 'failed' | 'submitted' | 'succeeded'

function actionOutcome(action: DeploymentLifecycleAction, result: DeploymentActionNodeResult): DeploymentActionOutcome {
  if (result.status === 'unknown') return 'unknown'
  if (result.error || result.status === 'failed' || result.status === 'cancelled') return 'failed'
  if (result.task_id) return 'submitted'
  const expected = action === 'uninstall' ? 'uninstalled' : action === 'stop' ? 'stopped' : 'running'
  return result.status === expected ? 'succeeded' : 'unknown'
}

// Both entry points call this once per explicit confirmation. Only a matching
// approval can trigger the second POST. A task ID is never synchronous success.
export async function submitDeploymentAction(id: string, req: DeploymentActionRequest) {
  const res = await retryWhenApproved((approvalId) => runDeploymentAction(id, req, approvalId))
  if (approvalPending(res)) return { pending: true } as const
  const results = res.data?.results
  if (
    res.status !== 200 || res.data?.action !== req.action || !Array.isArray(results) || !results.length ||
    results.some((r) => !r?.node_id || (req.node_ids && !req.node_ids.includes(r.node_id)))
  ) {
    return { pending: false, results: [], deleted: false } as const
  }
  return {
    pending: false,
    results: results.map((r) => ({ ...r, outcome: actionOutcome(req.action, r) })),
    deleted: res.data.deployment_deleted === true,
  } as const
}

export function syncDeploymentStatus(
  id: string,
  req?: {
    node_ids?: string[]
    ssh_credentials?: Record<string, SSHOneShotCredentials>
  },
) {
  return client.post<{
    results: {
      node_id: string
      status?: string
      containers?: SSHComposeContainerStatus[]
      error?: string
    }[]
  }>(`/deployments/${encodeURIComponent(id)}/sync-status`, req ?? {})
}

export interface DeploymentPreview {
  steps: { id: string; module: string; args: Record<string, unknown> }[]
  files: PreviewFile[]
  changes: string[]
  preflight: { type: string; args: Record<string, unknown> }[]
  // Open drift paths this plan will replace, and accepted patches it keeps.
  overwritten_drift?: string[]
  applied_patches?: string[]
}

function approvalConfig(approvalId?: string) {
  return approvalId ? { headers: { 'X-Approval-Id': approvalId } } : {}
}

function withOverride(override?: boolean, approvalId?: string) {
  return {
    ...(override ? { params: { override: 'true' } } : {}),
    ...approvalConfig(approvalId),
  }
}

export interface ApprovalHold {
  id: string
  status?: string
}

export function approvalHold(data: unknown): ApprovalHold | null {
  if (!data || typeof data !== 'object') return null
  const body = data as { approval_required?: boolean; id?: string; status?: string }
  if (body.approval_required !== true || !body.id) return null
  return { id: body.id, status: body.status }
}

// retryWhenApproved repeats the original request once when the gate
// reports that another person has already approved it.
export async function retryWhenApproved<T extends { status: number; data: unknown }>(
  run: (approvalId?: string) => Promise<T>,
): Promise<T> {
  const first = await run()
  const hold = approvalHold(first.data)
  if (first.status === 202 && hold?.status === 'approved') {
    return run(hold.id)
  }
  return first
}

export function approvalPending(res: { status: number; data: unknown }): boolean {
  return res.status === 202 && approvalHold(res.data) != null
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
  access_mode: NodeAccessMode
  ssh?: NodeSSHView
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

export interface NodeInstalledAppView {
  deployment_id: string
  instance: string
  package_id: string
  app_name: string
  current_version: string
  previous_version?: string
  pending_version?: string
  runtime: string
  status: string
  release_dir?: string
  params?: Record<string, unknown>
  updated_at: string
}

export function listNodeInstalledApps(id: string) {
  return client.get<{ apps: NodeInstalledAppView[] }>(
    `/nodes/${encodeURIComponent(id)}/installed-apps`,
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

export interface EnvironmentView {
  name: string
  promote_from: string
  window_json: string
  freeze_json: string
}

export function getEnvironments() {
  return client.get<{ environments: EnvironmentView[] }>('/environments')
}

export function createEnvironment(body: EnvironmentView) {
  return client.post<EnvironmentView>('/environments', body)
}

export function putEnvironment(name: string, body: Omit<EnvironmentView, 'name'>) {
  return client.put<EnvironmentView>(`/environments/${encodeURIComponent(name)}`, body)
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

// ---- Product bundles & installed products (internal/api/products.go,
// M3-P3 Task 9 contract) ----

// BundleView is one registered product version. manifest carries the
// original bundle.yaml when the API exposes it; the install wizard parses
// components/topologies/stages out of it (best-effort, yamlmini subset).
export interface BundleView {
  name: string
  version: string
  created_at?: string
  manifest?: string
}

export function listBundles() {
  return client.get<{ bundles: BundleView[] }>('/bundles')
}

// ProductComponentView mirrors store.ProductComponent (per-component
// rollout state of an installed product).
export interface ProductComponentView {
  component: string
  deployment_id: string
  current_version: string
  previous_version: string
  status: string // pending|deploying|running|failed|rolled_back|awaiting_backup
}

// ProductView is the bare installed-product object (GET /products/{name}
// and the items of GET /products). values/bindings/replacements/placement
// are JSON sections the store keeps as text; the API may hand them back as
// objects or as the stored JSON string, so both spellings are accepted.
export interface ProductView {
  name: string
  bundle_version: string
  topology: string
  status: string // installing|running|upgrading|awaiting_backup|failed
  current_stage: string
  error: string
  created_at: string
  updated_at: string
  components: ProductComponentView[]
  values?: Record<string, Record<string, unknown>> | string
  bindings?: Record<string, Record<string, string>> | string
  replacements?: Record<string, string> | string
  placement?: Record<string, string[]> | string
}

export function listProducts() {
  return client.get<{ products: ProductView[] }>('/products')
}

// getProduct returns the product object directly (no wrapper).
export function getProduct(name: string) {
  return client.get<ProductView>(`/products/${encodeURIComponent(name)}`)
}

export interface InstallProductRequest {
  bundle: string
  version: string
  topology: string
  placement?: Record<string, string[]>
  replacements?: Record<string, string>
  values?: Record<string, Record<string, unknown>>
  bindings?: Record<string, Record<string, string>>
  environment?: string
}

// installProduct is synchronous: the backend answers 201 with the stored
// product once every stage settled (small bundles install in seconds).
export function installProduct(req: InstallProductRequest, override?: boolean, approvalId?: string) {
  return client.post<ProductView>('/products/install', req, withOverride(override, approvalId))
}

// upgrade/resume/rollback answer 202; the UI polls product state every 3s.
// values optionally carries the plan's new required parameters (the Task 9
// contract only mandates version; extra fields are ignored by the backend).
export function upgradeProduct(
  name: string,
  version: string,
  values?: Record<string, Record<string, unknown>>,
  override?: boolean,
  approvalId?: string,
) {
  return client.post(
    `/products/${encodeURIComponent(name)}/upgrade`,
    {
      version,
      ...(values && Object.keys(values).length > 0 ? { values } : {}),
    },
    withOverride(override, approvalId),
  )
}

export function resumeProduct(name: string, override?: boolean) {
  return client.post(`/products/${encodeURIComponent(name)}/resume`, null, withOverride(override))
}

// BackupRequest is one external-service backup the operator must confirm
// before the upgrade continues (D-35).
export interface BackupRequest {
  component: string
  external_service: string
  database: string
}

export interface PlanComponent {
  component: string
  from_version: string
  to_version: string
  independent_rollback: boolean
  rollback: string
  new_required_params: string[]
  backups: BackupRequest[]
}

export interface PlanStage {
  name: string
  components: PlanComponent[]
  boundary_after: boolean
}

export interface RouteConflict {
  a: string
  b: string
  nested: boolean
}

export interface UpgradePlan {
  product: string
  from_version: string
  to_version: string
  stages: PlanStage[]
  route_conflicts: RouteConflict[]
}

export function productPlan(name: string, version: string) {
  return client.get<UpgradePlan>(`/products/${encodeURIComponent(name)}/plan`, {
    params: { version },
  })
}

export function pendingBackups(name: string) {
  return client.get<{ backups: BackupRequest[] }>(
    `/products/${encodeURIComponent(name)}/pending-backups`,
  )
}

// confirmBackup answers 204; the operator is the session user and the
// confirmation (with backup_id) is written to the audit chain.
export function confirmBackup(name: string, component: string, backupID: string, override?: boolean) {
  return client.post(
    `/products/${encodeURIComponent(name)}/confirm-backup`,
    {
      component,
      backup_id: backupID,
    },
    withOverride(override),
  )
}

// rollbackProductComponent answers 202; the boundary gate answers 409.
export function rollbackProductComponent(name: string, component: string, override?: boolean) {
  return client.post(
    `/products/${encodeURIComponent(name)}/components/${encodeURIComponent(component)}/rollback`,
    null,
    withOverride(override),
  )
}

// deleteProduct answers 204; a running product is rejected with 409.
export function deleteProduct(name: string) {
  return client.delete(`/products/${encodeURIComponent(name)}`)
}

// ---- Gateway routes (internal/api/gatewayroutes.go, M3-P3 Task 9) ----

export interface GatewayRouteView {
  name: string
  host: string
  path: string
  port: number
  upstream: string
  created_at: string
  updated_at: string
}

// listGatewayRoutes accepts either wrapper spelling the API may use.
export function listGatewayRoutes() {
  return client.get<{ gateway_routes?: GatewayRouteView[]; routes?: GatewayRouteView[] }>(
    '/gateway-routes',
  )
}

// registerGatewayRoute posts the GatewayRoute YAML manifest; success
// answers 201, nested-prefix warnings ride along in the warnings field.
export function registerGatewayRoute(manifest: string) {
  return client.post<{ warnings?: string[] }>('/gateway-routes', { manifest })
}

export function deleteGatewayRoute(name: string) {
  return client.delete(`/gateway-routes/${encodeURIComponent(name)}`)
}

export interface RouteEntry {
  host: string
  path: string
  source: string
}

export function checkRouteConflicts(entries: RouteEntry[]) {
  return client.post<{ conflicts: RouteConflict[] }>('/gateway-routes/check-conflicts', {
    entries,
  })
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

export function rotateSiteSecret(key: string, approvalId?: string) {
  return client.post(`/site-secrets/${encodeURIComponent(key)}/rotate`, null, approvalConfig(approvalId))
}

export function clearSiteSecretPrevious(key: string, approvalId?: string) {
  return client.post(`/site-secrets/${encodeURIComponent(key)}/clear-previous`, null, approvalConfig(approvalId))
}

// ---- Drift and accepted patches (internal/api/drift.go) ----

export interface DriftRecord {
  id: string
  deployment_id: string
  node_id: string
  path: string
  expected_sha: string
  actual_sha: string
  actual_content: string
  truncated: boolean
  status: string // open|accepted|overwritten
  detected_at: string
  resolved_at?: string
  resolved_by?: string
  expected_content?: string
  expected_hint?: string
}

export interface FilePatchView {
  deployment_id: string
  path: string
  content: string
  accepted_by: string
  created_at: string
}

export function listDrift(params?: { deployment_id?: string; node_id?: string; status?: string }) {
  return client.get<{ drift: DriftRecord[] }>('/drift', { params })
}

export function getDrift(id: string) {
  return client.get<DriftRecord>(`/drift/${encodeURIComponent(id)}`)
}

export function acceptDrift(id: string) {
  return client.post(`/drift/${encodeURIComponent(id)}/accept`)
}

export function overwriteDrift(id: string, override?: boolean) {
  return client.post(`/drift/${encodeURIComponent(id)}/overwrite`, null, withOverride(override))
}

export function checkDriftNow(nodeID?: string) {
  return client.post('/drift/check-now', nodeID ? { node_id: nodeID } : {})
}

export function listPatches(deploymentID: string) {
  return client.get<{ patches: FilePatchView[] }>(
    `/deployments/${encodeURIComponent(deploymentID)}/patches`,
  )
}

// deletePatch uses the raw path segments. Axios keeps "/" in the URL, which
// the wildcard route needs in order to see the file path.
export function deletePatch(deploymentID: string, path: string) {
  const rel = path.startsWith('/') ? path : `/${path}`
  return client.delete(`/deployments/${encodeURIComponent(deploymentID)}/patches${rel}`)
}

// ---- Alerts, silences, channels, maintenance (M3-P5) ----

export interface AlertView {
  id: string
  rule_id: string
  state: string
  labels: Record<string, string>
  annotations: Record<string, string>
  starts_at: string
}

export interface SilenceView {
  id: string
  matchers: Record<string, string>
  comment: string
  created_by: string
  starts_at: string
  ends_at: string
}

export interface AlertChannelView {
  id: string
  kind: string
  name: string
  config: Record<string, string>
  match_labels: Record<string, string>
}

export interface MaintenanceView {
  target_type: string
  target_id: string
  until: string
  reason: string
}

export function listAlerts() {
  return client.get<{ alerts: AlertView[] }>('/alerts')
}

export function listSilences() {
  return client.get<{ silences: SilenceView[] }>('/alert-silences')
}

export function createSilence(body: { matchers: Record<string, string>; comment: string; ends_at: string }) {
  return client.post<{ id: string }>('/alert-silences', body)
}

export function deleteSilence(id: string) {
  return client.delete(`/alert-silences/${encodeURIComponent(id)}`)
}

export function listAlertChannels() {
  return client.get<{ channels: AlertChannelView[] }>('/alert-channels')
}

export function createAlertChannel(body: {
  kind: string
  name: string
  config: Record<string, string>
  match_labels?: Record<string, string>
}) {
  return client.post<{ id: string }>('/alert-channels', body)
}

export function updateAlertChannel(
  id: string,
  body: { kind: string; name: string; config: Record<string, string>; match_labels?: Record<string, string> },
) {
  return client.put(`/alert-channels/${encodeURIComponent(id)}`, body)
}

export function deleteAlertChannel(id: string) {
  return client.delete(`/alert-channels/${encodeURIComponent(id)}`)
}

export function listMaintenance() {
  return client.get<{ maintenance: MaintenanceView[] }>('/maintenance')
}

export function setNodeMaintenance(id: string, until: string, reason: string) {
  return client.post(`/nodes/${encodeURIComponent(id)}/maintenance`, { until, reason })
}

export function clearNodeMaintenance(id: string) {
  return client.delete(`/nodes/${encodeURIComponent(id)}/maintenance`)
}

export function setDeploymentMaintenance(id: string, until: string, reason: string) {
  return client.post(`/deployments/${encodeURIComponent(id)}/maintenance`, { until, reason })
}

export function clearDeploymentMaintenance(id: string) {
  return client.delete(`/deployments/${encodeURIComponent(id)}/maintenance`)
}

export interface UserScope {
  groups: string[]
  deployments: string[]
  envs: string[]
}

export interface AccountUser {
  username: string
  role: string
  scope: UserScope
  totp_enabled?: boolean
  email?: string
}

export interface CurrentUser {
  username: string
  role: string
  totp_enabled?: boolean
  session?: string
}

export function currentUser() {
  return client.get<CurrentUser>('/auth/me')
}

export function logout() {
  return client.post('/auth/logout')
}

export function totpStatus() {
  return client.get<{ enabled: boolean }>('/auth/totp')
}

export function totpBegin() {
  return client.post<{ secret: string; otpauth_uri: string }>('/auth/totp/begin')
}

export function totpConfirm(code: string) {
  return client.post<{ enabled: boolean }>('/auth/totp/confirm', { code })
}

export function totpDisable(code: string) {
  return client.post<{ enabled: boolean }>('/auth/totp/disable', { code })
}

export function totpPolicy() {
  return client.get<{ required: boolean }>('/totp/policy')
}

export function setTotpPolicy(required: boolean) {
  return client.post<{ required: boolean }>('/totp/policy', { required })
}

export function resetUserTotp(username: string) {
  return client.post<{ enabled: boolean }>(`/users/${encodeURIComponent(username)}/totp/reset`)
}

export function listUsers() {
  return client.get<{ users: AccountUser[] }>('/users')
}

export function createUser(body: {
  username: string
  password: string
  role: string
  scope: UserScope
  email?: string
}) {
  return client.post<AccountUser>('/users', body)
}

export function createVendorAccount(body: {
  username: string
  password: string
  expires_at: string
  approval_id: string
}) {
  return client.post<AccountUser>('/vendor-accounts', body)
}

export function updateUser(username: string, body: { role: string; scope: UserScope; email?: string }) {
  return client.patch<AccountUser>(`/users/${encodeURIComponent(username)}`, body)
}

export interface AdoptionPlan {
  external_name: string
  package_id: string
  runtime: string
  node_ids: string[]
  deployment_id: string
  state: string
}

export interface AdoptionStep {
  name: string
  status: string
}

export function listAdoptions() {
  return client.get<{ adoptions: AdoptionPlan[] }>('/adoptions')
}

export function createAdoption(body: {
  external_name: string
  package_id: string
  runtime: string
  node_ids: string[]
}) {
  return client.post<AdoptionPlan>('/adoptions', body)
}

export function advanceAdoption(name: string) {
  return client.post<AdoptionPlan>(`/adoptions/${encodeURIComponent(name)}/advance`)
}

export function abortAdoption(name: string) {
  return client.post<AdoptionPlan>(`/adoptions/${encodeURIComponent(name)}/abort`)
}

export function previewAdoption(name: string) {
  return client.get<{ steps: AdoptionStep[] }>(`/adoptions/${encodeURIComponent(name)}/preview`)
}

export interface ApprovalView {
  id: string
  operation: string
  payload: string
  requester: string
  approver: string
  status: string
  created_at: string
  expires_at: string
}

export function listApprovals() {
  return client.get<{ approvals: ApprovalView[] }>('/approvals')
}

export function approveApproval(id: string) {
  return client.post(`/approvals/${encodeURIComponent(id)}/approve`)
}

export function rejectApproval(id: string) {
  return client.post(`/approvals/${encodeURIComponent(id)}/reject`)
}

export function getApprovalPolicy() {
  return client.get<{ operations: string[] }>('/approvals/policy')
}

export function putApprovalPolicy(operations: string[]) {
  return client.put<{ operations: string[] }>('/approvals/policy', { operations })
}

// terminal.open permission is held by admin, ops, and sysadmin (internal/authz)
// and gates port-forward / SSH tunnel management.
export function canOpenTerminal(role: string) {
  return role === 'admin' || role === 'ops' || role === 'sysadmin'
}

export interface LicenseView {
  license_id: string
  type: string
  customer: string
  not_after: string
  grace_days: number
}

export interface LicenseReminder {
  summary: string
  window: string
  license_id: string
}

export function getLicense() {
  return client.get<{ current: LicenseView | null; reminders: LicenseReminder[] }>('/license')
}

export function importLicense(req: { license_json: string; signature: string; vendor_pub?: string }) {
  return client.post<{ current: LicenseView | null; reminders: LicenseReminder[] }>('/license/import', req)
}

export function licenseActivationRequestURL() {
  return '/api/v1/license/activation-request'
}

// ---- Instance backups (internal/api/instancebackups.go, M4-P7) ----

export function instanceBackupError(err: unknown, fallback: string) {
  if (axios.isAxiosError(err)) {
    if (err.response?.status === 403) return '无权执行此操作，请核对角色、部署、环境和节点组权限。'
    if (err.response?.status === 404) return '未找到对应记录，请刷新列表并检查保留策略。'
  }
  return apiErrorMessage(err, fallback)
}

interface InstanceBackupSource {
  deployment_id: string
  node_id: string
  package_id: string
  database: string
}

export interface InstanceBackupCandidate extends InstanceBackupSource {
  name: string
}

export function listInstanceBackupSources() {
  return client.get<{ sources: InstanceBackupCandidate[] }>('/instance-backups/sources')
}

export interface InstanceBackupScheduleView extends InstanceBackupSource {
  id: string
  deployment: string
  every_seconds: number
  keep: number
  dest_kind: 'local' | 's3'
  dest_path: string
  dest_endpoint: string
  verify: boolean
  same_disk_ack: boolean
}

export interface SaveInstanceBackupScheduleRequest {
  id: string
  deployment: string
  every_seconds: number
  keep: number
  dest_kind: 'local' | 's3'
  dest_path: string
  dest_endpoint?: string
  verify: boolean
  same_disk_ack: boolean
}

export interface InstanceBackupView extends InstanceBackupSource {
  id: string
  schedule_id: string
  kind: 'metadata' | 'postgres_custom' | 'mysql_sql' | 'redis_rdb' | 'app_tar'
  dest_kind: string
  size_bytes: number
  path: string
  sha256: string
  storage_format: string
  stored_bytes: number
  stored_sha256: string
  created_at: string
}

export function listInstanceBackupSchedules() {
  return client.get<{ schedules: InstanceBackupScheduleView[], scheduler_paused: boolean }>('/instance-backups/schedules')
}

export function saveInstanceBackupSchedule(req: SaveInstanceBackupScheduleRequest) {
  return client.post<{ schedule: InstanceBackupScheduleView }>('/instance-backups/schedules', req)
}

export function deleteInstanceBackupSchedule(id: string) {
  return client.delete(`/instance-backups/schedules/${encodeURIComponent(id)}`)
}

export function runInstanceBackupSchedule(id: string, options?: { redis?: boolean; app?: boolean; signal?: AbortSignal }) {
  return client.post<{ backup: InstanceBackupView }>(
    `/instance-backups/schedules/${encodeURIComponent(id)}/run`,
    undefined,
    options?.redis || options?.app ? { timeout: 0, signal: options.signal } : undefined,
  )
}

export function listInstanceBackups(scheduleID?: string) {
  return client.get<{ backups: InstanceBackupView[] }>('/instance-backups', {
    params: scheduleID ? { schedule_id: scheduleID } : undefined,
  })
}

export function verifyInstanceBackup(id: string) {
  return client.post<{ id: string; verified: boolean }>(
    `/instance-backups/${encodeURIComponent(id)}/verify`,
  )
}

export function restoreInstanceBackup(id: string, targetDatabase: string, approvalId?: string) {
  return client.post<{
    id: string
    restored?: boolean
    target_database?: string
    approval_required?: boolean
    status?: string
  }>(
    `/instance-backups/${encodeURIComponent(id)}/restore`,
    { target_database: targetDatabase },
    approvalConfig(approvalId),
  )
}

export function restoreRedisInstanceBackup(id: string, targetInstance: string, approvalId?: string, signal?: AbortSignal) {
  return client.post<{
    id: string
    restored?: boolean
    target_instance?: string
    container?: string
    approval_required?: boolean
    status?: string
  }>(
    `/instance-backups/${encodeURIComponent(id)}/restore`,
    { target_instance: targetInstance },
    { ...approvalConfig(approvalId), timeout: 0, signal },
  )
}

export function restoreAppBackup(id: string, targetCopy: string, approvalId?: string, signal?: AbortSignal) {
  return client.post<{
    id: string
    restored?: boolean
    target_copy?: string
    storage?: 'bind' | 'volume'
    directory?: string
    volume?: string
    approval_required?: boolean
    operation?: string
    status?: string
  }>(
    `/instance-backups/${encodeURIComponent(id)}/restore`,
    { target_copy: targetCopy },
    { ...approvalConfig(approvalId), timeout: 0, signal },
  )
}

// ---- API tokens (internal/api/apitokens.go) ----

export interface APITokenView {
  id: string
  name: string
  scope: 'metrics.read' | 'metrics.write' | 'store.submit'
  expires_at: string
}

export interface CreateAPITokenResponse extends APITokenView {
  token: string
}

export function listAPITokens() {
  return client.get<APITokenView[]>('/api-tokens')
}

export function createAPIToken(req: {
  name: string
  scope: 'metrics.read' | 'metrics.write' | 'store.submit'
  expires_at: string
}) {
  return client.post<CreateAPITokenResponse>('/api-tokens', req)
}

export function deleteAPIToken(id: string) {
  return client.delete(`/api-tokens/${encodeURIComponent(id)}`)
}

// ---- Relay groups (internal/api/relays.go) ----

export interface RelayGroupView {
  name: string
  addresses: string[]
}

export function listRelayGroups() {
  return client.get<{ groups: RelayGroupView[] }>('/relay-groups')
}

export function upsertRelayGroup(name: string, addresses: string[]) {
  return client.post<RelayGroupView>('/relay-groups', { name, addresses })
}

export function deleteRelayGroup(name: string) {
  return client.delete(`/relay-groups/${encodeURIComponent(name)}`)
}

// ---- Agent upgrade (internal/api/agentupgrade.go) ----

export interface AgentUpgradeResponse {
  status: string
  stopped: boolean
  failed: number
}

export function upgradeAgents(req: { artifact_id: string; batch: number; max_failures: number }) {
  return client.post<AgentUpgradeResponse>('/agents/upgrade', req)
}

// ---- Ad-hoc command & file distribute (internal/api/commands.go, distribute.go) ----

export function runAdhocCommand(req: { node_id: string; argv: string[] }, approvalId?: string) {
  return client.post<{ task?: TaskView; approval_required?: boolean; id?: string; operation?: string; status?: string }>(
    '/commands',
    req,
    approvalConfig(approvalId),
  )
}

export function distributeFile(req: { node_id: string; path: string; sha256: string; content: string }) {
  return client.post<{ task: TaskView }>('/files', req)
}

// ---- Separation of duties (internal/api/separation.go) ----

export function getSeparationStatus() {
  return client.get<{ separation: 'on' | 'off' }>('/separation')
}

export function enableSeparation(assignments: Record<string, string>) {
  return client.post<{ separation: string }>('/separation/enable', { assignments })
}

// ---- Port forwarding (internal/api/portforward.go) ----

export interface PortForwardView {
  id: string
  node_id: string
  node_hostname: string
  node_group: string
  listen_addr: string
  target_host: string
  target_port: number
  note: string
  created_by: string
  created_at: string
  active_conns: number
  total_conns: number
  bytes_in: number
  bytes_out: number
  last_error?: string
}

export function listPortForwards() {
  return client.get<{ tunnels: PortForwardView[]; node_policies: Record<string, boolean> }>('/port-forwards')
}

export function createPortForward(req: {
  node_id: string
  listen_host?: string
  listen_port?: number
  target_host?: string
  target_port: number
  note?: string
}) {
  return client.post<{ tunnel: PortForwardView }>('/port-forwards', req)
}

export function deletePortForward(id: string) {
  return client.delete(`/port-forwards/${encodeURIComponent(id)}`)
}

// ---- Outbound SSH reverse tunnels (internal/api/sshtunnels.go) ----

export interface SSHTunnelView {
  id: string
  name: string
  ssh_host: string
  ssh_port: number
  ssh_user: string
  auth_type: 'password' | 'key'
  remote_bind_addr: string
  remote_server_url: string
  local_target_addr: string
  host_key_fingerprint: string
  status: 'connected' | 'reconnecting' | 'stopped'
  reconnects: number
  active_conns: number
  total_conns: number
  bytes_in: number
  bytes_out: number
  last_error?: string
  created_by: string
  created_at: string
}

export function listSSHTunnels() {
  return client.get<{ tunnels: SSHTunnelView[] }>('/ssh-tunnels')
}

export function createSSHTunnel(req: {
  name?: string
  ssh_host: string
  ssh_port?: number
  ssh_user: string
  auth_type: 'password' | 'key'
  password?: string
  private_key_pem?: string
  passphrase?: string
  host_key_fingerprint?: string
  remote_bind_port?: number
}) {
  return client.post<{ tunnel: SSHTunnelView }>('/ssh-tunnels', req)
}

export function deleteSSHTunnel(id: string) {
  return client.delete(`/ssh-tunnels/${encodeURIComponent(id)}`)
}

export interface BootstrapStep {
  name: string
  status?: 'running' | 'ok' | 'error'
  ok: boolean
  output?: string
}

export interface BootstrapResult {
  arch: string
  node_id?: string
  host_key_fingerprint: string
  binary_source?: string
  steps: BootstrapStep[]
}

export interface BootstrapStreamEvent {
  type: 'step' | 'done' | 'error'
  step?: BootstrapStep
  arch?: string
  node_id?: string
  tunnel?: SSHTunnelView | null
  result?: BootstrapResult | null
  error?: string
}

export interface BootstrapSSHAgentRequest {
  name?: string
  ssh_host: string
  ssh_port?: number
  ssh_user: string
  auth_type: 'password' | 'key'
  password?: string
  private_key_pem?: string
  passphrase?: string
  host_key_fingerprint?: string
  group?: string
  use_reverse_tunnel: boolean
  remote_bind_port?: number
  server_url?: string
  enable_port_forward: boolean
  enable_terminal: boolean
  enable_manage?: boolean
  artifact_sha256?: string
}

export function bootstrapSSHAgent(req: BootstrapSSHAgentRequest) {
  return client.post<{ result: BootstrapResult; tunnel?: SSHTunnelView | null }>(
    '/ssh-tunnels/bootstrap',
    req,
    { timeout: 180_000 },
  )
}

export async function bootstrapSSHAgentStream(
  req: BootstrapSSHAgentRequest,
  onEvent: (ev: BootstrapStreamEvent) => void,
): Promise<{ result: BootstrapResult | null; tunnel: SSHTunnelView | null; error?: string }> {
  const csrf = readCookie(CSRF_COOKIE)
  const resp = await fetch('/api/v1/ssh-tunnels/bootstrap?stream=1', {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/x-ndjson',
      ...(csrf ? { [CSRF_HEADER]: csrf } : {}),
    },
    body: JSON.stringify(req),
  })
  if (!resp.ok) {
    let errMsg = `请求失败 (${resp.status})`
    try {
      const data = (await resp.json()) as { error?: string }
      if (data?.error) errMsg = data.error
    } catch {
      // ignore non-JSON body
    }
    throw new Error(errMsg)
  }
  const reader = resp.body?.getReader()
  if (!reader) {
    throw new Error('浏览器不支持流式响应读取')
  }
  const decoder = new TextDecoder()
  let buf = ''
  let finalResult: BootstrapResult | null = null
  let finalTunnel: SSHTunnelView | null = null
  let finalError: string | undefined

  const processLine = (line: string) => {
    const trimmed = line.trim()
    if (!trimmed) return
    const ev = JSON.parse(trimmed) as BootstrapStreamEvent
    onEvent(ev)
    if (ev.tunnel) finalTunnel = ev.tunnel
    if (ev.result) finalResult = ev.result
    if (ev.type === 'error') finalError = ev.error || '自动部署 Agent 失败'
  }

  for (;;) {
    const { done, value } = await reader.read()
    if (value) {
      buf += decoder.decode(value, { stream: !done })
      let idx = buf.indexOf('\n')
      while (idx >= 0) {
        processLine(buf.slice(0, idx))
        buf = buf.slice(idx + 1)
        idx = buf.indexOf('\n')
      }
    }
    if (done) break
  }
  if (buf.trim()) {
    processLine(buf)
  }
  return { result: finalResult, tunnel: finalTunnel, error: finalError }
}

// ---- External Container Registries (Huawei SWR / Harbor / OCI) ----

export interface ContainerRegistryView {
  id: string
  name: string
  server: string
  prefix: string
  username: string
  has_secret: boolean
  description: string
  created_at: string
  updated_at: string
}

export interface UpsertRegistryRequest {
  name: string
  server: string
  prefix?: string
  username?: string
  password?: string
  clear_password?: boolean
  description?: string
}

export interface RegistryTestResult {
  ok: boolean
  status_code?: number
  message: string
}

export function listRegistries() {
  return client.get<{ registries: ContainerRegistryView[] }>('/registries')
}

export function createRegistry(req: UpsertRegistryRequest) {
  return client.post<{ registry: ContainerRegistryView }>('/registries', req)
}

export function updateRegistry(id: string, req: UpsertRegistryRequest) {
  return client.put<{ registry: ContainerRegistryView }>(`/registries/${encodeURIComponent(id)}`, req)
}

export function deleteRegistry(id: string) {
  return client.delete(`/registries/${encodeURIComponent(id)}`)
}

export function testRegistry(id: string) {
  return client.post<RegistryTestResult>(`/registries/${encodeURIComponent(id)}/test`)
}

// ---- App Store Submissions & Review ----

export interface LintFinding {
  level: 'ok' | 'warn' | 'error'
  code: string
  message: string
}

export interface StoreSubmissionView {
  id: string
  package_id: string
  name: string
  version: string
  title: string
  category: string
  description: string
  readme: string
  release_notes: string
  manifest_yaml?: string
  templates?: Record<string, string>
  status: 'pending_review' | 'approved' | 'rejected'
  lint_report: LintFinding[]
  submitted_by: string
  source: string
  reviewed_by?: string
  review_comment?: string
  reviewed_at?: string
  created_at: string
}

export interface CreateStoreSubmissionRequest extends CreateCatalogAppRequest {
  title?: string
  description?: string
  readme?: string
  release_notes?: string
  manifest_yaml?: string
  lock_yaml?: string
  templates?: Record<string, string>
  source?: string
}

export function listStoreSubmissions(status?: string) {
  return client.get<{ submissions: StoreSubmissionView[] }>('/store/submissions', {
    params: status ? { status } : undefined,
  })
}

export function getStoreSubmission(id: string) {
  return client.get<{ submission: StoreSubmissionView }>(`/store/submissions/${encodeURIComponent(id)}`)
}

export function createStoreSubmission(req: CreateStoreSubmissionRequest) {
  return client.post<{ submission: StoreSubmissionView }>('/store/submissions', req)
}

export function approveStoreSubmission(id: string, body?: { comment?: string; signing_key_id?: string }) {
  return client.post<{ submission: StoreSubmissionView; package_id: string; trust: string }>(
    `/store/submissions/${encodeURIComponent(id)}/approve`,
    body ?? {},
  )
}

export function rejectStoreSubmission(id: string, comment: string) {
  return client.post<{ submission: StoreSubmissionView }>(
    `/store/submissions/${encodeURIComponent(id)}/reject`,
    { comment },
  )
}

// ---- App Store Offline Bundle Export / Import ----

export interface ExportOfflineStoreRequest {
  package_ids: string[]
  arch: string
  include_images: boolean
  include_opsx_binaries: boolean
}

export interface OfflineBundlePkg {
  package_id: string
  name: string
  version: string
  revision: number
  title?: string
  category?: string
  description?: string
  images?: string[]
}

export interface OfflineBundleMeta {
  format_version: number
  arch: string
  exported_at: string
  exported_by?: string
  include_images: boolean
  include_opsx_binaries?: boolean
  packages: OfflineBundlePkg[]
  artifacts: { sha256: string; size: number; name?: string }[]
}

export interface OfflineImportResult {
  bundle_meta: OfflineBundleMeta
  imported_packages: string[]
  imported_artifacts: number
  skipped_artifacts: number
}

export async function exportOfflineStoreBundle(req: ExportOfflineStoreRequest): Promise<{
  blob: Blob
  filename: string
  packagesCount: number
  artifactsCount: number
}> {
  try {
    const res = await client.post<Blob>('/store/offline/export', req, {
      responseType: 'blob',
      timeout: 0,
    })
    const cd = String(res.headers['content-disposition'] ?? '')
    const match = /filename="?([^";]+)"?/i.exec(cd)
    const fallback = req.include_opsx_binaries
      ? `opsx-offline-${req.arch}.tar.gz`
      : `opsx-store-${req.arch}.opsx-store.tar.gz`
    return {
      blob: res.data,
      filename: match?.[1] || fallback,
      packagesCount: Number(res.headers['x-opsx-bundle-packages'] ?? req.package_ids.length),
      artifactsCount: Number(res.headers['x-opsx-bundle-artifacts'] ?? 0),
    }
  } catch (err: unknown) {
    // Axios with responseType:'blob' delivers JSON error bodies as a Blob.
    if (axios.isAxiosError(err) && err.response?.data instanceof Blob) {
      try {
        const text = await err.response.data.text()
        const parsed = JSON.parse(text) as { error?: string }
        if (parsed?.error) {
          throw new Error(parsed.error)
        }
      } catch (inner) {
        if (inner instanceof Error && inner.message && !inner.message.startsWith('Unexpected')) {
          throw inner
        }
      }
    }
    throw err
  }
}

export function importOfflineStoreBundle(file: File) {
  const fd = new FormData()
  fd.append('file', file)
  return client.post<OfflineImportResult>('/store/offline/import', fd, {
    timeout: 0,
  })
}

// ---- Multi-mode Application Delivery (internal/api/deliver.go) ----

export type DeliveryMode = 'direct' | 'push_bundle' | 'export_bundle'

export interface ExportDeliveryBundleRequest {
  instance?: string
  arch?: string
  params?: Record<string, unknown>
  include_images?: boolean
}

export interface PushBundleRequest {
  package_id: string
  node_ids?: string[]
  group?: string
  instance?: string
  arch?: string
  params?: Record<string, unknown>
  include_images?: boolean
  target_dir?: string
  ssh_credentials?: Record<string, SSHOneShotCredentials>
}

export interface PushBundleNodeResult {
  node_id: string
  hostname: string
  remote_dir: string
  uploaded_files: string[]
  skipped_files: string[]
  run_command?: string
  error?: string
}

export async function exportDeliveryBundle(
  packageID: string,
  req: ExportDeliveryBundleRequest,
): Promise<{
  blob: Blob
  filename: string
  filesCount: number
  imagesCount: number
}> {
  try {
    const res = await client.post<Blob>(
      `/catalog/apps/${encodeURIComponent(packageID)}/delivery-bundle`,
      req,
      {
        responseType: 'blob',
        timeout: 0,
      },
    )
    const cd = String(res.headers['content-disposition'] ?? '')
    const parsedName = cd ? filenameFromContentDisposition(cd) : null
    const baseToken = (req.instance || packageID).replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'bundle'
    const fallback = `${baseToken}-${req.arch || 'amd64'}-delivery.tar.gz`
    return {
      blob: res.data,
      filename: parsedName || fallback,
      filesCount: Number(res.headers['x-opsx-bundle-files'] ?? 0),
      imagesCount: Number(res.headers['x-opsx-bundle-images'] ?? 0),
    }
  } catch (err: unknown) {
    // Axios with responseType:'blob' delivers JSON error bodies as a Blob.
    if (axios.isAxiosError(err) && err.response?.data instanceof Blob) {
      try {
        const text = await err.response.data.text()
        const parsed = JSON.parse(text) as { error?: string }
        if (parsed?.error) {
          err.response.data = parsed
          if (err.response.status === 401 && parsed.error === 'unauthorized') {
            markSilent(err)
            redirectToLogin()
          }
        }
      } catch {
        // leave original error intact
      }
    }
    throw err
  }
}

export function pushDeliveryBundle(req: PushBundleRequest) {
  return client.post<{ results: PushBundleNodeResult[] }>('/packages/push-bundle', req, {
    timeout: 0,
  })
}

export default client
