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

export default client