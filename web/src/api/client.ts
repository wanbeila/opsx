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

export default client