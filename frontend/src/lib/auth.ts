import { useSyncExternalStore } from 'react'
import { setPreferences } from './preferences'

/**
 * Sign-in state. Roles:
 *  - admin: full console (response & prevention, audit logs, users, simulation, settings)
 *  - user:  monitoring, alerts, scanning and training; no response actions
 * The token is a signed session token from POST /api/auth/login. When the backend
 * is not reachable, an "offline" session is created with demo data so the
 * interface can still be presented (clearly labelled).
 */
export type Role = 'admin' | 'user'
export type SessionUser = { username: string; role: Role; display_name: string }
export type Session = { token: string; user: SessionUser; expiresAt: number; offline: boolean }

const KEY = 'rdp-session-v1'
const listeners = new Set<() => void>()
let cache: Session | null | undefined

function read(): Session | null {
  if (cache !== undefined) return cache
  try {
    const raw = typeof window !== 'undefined' ? window.sessionStorage.getItem(KEY) : null
    const parsed = raw ? JSON.parse(raw) as Session : null
    cache = parsed && parsed.expiresAt * 1000 > Date.now() ? parsed : null
  } catch {
    cache = null
  }
  return cache
}

function write(session: Session | null) {
  cache = session
  try {
    if (session) window.sessionStorage.setItem(KEY, JSON.stringify(session))
    else window.sessionStorage.removeItem(KEY)
  } catch { /* storage unavailable */ }
  listeners.forEach(listener => listener())
}

export function getSession(): Session | null { return read() }
export function getToken(): string | null { const s = read(); return s && !s.offline ? s.token : null }

export function useSession(): Session | null {
  return useSyncExternalStore(
    listener => { listeners.add(listener); return () => { listeners.delete(listener) } },
    read,
    () => null,
  )
}

export class LoginError extends Error {
  constructor(message: string, public offline = false) { super(message) }
}

export async function login(username: string, password: string): Promise<Session> {
  let res: Response
  try {
    res = await fetch('/api/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }),
    })
  } catch {
    throw new LoginError('The server is not reachable.', true)
  }
  if (res.status >= 500 || res.status === 404) throw new LoginError('The server is not running.', true)
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new LoginError(typeof body?.detail === 'string' ? body.detail : 'Sign-in failed.')
  const session: Session = { token: body.token, user: body.user, expiresAt: body.expires_at, offline: false }
  write(session)
  return session
}

/** Presentation-only session used when the backend is not running. */
export function offlineLogin(role: Role): Session {
  setPreferences({ demoMode: true })
  const session: Session = {
    token: 'offline',
    user: { username: role === 'admin' ? 'admin' : 'analyst', role, display_name: role === 'admin' ? 'Security Administrator (offline demo)' : 'Security Analyst (offline demo)' },
    expiresAt: Math.floor(Date.now() / 1000) + 12 * 3600,
    offline: true,
  }
  write(session)
  return session
}

export function logout() {
  try { window.localStorage.removeItem('rdp-dashboard-cache-v1') } catch { /* ignore */ }
  write(null)
}

let installed = false
/** Attach the session token to every same-origin API call; sign out on 401. */
export function installAuthFetch() {
  if (installed || typeof window === 'undefined') return
  installed = true
  const original = window.fetch.bind(window)
  window.fetch = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.pathname : input.url
    const isApi = url.startsWith('/api') || url.startsWith('/health')
    const token = getToken()
    if (isApi && token) {
      const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined))
      if (!headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`)
      init = { ...init, headers }
    }
    const response = await original(input, init)
    if (isApi && response.status === 401 && token && !url.startsWith('/api/auth/login') && !url.includes('/response/center/')) logout()
    return response
  }
}
