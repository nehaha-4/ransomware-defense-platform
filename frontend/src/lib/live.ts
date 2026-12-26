/**
 * Live protection client: the real-time folder feed, the automatic response
 * decisions and the administrator's threat queue (services/api/app/api_live.py).
 * In demo mode a small in-memory sample is used so the pages still explain
 * themselves without a backend.
 */
import { isDemoMode } from './preferences'

export type ProtectionMode = 'automatic' | 'manual' | 'simulate'
export type ThreatState = 'quarantined' | 'would_quarantine' | 'held' | 'monitoring' | 'released' | 'logged' | 'deleted'

export type ProcessInfo = { pid: number; name: string; exe?: string | null; create_time?: number; method?: string; confidence?: string }
export type LiveFeedItem = {
  id: string
  at: number
  kind: 'file' | 'watch' | 'upload' | 'scan' | 'process' | string
  operation: string
  path: string | null
  name: string
  relative_path: string
  folder: string
  risk: number
  /** Calibrated probability for this risk score (files only). */
  probability?: number | null
  severity: 'critical' | 'high' | 'medium' | 'low'
  verdict: string
  entropy: number | null
  indicators: string[]
  process: ProcessInfo | null
  risk_event_id: string | null
  source?: string | null
  ml?: { probability: number; label: string; reasons: string[] } | null
  response: { threat_id: string; state: ThreatState; reason: string } | null
}
export type HistoryEntry = { at: number; by: string; action: string; note: string }
export type ThreatEntry = {
  id: string
  created_at: number
  updated_at: number
  source: string
  path: string | null
  name: string
  relative_path: string
  risk: number
  severity: string
  verdict: string
  entropy: number | null
  indicators: string[]
  process: ProcessInfo | null
  risk_event_id: string | null
  state: ThreatState
  decision: { action: string; by: string; mode: ProtectionMode; reasons: string[]; at: number; override?: { action: string; by: string; at: number } }
  quarantine: { vault_path: string; sha256: string; size: number; at: number } | null
  process_action: { status: string; detail: string } | null
  history: HistoryEntry[]
  ml?: { probability: number; label: string; reasons: string[] } | null
  probability?: number | null
  backup?: { available: boolean; original_path: string | null; backed_up_at: number | null }
  recovery?: { status: string; detail: string; path?: string } | null
}
export type LiveFolder = { path: string; watching: boolean; error: string | null; kind: string }
export type LiveStatus = {
  running: boolean
  enabled: boolean
  folders: LiveFolder[]
  events_seen: number
  files_scanned: number
  threats: number
  last_event_at: number | null
  started_at: number | null
  process_sampler: { running: boolean; processes: number; last_sample: number | null; commands_flagged: number; command_rules: number }
  errors: Record<string, string>
  suggested_folders: string[]
  protection: { mode: ProtectionMode; modes: ProtectionMode[]; counts: Record<string, number> }
}
export type ThreatAction = 'hold' | 'release' | 'quarantine' | 'delete' | 'recover' | 'stop_process'

export const STATE_LABEL: Record<string, string> = {
  quarantined: 'Quarantined',
  would_quarantine: 'Would quarantine (simulation)',
  held: 'Held for review',
  monitoring: 'Monitoring',
  released: 'Released (safe)',
  logged: 'Logged',
  deleted: 'Removed',
}
export const STATE_STYLE: Record<string, string> = {
  quarantined: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  would_quarantine: 'bg-violet-500/15 text-violet-300 border-violet-500/40',
  held: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  monitoring: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  released: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  logged: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  deleted: 'bg-slate-700/40 text-slate-300 border-slate-600',
}
export const MODE_INFO: Record<ProtectionMode, { label: string; help: string }> = {
  automatic: { label: 'Automatic', help: 'Critical files (risk 75+) are quarantined at once, risk 50-74 is held for you, medium risk is monitored and benign files are released.' },
  manual: { label: 'Manual review', help: 'Nothing is moved automatically. Every suspicious file waits in the queue for an administrator decision.' },
  simulate: { label: 'Simulate', help: 'The system decides as in Automatic mode and shows what it would do, but leaves every file untouched.' },
}

async function json<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...init, headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) } })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : `Request failed (HTTP ${res.status})`)
  return body as T
}

// ------------------------------------------------------------------ demo data
const now = () => Date.now() / 1000
let demoMode: ProtectionMode = 'automatic'
let demoThreats: ThreatEntry[] | null = null
function demoQueue(): ThreatEntry[] {
  if (demoThreats) return demoThreats
  const base = now()
  const make = (id: string, name: string, risk: number, state: ThreatState, reasons: string[], indicators: string[], ago: number): ThreatEntry => ({
    id, created_at: base - ago, updated_at: base - ago, source: 'Live protection (demo)', path: `C:\\Users\\demo\\Documents\\${name}`, name,
    relative_path: name, risk, severity: risk >= 75 ? 'critical' : risk >= 50 ? 'high' : 'medium', verdict: indicators[0] ?? '', entropy: 7.98,
    indicators, process: { pid: 6120, name: 'invoice_viewer.exe', method: 'open file handle', confidence: 'high' }, risk_event_id: null, state,
    decision: { action: state, by: 'automatic', mode: 'automatic', reasons, at: base - ago },
    quarantine: state === 'quarantined' ? { vault_path: `data\\quarantine\\${id}__${name}.quarantine`, sha256: 'demo', size: 48213, at: base - ago } : null,
    process_action: null, history: [{ at: base - ago, by: 'automatic', action: state, note: reasons.join(' ') }],
  })
  demoThreats = [
    make('demo1', 'budget_2026.xlsx.locked', 92, 'quarantined', ['Risk 92/100 from: Ransomware extension, Encrypted content.', 'Risk is at or above 75 (critical): isolate the file so it cannot be opened or spread.'], ['Ransomware extension', 'Encrypted content'], 40),
    make('demo2', 'HOW_TO_DECRYPT.txt', 64, 'held', ['Risk 64/100 from: Ransom note name, Ransom note wording.', 'Risk 50-74 (high) is suspicious but not certain: held for administrator review.'], ['Ransom note name', 'Ransom note wording'], 25),
    make('demo3', 'photos_backup.zip', 30, 'monitoring', ['Risk 30/100 from: Recently changed in a burst.', 'Medium risk: logged and watched. No action needed unless more evidence appears.'], ['Recently changed in a burst'], 10),
  ]
  return demoThreats
}
function demoFeed(): LiveFeedItem[] {
  return demoQueue().map((t, index): LiveFeedItem => ({
    id: `feed-${t.id}`, at: t.created_at, kind: 'file', operation: index === 2 ? 'modified' : 'created', path: t.path, name: t.name,
    relative_path: t.relative_path, folder: 'C:\\Users\\demo\\Documents', risk: t.risk, severity: t.severity as LiveFeedItem['severity'], verdict: t.verdict,
    entropy: t.entropy, indicators: t.indicators, process: t.process, risk_event_id: null, source: 'demo',
    response: { threat_id: t.id, state: t.state, reason: t.decision.reasons[t.decision.reasons.length - 1] },
  })).concat([{
    id: 'feed-clean', at: now() - 5, kind: 'file', operation: 'modified', path: 'C:\\Users\\demo\\Documents\\notes.txt', name: 'notes.txt',
    relative_path: 'notes.txt', folder: 'C:\\Users\\demo\\Documents', risk: 0, severity: 'low', verdict: 'No ransomware indicators', entropy: 4.1,
    indicators: [], process: null, risk_event_id: null, source: 'demo', response: null,
  } as LiveFeedItem]).sort((a, b) => b.at - a.at)
}

// ------------------------------------------------------------------ API
export async function getLiveStatus(): Promise<LiveStatus> {
  if (isDemoMode()) {
    const counts: Record<string, number> = {}
    demoQueue().forEach(t => { counts[t.state] = (counts[t.state] ?? 0) + 1 })
    return {
      running: true, enabled: true, events_seen: 128, files_scanned: 96, threats: 3, last_event_at: now() - 5, started_at: now() - 600,
      folders: [
        { path: 'C:\\Users\\demo\\Desktop', watching: true, error: null, kind: 'real-time' },
        { path: 'C:\\Users\\demo\\Documents', watching: true, error: null, kind: 'real-time' },
        { path: 'C:\\Users\\demo\\Downloads', watching: true, error: null, kind: 'real-time' },
      ],
      process_sampler: { running: true, processes: 214, last_sample: now() - 1, commands_flagged: 0, command_rules: 12 },
      errors: {}, suggested_folders: ['C:\\Users\\demo\\Desktop', 'C:\\Users\\demo\\Documents', 'C:\\Users\\demo\\Downloads'],
      protection: { mode: demoMode, modes: ['automatic', 'manual', 'simulate'], counts },
    }
  }
  return json<LiveStatus>('/api/live/status')
}

export async function getLiveFeed(since = 0, minRisk = 0, limit = 200): Promise<LiveFeedItem[]> {
  if (isDemoMode()) return demoFeed().filter(item => item.at > since && item.risk >= minRisk).slice(0, limit)
  const body = await json<{ items: LiveFeedItem[] }>(`/api/live/feed?since=${since}&min_risk=${minRisk}&limit=${limit}`)
  return body.items
}

export type FileCondition = 'safe' | 'suspicious' | 'ransomware'
export type FileCheck = LiveFeedItem & { condition: FileCondition }
export type FileChecksResult = { items: FileCheck[]; counts: Record<FileCondition, number>; total: number }

export function conditionOf(risk: number): FileCondition {
  return risk >= 75 ? 'ransomware' : risk >= 25 ? 'suspicious' : 'safe'
}

/** Every real file checked on this PC (kept across restarts), newest first. */
export async function getFileChecks(limit = 300, condition?: FileCondition, q = ''): Promise<FileChecksResult> {
  if (isDemoMode()) {
    const all = demoFeed().map(item => ({ ...item, condition: conditionOf(item.risk) }))
    const counts = { safe: 0, suspicious: 0, ransomware: 0 } as Record<FileCondition, number>
    all.forEach(item => { counts[item.condition] += 1 })
    const needle = q.toLowerCase()
    const items = all.filter(item => (!condition || item.condition === condition) && (!needle || `${item.name} ${item.path}`.toLowerCase().includes(needle))).slice(0, limit)
    return { items, counts, total: all.length }
  }
  const params = new URLSearchParams({ limit: String(limit) })
  if (condition) params.set('condition', condition)
  if (q) params.set('q', q)
  return json<FileChecksResult>(`/api/live/file-checks?${params.toString()}`)
}

export type HostProcess = {
  pid: number; name: string; user: string | null; cpu_percent: number; memory_bytes: number; threads: number; status: string
  write_bytes_10s: number; started: number | null; exe: string | null
  level: 'high' | 'medium' | 'normal'; flags: { level: string; reason: string }[]
}
export type HostSummary = {
  processes: number; suspicious: number; watch: number; cpu_percent: number; memory_percent: number
  memory_used: number; memory_total: number; cpus: number; commands_flagged: number; sampler_running: boolean
}

function demoProcesses(): { items: HostProcess[]; summary: HostSummary; at: number } {
  const names = ['explorer.exe', 'chrome.exe', 'Code.exe', 'svchost.exe', 'python.exe', 'Teams.exe', 'OneDrive.exe', 'MsMpEng.exe', 'invoice_viewer.exe', 'vssadmin.exe']
  const t = Math.floor(Date.now() / 2000)
  const items: HostProcess[] = names.map((name, i) => {
    const bad = name === 'invoice_viewer.exe' || name === 'vssadmin.exe'
    return {
      pid: 1000 + i * 1373, name, user: name === 'svchost.exe' || name === 'MsMpEng.exe' ? 'SYSTEM' : 'demo',
      cpu_percent: Math.round(((bad ? 38 : 4) + ((t * (i + 3)) % 9)) * 10) / 10, memory_bytes: (40 + i * 37) * 1024 * 1024,
      threads: 8 + i * 3, status: 'running', write_bytes_10s: bad ? 64 * 1024 * 1024 : ((t + i) % 4) * 200_000,
      started: Date.now() / 1000 - 3600 + i * 120, exe: `C:\\Program Files\\${name}`,
      level: bad ? 'high' : 'normal',
      flags: name === 'vssadmin.exe' ? [{ level: 'high', reason: 'Ran a ransomware-style command: Shadow copy deletion' }]
        : name === 'invoice_viewer.exe' ? [{ level: 'high', reason: 'Wrote budget_2026.xlsx.locked (risk 92) in the last hour' }, { level: 'medium', reason: 'Heavy disk writing: 64 MB in 10 s' }] : [],
    }
  })
  return { items, at: Date.now() / 1000, summary: { processes: items.length, suspicious: 2, watch: 0, cpu_percent: 23, memory_percent: 61, memory_used: 9.8e9, memory_total: 16e9, cpus: 8, commands_flagged: 1, sampler_running: true } }
}

export async function getProcesses(): Promise<{ items: HostProcess[]; summary: HostSummary; at: number }> {
  if (isDemoMode()) return demoProcesses()
  return json('/api/live/processes')
}

export async function getThreatQueue(state?: string): Promise<{ mode: ProtectionMode; counts: Record<string, number>; items: ThreatEntry[] }> {
  if (isDemoMode()) {
    const items = demoQueue().filter(t => !state || t.state === state)
    const counts: Record<string, number> = {}
    demoQueue().forEach(t => { counts[t.state] = (counts[t.state] ?? 0) + 1 })
    return { mode: demoMode, counts, items }
  }
  return json(`/api/protection/queue${state ? `?state=${encodeURIComponent(state)}` : ''}`)
}

export async function setProtectionMode(mode: ProtectionMode): Promise<ProtectionMode> {
  if (isDemoMode()) { demoMode = mode; return mode }
  return (await json<{ mode: ProtectionMode }>('/api/protection/mode', { method: 'PUT', body: JSON.stringify({ mode }) })).mode
}

export async function actOnThreat(id: string, action: ThreatAction): Promise<ThreatEntry> {
  if (isDemoMode()) {
    const entry = demoQueue().find(t => t.id === id)
    if (!entry) throw new Error('unknown threat')
    const next: Record<ThreatAction, ThreatState> = { hold: entry.quarantine ? 'quarantined' : 'held', release: 'released', quarantine: 'quarantined', delete: 'deleted', recover: entry.state, stop_process: entry.state }
    entry.state = next[action]
    entry.quarantine = entry.state === 'quarantined' ? (entry.quarantine ?? { vault_path: `data\\quarantine\\${id}`, sha256: 'demo', size: 0, at: now() }) : null
    entry.history.push({ at: now(), by: 'admin (demo)', action, note: `Demo: ${action.replace('_', ' ')} applied.` })
    entry.decision.override = { action, by: 'admin (demo)', at: now() }
    return entry
  }
  return json<ThreatEntry>(`/api/protection/threats/${encodeURIComponent(id)}/${action}`, { method: 'POST' })
}

// ------------------------------------------------------------------ paused programs, always-on
export type PausedProgram = { pid: number; name: string; exe?: string | null; method?: string; paused_at: number; reason: string }
export async function getPaused(): Promise<PausedProgram[]> {
  if (isDemoMode()) return []
  return (await json<{ items: PausedProgram[] }>('/api/protection/paused')).items
}
export async function decidePaused(pid: number, action: 'resume' | 'stop'): Promise<{ detail: string; items: PausedProgram[] }> {
  return json(`/api/protection/paused/${pid}/${action}`, { method: 'POST' })
}
export type AlwaysOn = { background: boolean; windows: boolean; autostart: boolean; controlled_folder_access: 'on' | 'off' | 'audit' | 'unknown' }
export async function getAlwaysOn(): Promise<AlwaysOn> {
  if (isDemoMode()) return { background: true, windows: true, autostart: false, controlled_folder_access: 'off' }
  return json<AlwaysOn>('/api/protection/always-on')
}
export async function setAutostart(autostart: boolean): Promise<AlwaysOn> {
  if (isDemoMode()) throw new Error('This needs the real backend (turn Demo mode off).')
  return json<AlwaysOn>('/api/protection/always-on', { method: 'PUT', body: JSON.stringify({ autostart }) })
}

// ------------------------------------------------------------------ decoy files
export type Decoy = { path: string; folder: string; name: string; placed_at: number; state: 'armed' | 'tripped'; tripped_at: number | null; what: string | null; available: boolean }
export type DecoyStatus = { items: Decoy[]; counts: Record<string, number>; per_folder: number; last_check: number | null; running: boolean; skipped?: string[] }
export async function getDecoys(): Promise<DecoyStatus> {
  if (isDemoMode()) {
    const items = ['Desktop', 'Documents'].flatMap(f => ['!_Account_Details.txt', '0_Salary_List_2026.csv', 'zz_Family_Documents_List.txt'].map((name): Decoy => ({
      path: `C:\\Users\\demo\\${f}\\${name}`, folder: `C:\\Users\\demo\\${f}`, name, placed_at: now() - 86400, state: 'armed', tripped_at: null, what: null, available: true })))
    return { items, counts: { armed: items.length, tripped: 0 }, per_folder: 3, last_check: now() - 2, running: true }
  }
  return json<DecoyStatus>('/api/live/decoys')
}
async function decoyAction(action: 'place' | 'remove'): Promise<DecoyStatus> {
  if (isDemoMode()) throw new Error('Decoy files need the real backend (turn Demo mode off).')
  return json<DecoyStatus>(`/api/live/decoys/${action}`, { method: 'POST' })
}
export const placeDecoys = () => decoyAction('place')
export const removeDecoys = () => decoyAction('remove')

export async function saveLiveFolders(folders: string[], enabled = true): Promise<LiveStatus> {
  if (isDemoMode()) throw new Error('Folder settings need the real backend (turn Demo mode off).')
  return json<LiveStatus>('/api/live/folders', { method: 'PUT', body: JSON.stringify({ folders, enabled }) })
}

export type QuickScanResult = { folder: string; summary: Record<string, number | boolean>; truncated: boolean; flagged: { name: string; relative_path: string; risk: number; severity: string; verdict: string }[] }
export async function scanFolderNow(folder: string): Promise<QuickScanResult> {
  if (isDemoMode()) throw new Error('Folder scans need the real backend (turn Demo mode off).')
  return json<QuickScanResult>('/api/live/scan', { method: 'POST', body: JSON.stringify({ folder }) })
}

export function timeAgo(at: number | null | undefined): string {
  if (!at) return 'never'
  const seconds = Math.max(0, Math.round(now() - at))
  if (seconds < 5) return 'just now'
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`
  return new Date(at * 1000).toLocaleString()
}
