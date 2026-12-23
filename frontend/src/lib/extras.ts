/**
 * v2.3 clients: machine-learning model, backups and recovery, email/Telegram
 * alerts, PDF reports and the activity history that keeps graphs filled.
 */
import { isDemoMode } from './preferences'

async function json<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...init, headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) } })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : `Request failed (HTTP ${res.status})`)
  return body as T
}
const DEMO_ONLY = 'This needs the real backend (turn Demo mode off in Settings).'

// ------------------------------------------------------------------ ML model
export type MlPrediction = { probability: number; label: 'ransomware' | 'normal'; model: string; reasons: string[] }
export type Metrics = { accuracy: number; precision: number; recall: number; f1: number; confusion: { tp: number; tn: number; fp: number; fn: number } }
export type ModelInfo = {
  available: boolean
  detail?: string
  version?: string
  source?: string
  trees?: number
  meta?: {
    algorithm: string; trained_at: number; training_seconds: number; samples: number; train_samples: number; test_samples: number
    features: { id: string; label: string; importance: number }[]
    ml: Metrics; rules: Metrics
    per_type: { type: string; label: number; count: number; ml_correct: number; rules_correct: number }[]
    threshold: number; note: string
  }
  training: { running: boolean; started_at: number | null; finished_at: number | null; error: string | null }
}
const DEMO_MODEL: ModelInfo = {
  available: true, version: 'file-rf-2', source: 'bundled with the platform', trees: 40,
  meta: {
    algorithm: 'Random forest (40 trees, max depth 8, Gini impurity, bootstrap, sqrt features)', trained_at: Date.now() / 1000, training_seconds: 20,
    samples: 2400, train_samples: 1800, test_samples: 600,
    features: [['entropy_tail', 'Entropy of the last 4 KB', 0.22], ['log_size', 'File size (log2 bytes)', 0.14], ['entropy_head', 'Entropy of the first 4 KB', 0.12],
      ['note_words', 'Ransom-note words in the text', 0.11], ['magic_match', 'File signature matches the extension', 0.1], ['chi_square', 'Byte-distribution uniformity (chi-square, log)', 0.09],
      ['trailer_match', 'File ends the way this type should end', 0.08], ['printable_head', 'Printable characters at the start', 0.07]].map(([id, label, importance]) => ({ id: String(id), label: String(label), importance: Number(importance) })),
    ml: { accuracy: 0.993, precision: 0.997, recall: 0.99, f1: 0.993, confusion: { tp: 295, tn: 301, fp: 1, fn: 3 } },
    rules: { accuracy: 0.838, precision: 1, recall: 0.675, f1: 0.806, confusion: { tp: 201, tn: 302, fp: 0, fn: 97 } },
    per_type: [
      { type: 'intermittent encryption (header kept)', label: 1, count: 34, ml_correct: 34, rules_correct: 0 },
      { type: 'ransom note (plain name)', label: 1, count: 40, ml_correct: 40, rules_correct: 0 },
      { type: 'encrypted, header preserved', label: 1, count: 33, ml_correct: 32, rules_correct: 14 },
      { type: 'encrypted + ransomware extension', label: 1, count: 70, ml_correct: 70, rules_correct: 70 },
      { type: 'photo, video or music (compressed)', label: 0, count: 60, ml_correct: 60, rules_correct: 60 },
    ],
    threshold: 0.5, note: 'Measured on a held-out 25 % test set of generated files that the model never saw during training.',
  },
  training: { running: false, started_at: null, finished_at: null, error: null },
}
export async function getModelInfo(): Promise<ModelInfo> {
  if (isDemoMode()) return DEMO_MODEL
  return json<ModelInfo>('/api/ml/model')
}
export async function retrainModel(): Promise<void> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  await json('/api/ml/retrain', { method: 'POST' })
}
export type MlRecent = { name: string; at: number; risk: number; kind: string; ml: MlPrediction }
export async function getRecentPredictions(): Promise<MlRecent[]> {
  if (isDemoMode()) return []
  return (await json<{ items: MlRecent[] }>('/api/ml/recent')).items
}

// ------------------------------------------------------------------ backups
export type BackupSnapshot = { id: string; created_at: number; finished_at: number; reason: string; folders: string[]; file_count: number; bytes: number; skipped_risky: number }
export type BackupStatus = {
  files_protected: number; versions: number; total_bytes: number; limit_bytes: number; last_backup_at: number | null
  last_snapshot: BackupSnapshot | null; snapshots: BackupSnapshot[]; running: boolean; scheduler: boolean; interval_hours: number
  error: string | null; location: string
}
export type BackupFile = { path: string; name: string; versions: number; latest_at: number; size: number; exists: boolean; history: { sha256: string; size: number; at: number; reason: string }[] }
export async function getBackupStatus(): Promise<BackupStatus> {
  if (isDemoMode()) {
    const now = Date.now() / 1000
    const snap = { id: 'demo', created_at: now - 3600, finished_at: now - 3590, reason: 'scheduled', folders: ['C:\\Users\\demo\\Documents'], file_count: 412, bytes: 182_000_000, skipped_risky: 1 }
    return { files_protected: 412, versions: 530, total_bytes: 190_000_000, limit_bytes: 2 * 1024 ** 3, last_backup_at: now - 60, last_snapshot: snap, snapshots: [snap], running: false, scheduler: true, interval_hours: 6, error: null, location: 'data\\backups' }
  }
  return json<BackupStatus>('/api/backups/status')
}
export async function getBackupFiles(q = ''): Promise<BackupFile[]> {
  if (isDemoMode()) return []
  return (await json<{ items: BackupFile[] }>(`/api/backups/files?q=${encodeURIComponent(q)}`)).items
}
export async function backupNow(): Promise<BackupSnapshot> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  return json<BackupSnapshot>('/api/backups/snapshot', { method: 'POST' })
}
export async function restoreBackup(path: string, sha256?: string): Promise<{ status: string; detail: string; path?: string }> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  return json('/api/backups/restore', { method: 'POST', body: JSON.stringify({ path, sha256 }) })
}
export async function recoverAll(): Promise<{ restored: number; summary: string; results: { name: string; status: string; detail: string }[] }> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  return json('/api/backups/recover-all', { method: 'POST' })
}

// ------------------------------------------------------------------ second copy (USB drive or cloud folder)
export type ExternalStatus = {
  configured: boolean; connected: boolean; path: string | null; folder?: string; kind: string | null; local_bytes: number
  same_disk?: boolean; cloud?: boolean; free_bytes?: number | null; last_copy_at?: number | null; up_to_date?: boolean
  last_check?: { at: number; good: number; damaged: number; missing: number } | null
  job: { name: string; done: number; total: number } | null; error: string | null
}
export type ExternalSuggestion = { path: string; kind: string; free_bytes: number | null }
export async function getExternal(): Promise<ExternalStatus> {
  if (isDemoMode()) {
    const now = Date.now() / 1000
    return { configured: true, connected: true, path: 'E:\\', folder: 'E:\\RDP-Backups', kind: 'USB drive', local_bytes: 190_000_000, free_bytes: 28 * 1024 ** 3, last_copy_at: now - 900, up_to_date: true, last_check: { at: now - 800, good: 530, damaged: 0, missing: 0 }, job: null, error: null }
  }
  return json<ExternalStatus>('/api/backups/external')
}
export async function getExternalSuggestions(): Promise<ExternalSuggestion[]> {
  if (isDemoMode()) return []
  return (await json<{ items: ExternalSuggestion[] }>('/api/backups/external/suggestions')).items
}
async function externalCall<T>(path: string, init: RequestInit): Promise<T> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  return json<T>(`/api/backups/external${path}`, init)
}
export const chooseExternal = (path: string) => externalCall<ExternalStatus>('', { method: 'PUT', body: JSON.stringify({ path }) })
export const forgetExternal = () => externalCall<ExternalStatus>('', { method: 'DELETE' })
export const copyExternal = () => externalCall<{ copied: number; bytes: number }>('/copy', { method: 'POST' })
export const checkExternal = () => externalCall<{ good: number; damaged: number; missing: number }>('/check', { method: 'POST' })
export const loadExternal = () => externalCall<{ files_added: number; copied: number }>('/load', { method: 'POST' })

// ------------------------------------------------------------------ notifications
export type NotifySettings = {
  min_risk: number
  dashboard_url: string
  email: { enabled: boolean; smtp_host: string; smtp_port: number; security: 'starttls' | 'ssl' | 'none'; username: string; password: string; password_set?: boolean; sender: string; recipients: string }
  telegram: { enabled: boolean; bot_token: string; bot_token_set?: boolean; chat_id: string }
  history?: { at: number; subject: string; results: Record<string, { status: string; detail: string }> }[]
}
export async function getNotifySettings(): Promise<NotifySettings> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  return json<NotifySettings>('/api/notify/settings')
}
export async function saveNotifySettings(settings: Partial<NotifySettings>): Promise<NotifySettings> {
  return json<NotifySettings>('/api/notify/settings', { method: 'PUT', body: JSON.stringify(settings) })
}
export async function testNotification(channel: 'email' | 'telegram'): Promise<{ status: string; detail: string }> {
  return json(`/api/notify/test/${channel}`, { method: 'POST' })
}

// ------------------------------------------------------------------ reports
export async function downloadReport(kind: 'summary' | 'incident', id?: string): Promise<void> {
  if (isDemoMode()) throw new Error(DEMO_ONLY)
  const url = kind === 'summary' ? '/api/reports/summary.pdf?days=7' : `/api/reports/incident/${encodeURIComponent(id ?? '')}.pdf`
  const res = await fetch(url)
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(typeof body?.detail === 'string' ? body.detail : `Report failed (HTTP ${res.status})`)
  }
  const blob = await res.blob()
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? 'report.pdf'
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = name
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(link.href), 4000)
}

// ------------------------------------------------------------------ activity history
export type Activity = { hours: { start: number; files: number; threats: number }[]; days: { day: string; files: number; threats: number }[]; total_files: number }
export async function getActivity(): Promise<Activity | null> {
  if (isDemoMode()) {
    const now = Math.floor(Date.now() / 3600000) * 3600
    return {
      hours: Array.from({ length: 24 }, (_, i) => ({ start: now - (23 - i) * 3600, files: 20 + Math.round(30 * Math.abs(Math.sin(i / 3))), threats: i === 20 ? 4 : 0 })),
      days: Array.from({ length: 7 }, (_, i) => ({ day: new Date(Date.now() - (6 - i) * 86400000).toISOString().slice(0, 10), files: 300 + i * 40, threats: i === 6 ? 4 : i === 3 ? 1 : 0 })),
      total_files: 2500,
    }
  }
  try { return await json<Activity>('/api/live/activity') } catch { return null }
}

export function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GB`
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MB`
  if (n >= 1024) return `${Math.round(n / 1024)} KB`
  return `${n} B`
}
