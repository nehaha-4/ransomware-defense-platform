import { isDemoMode } from './lib/preferences'
import { getToken } from './lib/auth'
import { analyzeOffline, endOffline, isOfflineSession, OFFLINE_MODEL, offlineScenarioOptions, startOfflineSession, streamOffline } from './lib/offlineNegotiation'
import { demoAuditLogs, demoNetworkOverview, demoFileEntropy, demoFileEvents, demoHostEvents, demoNetworkEvents, demoResponseEvents, demoRiskEvents } from './lib/demo'
import type { AuditRecord, FileEvent, HostEvent, ResponseEvent, RiskEvent, Severity, SignalDetail, ThreatResponseCase } from './types'

export type HealthPayload = {
  status: string
  service: string
  app_name?: string
  schema_version?: string
  expected_schema_version?: string
  prevention_dry_run?: boolean
  config_dir?: string
  config_files_loaded?: string[]
}

const TIMEOUT = 8000

async function fetchWithTimeout(input: RequestInfo, init: RequestInit = {}, timeout = TIMEOUT) {
  const controller = new AbortController()
  const abortFromCaller = () => controller.abort()
  if (init.signal?.aborted) controller.abort()
  else init.signal?.addEventListener('abort', abortFromCaller, { once: true })
  const id = setTimeout(() => controller.abort(), timeout)
  try {
    const res = await fetch(input, { ...init, signal: controller.signal })
    return res
  } finally {
    clearTimeout(id)
    init.signal?.removeEventListener('abort', abortFromCaller)
  }
}

/** Real reachability check of the backend, even in Demo mode. */
export async function pingBackend(): Promise<boolean> {
  try {
    const res = await fetchWithTimeout('/health', {}, 4000)
    if (!res.ok) return false
    const body = await res.json()
    return typeof body?.status === 'string'
  } catch {
    return false
  }
}

export async function getHealth(): Promise<HealthPayload> {
  if (isDemoMode()) return { status: 'ok', service: 'api (demo mode)', app_name: 'rdp', schema_version: 'demo', expected_schema_version: 'demo', prevention_dry_run: true, config_dir: 'demo', config_files_loaded: [] }
  const res = await fetchWithTimeout('/health')
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

type LiveResponse<T> = { available: boolean; items: T[]; error?: string }

type RawFileEvent = Partial<Omit<FileEvent, 'id' | 'risk' | 'action'>> & {
  risk?: Severity | null
  action?: string | null
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

function normalizeFileEvent(item: unknown, index: number): FileEvent {
  const raw = item && typeof item === 'object' ? item as RawFileEvent : {}
  const filename = typeof raw.filename === 'string' ? raw.filename : ''
  const timestamp = typeof raw.timestamp === 'string' ? raw.timestamp : ''
  const risk = SEVERITIES.includes(raw.risk as Severity) ? raw.risk as Severity : 'info'

  return {
    id: `${index}-${timestamp}-${filename}`,
    filename,
    path: typeof raw.path === 'string' ? raw.path : '',
    event: typeof raw.event === 'string' ? raw.event : '',
    entropy: typeof raw.entropy === 'number' ? raw.entropy : 0,
    size: typeof raw.size === 'number' ? raw.size : 0,
    timestamp,
    risk,
    action: typeof raw.action === 'string' ? raw.action : 'none',
  }
}

export async function getDetections(): Promise<LiveResponse<any>> {
  try {
    const res = await fetchWithTimeout('/api/detections')
    if (!res.ok) return { available: false, items: [] }
    const items = await res.json()
    return { available: Array.isArray(items) && items.length > 0, items }
  } catch (e) {
    return { available: false, items: [] }
  }
}

export async function getFileEvents(): Promise<LiveResponse<FileEvent>> {
  if (isDemoMode()) return { available: true, items: demoFileEvents() }
  try {
    const res = await fetchWithTimeout('/api/file-events')
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    const items = Array.isArray(body.items) ? body.items : []
    return {
      available: true,
      items: items.map(normalizeFileEvent),
    }
  } catch (error) {
    console.error('Failed to load file events', error)
    return { available: false, items: [] }
  }
}

export async function getNetworkEvents(): Promise<LiveResponse<any>> {
  if (isDemoMode()) return { available: true, items: demoNetworkEvents() }
  try {
    const res = await fetchWithTimeout('/api/network-events')
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    return { available: true, items: body.items || [] }
  } catch (e) {
    return { available: false, items: [] }
  }
}

type RawHostEvent = Partial<Omit<HostEvent, 'id'>> & { id?: string | number }

function normalizeHostEvent(item: unknown, index: number): HostEvent {
  const raw = item && typeof item === 'object' ? item as RawHostEvent : {}
  const timestamp = typeof raw.timestamp === 'string' ? raw.timestamp : null
  return {
    id: raw.id != null ? String(raw.id) : `${index}-${timestamp ?? ''}`,
    pid: typeof raw.pid === 'number' ? raw.pid : null,
    process_guid: typeof raw.process_guid === 'string' ? raw.process_guid : null,
    name: typeof raw.name === 'string' ? raw.name : null,
    image_path: typeof raw.image_path === 'string' ? raw.image_path : null,
    parent_pid: typeof raw.parent_pid === 'number' ? raw.parent_pid : null,
    parent_guid: typeof raw.parent_guid === 'string' ? raw.parent_guid : null,
    cpu_percent: typeof raw.cpu_percent === 'number' ? raw.cpu_percent : null,
    memory_bytes: typeof raw.memory_bytes === 'number' ? raw.memory_bytes : null,
    file_handles: typeof raw.file_handles === 'number' ? raw.file_handles : null,
    create_time: typeof raw.create_time === 'string' ? raw.create_time : null,
    timestamp,
  }
}

export async function getHostEvents(): Promise<LiveResponse<HostEvent>> {
  if (isDemoMode()) return { available: true, items: demoHostEvents() }
  try {
    const res = await fetchWithTimeout('/api/host-events')
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    const items = Array.isArray(body.items) ? body.items : []
    return { available: true, items: items.map(normalizeHostEvent) }
  } catch (error) {
    console.error('Failed to load host events', error)
    return { available: false, items: [] }
  }
}

type RawRiskEvent = Partial<Omit<RiskEvent, 'id' | 'timestamp' | 'host_id' | 'risk' | 'confidence' | 'contributing_signals' | 'recommended_actions'>> & {
  id?: string | number
  timestamp?: unknown
  host_id?: unknown
  risk?: unknown
  confidence?: unknown
  contributing_signals?: unknown
  recommended_actions?: unknown
}

function normalizeSignalDetails(value: unknown): SignalDetail[] {
  if (!Array.isArray(value)) return []
  return value.flatMap(item => {
    if (!item || typeof item !== 'object') return []
    const raw = item as Partial<SignalDetail>
    if (typeof raw.signal !== 'string' || typeof raw.source !== 'string' || typeof raw.evidence !== 'string' || typeof raw.weight !== 'number') return []
    return [{
      signal: raw.signal,
      source: raw.source,
      evidence: raw.evidence,
      weight: raw.weight,
      triggered: raw.triggered,
      details: raw.details && typeof raw.details === 'object' ? raw.details : {},
    }]
  })
}

function normalizeRiskEvent(item: unknown, index: number): RiskEvent {
  const raw = item && typeof item === 'object' ? item as RawRiskEvent : {}
  const timestamp = typeof raw.timestamp === 'string' ? raw.timestamp : ''
  return {
    id: raw.id != null ? String(raw.id) : `${index}-${timestamp}`,
    timestamp,
    host_id: typeof raw.host_id === 'string' ? raw.host_id : 'unknown',
    risk: typeof raw.risk === 'number' ? raw.risk : 0,
    confidence: typeof raw.confidence === 'number' ? raw.confidence : 0,
    process_guid: typeof raw.process_guid === 'string' ? raw.process_guid : null,
    contributing_signals: Array.isArray(raw.contributing_signals) ? raw.contributing_signals.filter((signal): signal is string => typeof signal === 'string') : [],
    signal_details: normalizeSignalDetails(raw.signal_details),
    explanation: typeof raw.explanation === 'string' ? raw.explanation : null,
    recommended_actions: Array.isArray(raw.recommended_actions) ? raw.recommended_actions.map(String) : [],
    classification: typeof raw.classification === 'string' ? raw.classification : null,
    status: typeof raw.status === 'string' ? raw.status : null,
    ml_prediction: typeof raw.ml_prediction === 'string' ? raw.ml_prediction : null,
  }
}

export async function getRiskEvents(signal?: AbortSignal): Promise<LiveResponse<RiskEvent>> {
  if (isDemoMode()) return { available: true, items: demoRiskEvents() }
  try {
    // The API defaults to 50 newest rows. Low-risk telemetry is persisted continuously,
    // so use its supported maximum window to keep a recent high-risk incident visible.
    const res = await fetchWithTimeout('/api/risk/events?limit=200', { signal })
    if (!res.ok) return { available: false, items: [], error: `HTTP ${res.status}` }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    const items = Array.isArray(body.items) ? body.items : []
    return { available: items.length > 0, items: items.map(normalizeRiskEvent) }
  } catch (error) {
    if (signal?.aborted) return { available: false, items: [] }
    console.error('Failed to load risk events', error)
    return {
      available: false,
      items: [],
      error: error instanceof Error ? error.message : 'Request failed',
    }
  }
}

type RawResponseEvent = Partial<Omit<ResponseEvent, 'id'>> & { id?: string | number }

function normalizeResponseEvent(item: unknown, index: number): ResponseEvent {
  const raw = item && typeof item === 'object' ? item as RawResponseEvent : {}
  return {
    id: raw.id != null ? String(raw.id) : String(index),
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : null,
    risk: typeof raw.risk === 'number' ? raw.risk : 0,
    action: typeof raw.action === 'string' ? raw.action : 'log_only',
    recommendation: typeof raw.recommendation === 'string' ? raw.recommendation : 'log_only',
    policy_result: typeof raw.policy_result === 'string' ? raw.policy_result : 'not recorded',
    safeguard_result: typeof raw.safeguard_result === 'string' ? raw.safeguard_result : 'not recorded',
    execution_status: typeof raw.execution_status === 'string' ? raw.execution_status : 'not recorded',
    explanation: typeof raw.explanation === 'string' ? raw.explanation : '',
    contributing_signals: Array.isArray(raw.contributing_signals) ? raw.contributing_signals.filter((signal): signal is string => typeof signal === 'string') : [],
    signal_details: normalizeSignalDetails(raw.signal_details),
  }
}

export async function getResponseEvents(): Promise<LiveResponse<ResponseEvent>> {
  if (isDemoMode()) return { available: true, items: demoResponseEvents() }
  try {
    const res = await fetchWithTimeout('/api/response/events?limit=200')
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    const items = Array.isArray(body.items) ? body.items : []
    return { available: items.length > 0, items: items.map(normalizeResponseEvent) }
  } catch (error) {
    console.error('Failed to load response events', error)
    return { available: false, items: [] }
  }
}

type RawAuditRecord = Partial<Omit<AuditRecord, 'id' | 'severity' | 'contributing_signals' | 'executed'>> & {
  id?: string | number
  severity?: unknown
  contributing_signals?: unknown
  executed?: unknown
}

const AUDIT_KINDS = ['detection', 'response_decision']

function normalizeAuditRecord(item: unknown, index: number): AuditRecord {
  const raw = item && typeof item === 'object' ? item as RawAuditRecord : {}
  const kind = AUDIT_KINDS.includes(raw.kind as AuditRecord['kind']) ? raw.kind as AuditRecord['kind'] : 'detection'
  const severity = SEVERITIES.includes(raw.severity as Severity) ? raw.severity as Severity : 'info'
  return {
    id: raw.id != null ? String(raw.id) : String(index),
    kind,
    event_type: typeof raw.event_type === 'string' ? raw.event_type : 'unknown',
    timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : null,
    host_id: typeof raw.host_id === 'string' ? raw.host_id : 'unknown',
    process_guid: typeof raw.process_guid === 'string' ? raw.process_guid : null,
    risk: typeof raw.risk === 'number' ? raw.risk : null,
    confidence: typeof raw.confidence === 'number' ? raw.confidence : null,
    severity,
    contributing_signals: Array.isArray(raw.contributing_signals)
      ? raw.contributing_signals.filter((signal): signal is string => typeof signal === 'string')
      : [],
    recommended_action: typeof raw.recommended_action === 'string' ? raw.recommended_action : null,
    action: typeof raw.action === 'string' ? raw.action : null,
    decision: typeof raw.decision === 'string' ? raw.decision : null,
    policy_result: typeof raw.policy_result === 'string' ? raw.policy_result : null,
    safeguard_result: typeof raw.safeguard_result === 'string' ? raw.safeguard_result : null,
    execution_status: typeof raw.execution_status === 'string' ? raw.execution_status : null,
    executed: raw.executed === true,
    dry_run: typeof raw.dry_run === 'boolean' ? raw.dry_run : null,
    success: typeof raw.success === 'boolean' ? raw.success : null,
    explanation: typeof raw.explanation === 'string' ? raw.explanation : null,
    detail: typeof raw.detail === 'string' ? raw.detail : null,
    risk_event_id: typeof raw.risk_event_id === 'string' ? raw.risk_event_id : null,
  }
}

export async function getAuditLogs(): Promise<LiveResponse<AuditRecord>> {
  if (isDemoMode()) return { available: true, items: demoAuditLogs().map(normalizeAuditRecord) }
  try {
    const res = await fetchWithTimeout('/api/audit-logs')
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    if (!body || body.available === false) return { available: false, items: [] }
    const items = Array.isArray(body.items) ? body.items : []
    return { available: items.length > 0, items: items.map(normalizeAuditRecord) }
  } catch (e) {
    console.error('Failed to load audit logs', e)
    return { available: false, items: [] }
  }
}

const NEGOTIATION_TIMEOUT = 200000

export type NegotiationScenario = {
  source: 'demo' | 'incident' | 'risk_event' | 'library' | 'custom'
  incident_id: string | null
  risk_event_id: string | null
  title: string
  host_id: string
  risk_level: number | null
  risk_label: string
  affected_files: string[]
  entropy_summary: string | null
  network_indicators: string[]
  suspected_exfiltration: boolean | null
  detection_confidence: number | null
  contributing_signals: string[]
  notes: string
  organization?: string | null
  sector?: string | null
  attacker_group?: string | null
  persona?: string | null
  attack_vector?: string | null
  briefing?: string | null
  // Fast-engine settings (not sent to the AI model as dialogue facts).
  twists?: string[]
  demand_usd?: number
  deadline_hours?: number
  scenario_id?: string
}

export type SimEvent = {
  id: string
  kind: 'twist' | 'clock' | 'system'
  text: string
  round: number
  created_at: string
}

export type NegotiationMessage = {
  role: 'attacker' | 'defender'
  content: string
  round: number
  created_at: string
}

export type NegotiationReport = {
  outcome: string
  rounds: number
  initial_demand_usd: number
  final_demand_usd: number
  attacker_tactics: string[]
  defender_performance: string
  defender_score: number
  defender_strategy: string
  negotiation_progression: string
  risky_information_disclosed: string[]
  negotiation_effectiveness: 'high' | 'medium' | 'low'
  final_risk_assessment: string
  recommended_next_steps: string[]
  score_breakdown?: Array<{label: string, points: number}>
  grade?: string
  twists?: string[]
}

export type NegotiationSession = {
  session_id: string
  incident_id: string | null
  risk_event_id: string | null
  scenario: NegotiationScenario
  messages: NegotiationMessage[]
  current_round: number
  initial_demand_usd: number
  current_demand_usd: number
  deadline_hours: number
  proof_requested: boolean
  proof_provided: boolean
  threat_escalation: number
  data_leak_threat: 'not_raised' | 'threatened' | 'escalated'
  status: 'active' | 'ended'
  outcome: string | null
  attacker_tactics: string[]
  risky_disclosures: string[]
  last_defender_read: string
  ollama_model: string
  report: NegotiationReport | null
  // Fast simulation engine state (absent on AI-model sessions).
  engine?: 'fast' | 'ai'
  events?: SimEvent[]
  good_moves?: string[]
  demand_history?: Array<{round: number, demand: number}>
  deadline_set_at?: number
  live_score?: number
  stall_count?: number
  concessions?: number
  twists_fired?: string[]
  offers?: number[]
  used_phrases?: string[]
  last_activity_at?: number
  idle_nudged?: boolean
  extended_this_turn?: boolean
}

export type ScenarioOption = {
  kind: 'demo' | 'incident' | 'risk_event' | 'library' | 'custom'
  id: string | null
  label: string
  scenario: NegotiationScenario
}

export type StatementAnalysis = {
  attacker_tactic: string
  threat_type: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  negotiation_pressure: 'low' | 'medium' | 'high'
  recommended_defensive_action: string
  avoid_revealing: string[]
  recommended_response: string
  explanation: string
  ollama_model: string
}

export type OllamaStatus = {
  available: boolean
  model?: string
  code?: string
  message?: string
}

export class ApiError extends Error {
  code?: string
}

async function readError(res: Response): Promise<ApiError> {
  let message = `Request failed (HTTP ${res.status})`
  let code: string | undefined
  try {
    const body = await res.json()
    if (typeof body?.detail === 'string') message = body.detail
    else if (body?.detail && typeof body.detail.message === 'string') {
      message = body.detail.message
      code = typeof body.detail.code === 'string' ? body.detail.code : undefined
    }
  } catch {
    // The body was not JSON. Keep the HTTP status message.
  }
  const error = new ApiError(message)
  error.code = code
  return error
}

async function postJson<T>(path: string, payload: unknown): Promise<T> {
  const res = await fetchWithTimeout(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  }, NEGOTIATION_TIMEOUT)
  if (!res.ok) throw await readError(res)
  return res.json()
}

/*
 * Negotiation Simulator: when Demo mode is on, or the API / local Ollama model
 * is not running, the page falls back to the built-in offline attacker
 * (lib/offlineNegotiation.ts) instead of failing.
 */
let negotiationOffline = false

function shouldFallBack(error: unknown): boolean {
  if (error instanceof ApiError) return error.code === 'ollama_unavailable' || /HTTP 5\d\d/.test(error.message)
  return true // network error, timeout, proxy failure
}

/** Live incidents and risk events from the backend, for scenarios built from real detections. */
export async function getNegotiationScenarios(): Promise<{options: ScenarioOption[], warning: string | null}> {
  if (isDemoMode()) return { options: offlineScenarioOptions(), warning: null }
  try {
    const res = await fetchWithTimeout('/api/negotiation/scenarios', undefined, 8000)
    if (!res.ok) throw await readError(res)
    return await res.json()
  } catch {
    negotiationOffline = true
    return {
      options: offlineScenarioOptions(),
      warning: 'The backend is not reachable, so live incidents are not listed. The scenario library and the fast engine still work.',
    }
  }
}

/** Is the optional local AI model (Ollama) available? Never blocks the page for long. */
export async function getOllamaStatus(): Promise<OllamaStatus> {
  if (isDemoMode()) return { available: false, message: 'Demo mode uses the fast simulation engine.' }
  try {
    const res = await fetchWithTimeout('/api/negotiation/ollama', undefined, 6000)
    if (!res.ok) throw await readError(res)
    const body = await res.json() as OllamaStatus
    if (body.available) return body
    return { available: false, message: body.message || 'Ollama is not running.' }
  } catch {
    return { available: false, message: 'Ollama is not running on this computer.' }
  }
}

export type NegotiationEngine = 'fast' | 'ai'

export async function startNegotiation(
  input: {incident_id?: string, risk_event_id?: string, defer_opening?: boolean},
  engine: NegotiationEngine = 'fast',
  scenario?: NegotiationScenario,
): Promise<NegotiationSession> {
  if (engine === 'fast' || isDemoMode() || negotiationOffline) return startOfflineSession(scenario)
  const body: Record<string, unknown> = {...input}
  if (scenario && !input.incident_id && !input.risk_event_id && scenario.source !== 'demo') {
    body.scenario = scenario
    body.demand_usd = scenario.demand_usd
    body.deadline_hours = scenario.deadline_hours
  }
  const session = await postJson<NegotiationSession>('/api/negotiation/sessions', body)
  return {...session, engine: 'ai', deadline_set_at: Date.now()}
}

export type NegotiationStreamEvent = {
  type: 'delta' | 'reset' | 'done' | 'error'
  text?: string
  message?: string
  code?: string
  session?: NegotiationSession
}

export async function streamNegotiation(
  path: string,
  payload: unknown,
  onEvent: (event: NegotiationStreamEvent) => void,
): Promise<NegotiationSession> {
  if (isOfflineSession(path.match(/sessions\/([^/]+)/)?.[1])) return streamOffline(path, payload, onEvent)
  const res = await fetch(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', Accept: 'text/event-stream'},
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(NEGOTIATION_TIMEOUT),
  })
  if (!res.ok) throw await readError(res)
  if (!res.body) throw new ApiError('The model response ended before the reply was saved.')
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  let session: NegotiationSession | null = null
  while (true) {
    const {done, value} = await reader.read()
    if (done) break
    buffer += decoder.decode(value, {stream: true})
    const chunks = buffer.split('\n\n')
    buffer = chunks.pop() ?? ''
    for (const chunk of chunks) {
      const line = chunk.split('\n').find(item => item.startsWith('data:'))
      if (!line) continue
      const event = JSON.parse(line.slice(5).trim()) as NegotiationStreamEvent
      if (event.type === 'error') {
        const error = new ApiError(event.message || 'The negotiation request failed.')
        error.code = event.code
        throw error
      }
      onEvent(event)
      if (event.type === 'done' && event.session) session = event.session
    }
  }
  if (!session) throw new ApiError('The model response ended before the reply was saved.')
  return session
}

export async function sendNegotiationMessage(sessionId: string, content: string): Promise<NegotiationSession> {
  return postJson(`/api/negotiation/sessions/${sessionId}/messages`, {content})
}

export async function endNegotiation(sessionId: string): Promise<NegotiationSession> {
  if (isOfflineSession(sessionId)) return endOffline(sessionId)
  return postJson(`/api/negotiation/sessions/${sessionId}/end`, {})
}

export async function analyzeAttackerStatement(statement: string, sessionId?: string): Promise<StatementAnalysis> {
  if (isDemoMode() || negotiationOffline || !sessionId || isOfflineSession(sessionId)) return analyzeOffline(statement)
  try {
    return await postJson<StatementAnalysis>('/api/negotiation/analyze', {statement, session_id: sessionId ?? null})
  } catch (error) {
    if (!shouldFallBack(error)) throw error
    return analyzeOffline(statement)
  }
}

export async function getThreatCases(popupOnly = false): Promise<LiveResponse<ThreatResponseCase>> {
  if (isDemoMode()) return { available: false, items: [] }
  try {
    const res = await fetchWithTimeout(`/api/response/center/cases?popup_only=${popupOnly ? 'true' : 'false'}&limit=20`)
    if (!res.ok) return { available: false, items: [] }
    const body = await res.json()
    const items = Array.isArray(body.items) ? body.items as ThreatResponseCase[] : []
    return { available: true, items }
  } catch (error) {
    console.error('Failed to load threat response cases', error)
    return { available: false, items: [] }
  }
}

export async function getThreatCase(caseId: string): Promise<ThreatResponseCase | null> {
  const res = await fetchWithTimeout(`/api/response/center/cases/${caseId}`)
  if (res.status === 404) return null
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function acknowledgeThreatAlert(caseId: string): Promise<ThreatResponseCase> {
  const res = await fetchWithTimeout(`/api/response/center/cases/${caseId}/acknowledge`, { method: 'POST' })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function restoreThreatFile(caseId: string, path: string, replaceExisting: boolean, token: string): Promise<ThreatResponseCase> {
  const res = await fetchWithTimeout(`/api/response/center/cases/${caseId}/restore`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ path, confirm: true, replace_existing: replaceExisting }),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function containThreatCase(caseId: string, token: string): Promise<ThreatResponseCase> {
  const res = await fetchWithTimeout(`/api/response/center/cases/${caseId}/contain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ confirm: true }),
  }, 35000)
  if (!res.ok) throw await readError(res)
  return res.json()
}

export function threatCaseStream(): EventSource {
  const token = getToken()
  return new EventSource(`/api/response/center/stream${token ? `?access_token=${encodeURIComponent(token)}` : ''}`)
}

export type FileEntropyRecord = {
  id: string
  timestamp: string
  event: string
  path: string
  previous_path: string | null
  extension: string | null
  size_before: number | null
  size_after: number | null
  entropy_before: number | null
  entropy_after: number | null
  entropy_delta: number | null
  measurement_mode: string
  measurement_error: string | null
  bytes_measured: number
  sample_layout: string | null
  content_sha256: string | null
  sensor: string
  host_id: string
  entropy_scale: string
  risk_score: null
}

export type FileEntropyResponse = {
  available: boolean
  items: FileEntropyRecord[]
  detail: string | null
  notice: string | null
  state: string | null
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function nullableString(value: unknown): string | null {
  return typeof value === 'string' ? value : null
}

function finiteNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function normalizeFileEntropyRecord(value: unknown): FileEntropyRecord | null {
  if (!isObjectRecord(value)) return null
  const requiredStrings = ['id', 'timestamp', 'event', 'path', 'measurement_mode', 'sensor', 'host_id', 'entropy_scale']
  if (requiredStrings.some(key => typeof value[key] !== 'string')) return null
  if (typeof value.bytes_measured !== 'number' || !Number.isFinite(value.bytes_measured) || value.bytes_measured < 0) return null

  return {
    id: value.id as string,
    timestamp: value.timestamp as string,
    event: value.event as string,
    path: value.path as string,
    previous_path: nullableString(value.previous_path),
    extension: nullableString(value.extension),
    size_before: finiteNumberOrNull(value.size_before),
    size_after: finiteNumberOrNull(value.size_after),
    entropy_before: finiteNumberOrNull(value.entropy_before),
    entropy_after: finiteNumberOrNull(value.entropy_after),
    entropy_delta: finiteNumberOrNull(value.entropy_delta),
    measurement_mode: value.measurement_mode as string,
    measurement_error: nullableString(value.measurement_error),
    bytes_measured: value.bytes_measured,
    sample_layout: nullableString(value.sample_layout),
    content_sha256: nullableString(value.content_sha256),
    sensor: value.sensor as string,
    host_id: value.host_id as string,
    entropy_scale: value.entropy_scale as string,
    risk_score: null,
  }
}

function fileEntropyFailure(detail: string): FileEntropyResponse {
  return { available: false, items: [], detail, notice: null, state: 'api_error' }
}

export async function getFileEntropy(params: { eventType?: string; pathPrefix?: string; minAbsDelta?: string } = {}): Promise<FileEntropyResponse> {
  if (isDemoMode()) {
    const minDelta = Number(params.minAbsDelta)
    const items = demoFileEntropy().filter(item =>
      (!params.eventType || item.event === params.eventType)
      && (!params.pathPrefix || item.path.startsWith(params.pathPrefix))
      && (!Number.isFinite(minDelta) || !params.minAbsDelta || Math.abs(item.entropy_delta ?? 0) >= minDelta))
    return { available: true, items, detail: null, notice: 'Demo mode: generated sample data, not real telemetry.', state: 'demo' }
  }
  const query = new URLSearchParams({ limit: '100' })
  if (params.eventType) query.set('event_type', params.eventType)
  if (params.pathPrefix) query.set('path_prefix', params.pathPrefix)
  if (params.minAbsDelta) query.set('min_abs_delta', params.minAbsDelta)
  try {
    const res = await fetchWithTimeout(`/api/file-entropy?${query.toString()}`)
    if (!res.ok) return fileEntropyFailure(`File entropy API returned HTTP ${res.status}.`)

    let body: unknown
    try {
      body = await res.json()
    } catch {
      return fileEntropyFailure('File entropy API returned invalid JSON.')
    }
    if (!isObjectRecord(body) || typeof body.available !== 'boolean' || !Array.isArray(body.items)) {
      return fileEntropyFailure('File entropy API returned an invalid response.')
    }

    const records = body.items.map(normalizeFileEntropyRecord)
    const validItems = records.filter((item): item is FileEntropyRecord => item !== null)
    const malformedCount = records.length - validItems.length
    const seenIds = new Set<string>()
    const items = validItems.filter(item => {
      if (seenIds.has(item.id)) return false
      seenIds.add(item.id)
      return true
    })
    const duplicateCount = validItems.length - items.length
    const serverNotice = nullableString(body.notice)
    const notice = [
      serverNotice,
      malformedCount ? `Ignored ${malformedCount} malformed file event${malformedCount === 1 ? '' : 's'} in the API response.` : null,
      duplicateCount ? `Ignored ${duplicateCount} duplicate file event${duplicateCount === 1 ? '' : 's'} in the API response.` : null,
    ].filter((item): item is string => item !== null).join(' ')
    return {
      available: body.available,
      items: body.available ? items : [],
      detail: nullableString(body.detail),
      notice: notice || null,
      state: nullableString(body.state),
    }
  } catch (error) {
    console.error('Failed to load file entropy history', error)
    return fileEntropyFailure('File entropy API could not be reached.')
  }
}

export async function getNetworkOverview(): Promise<{ available: boolean; body: Record<string, unknown> | null; detail: string | null }> {
  if (isDemoMode()) return { available: true, body: demoNetworkOverview(), detail: null }
  try {
    const res = await fetchWithTimeout('/api/network/overview?limit=200')
    if (!res.ok) {
      return { available: false, body: null, detail: `Network monitoring API returned HTTP ${res.status}.` }
    }
    const body = await res.json()
    const available = body?.available !== false
    const detail = typeof body?.detail === 'string' ? body.detail : null
    return { available, body, detail: available ? detail : (detail ?? 'Network monitoring data is unavailable.') }
  } catch (error) {
    console.error('Failed to load network overview', error)
    return { available: false, body: null, detail: 'Network monitoring API could not be reached.' }
  }
}

export type PacketCaptureStatus = {
  interface: string | null
  status: string
  state: 'starting' | 'running' | 'stopped' | 'unavailable' | 'error'
  readiness: string
  reason: string | null
  packets_received: number
  session_packets_received: number
  parse_errors: number
  capture_errors: number
  started_at: string | null
  packet_rate: number
  payload_capture: false
  capture_enabled: boolean
  retained_packet_count: number
  retention_limit: number
  stream_publish_enabled: boolean
  stream_publish_errors: number
  last_packet_at: string | null
}

export type CapturedPacket = {
  id: string
  timestamp: string
  interface: string
  source_ip: string | null
  destination_ip: string | null
  source_port: number | null
  destination_port: number | null
  protocol: string
  network_protocol: string
  transport_protocol: string | null
  packet_length: number
  tcp_flags: string | null
  packet_summary: string
  dns_query: string | null
  dns_query_type: string | null
  tls_record_version: string | null
  direction: string | null
  pid: number | null
  process_name: string | null
  process_attribution: 'matched' | 'uncertain' | 'unknown'
}

export type PacketFinding = {
  id: string
  timestamp: string
  severity: string
  rule_id: string
  explanation: string
  evidence: string
  source_ip: string | null
  destination_ip: string | null
  destination_port: number | null
  protocol: string
  observed_count: number
  window_seconds: number
  risk_score: number
  recommended_response: string
  response_status: string
  related_packet_ids: string[]
}

export type PacketCaptureInterfaces = {
  available: boolean
  readiness: string
  reason: string | null
  capture_enabled: boolean
  items: string[]
  labels: Record<string, string>
  default_interface: string | null
}

export type CapturedPacketsResponse = {
  available: boolean
  state: string
  last_update: string | null
  total_packets_received: number
  items: CapturedPacket[]
}

async function readPacketApi<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetchWithTimeout(path, init)
  if (!res.ok) {
    let message = `Packet capture API returned HTTP ${res.status}.`
    try {
      const body = await res.json()
      if (typeof body?.detail?.message === 'string') message = body.detail.message
      else if (typeof body?.detail === 'string') message = body.detail
    } catch {
      // The response body is optional; the HTTP status remains useful.
    }
    throw new Error(message)
  }
  return res.json()
}

export async function getPacketCaptureStatus(): Promise<PacketCaptureStatus> {
  return readPacketApi('/api/network/packet-capture/status')
}

export async function getPacketCaptureInterfaces(): Promise<PacketCaptureInterfaces> {
  return readPacketApi('/api/network/packet-capture/interfaces')
}

export async function startPacketCapture(interfaceName: string): Promise<PacketCaptureStatus> {
  return readPacketApi('/api/network/packet-capture/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ interface: interfaceName }),
  })
}

export async function stopPacketCapture(): Promise<PacketCaptureStatus> {
  return readPacketApi('/api/network/packet-capture/stop', { method: 'POST' })
}

export async function getCapturedPackets(limit = 100): Promise<CapturedPacketsResponse> {
  return readPacketApi<CapturedPacketsResponse>(`/api/network/packet-capture/packets?limit=${limit}`)
}

export async function getPacketFindings(limit = 100): Promise<PacketFinding[]> {
  const body = await readPacketApi<{ items: PacketFinding[] }>(`/api/network/packet-capture/findings?limit=${limit}`)
  return Array.isArray(body.items) ? body.items : []
}

export async function getIncidentForensics(id: string): Promise<Record<string, unknown> | null> {
  if (isDemoMode() || id.startsWith('demo-')) {
    const event = demoRiskEvents().find(item => item.id === id)
    if (!event) return null
    const severity = event.risk >= 75 ? 'critical' : event.risk >= 50 ? 'high' : event.risk >= 25 ? 'medium' : 'low'
    return {
      incident_id: event.id,
      host_id: event.host_id,
      risk_score: event.risk,
      severity,
      detected_at: event.timestamp,
      detail_level: 'full',
      risk_scale: 'Risk index 0-100: an evidence score, not a probability. Demo data.',
      severity_reason: event.explanation,
      rules: event.contributing_signals,
      model_scores: { p_rf: event.ml_prediction === 'malicious' ? 0.93 : 0.08, p_xgb: event.ml_prediction === 'malicious' ? 0.89 : 0.11 },
      process: { process_guid: event.process_guid, pids: [], names: [], unavailable: ['Demo mode: process details are sample values.'] },
      files: [], network: [],
      network_assessment: { label: 'Demo', note: 'Generated sample event; no real network capture.' },
      timeline: event.signal_details.map(signal => ({ timestamp: event.timestamp, kind: signal.source, provenance: 'demo', summary: `${signal.signal}: ${signal.evidence}` })),
      correlation_note: 'Demo event generated in the browser.',
    }
  }
  const res = await fetchWithTimeout(`/api/incidents/${id}/forensics`)
  if (res.status === 404) return null
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export async function getModels(): Promise<LiveResponse<any>> {
  try {
    const res = await fetchWithTimeout('/api/models')
    if (!res.ok) return { available: false, items: [] }
    const items = await res.json()
    return { available: Array.isArray(items) && items.length > 0, items }
  } catch (e) {
    return { available: false, items: [] }
  }
}

export type DependencyStatus = { status: string; latency_ms: number; detail: string | null }
export type DependencyHealth = { status: string; database: DependencyStatus; redis: DependencyStatus; hmac: DependencyStatus }

/** Reachability of PostgreSQL / Redis / HMAC secret from GET /health/dependencies. */
export async function getDependencyHealth(): Promise<DependencyHealth | null> {
  if (isDemoMode()) {
    const ok = { status: 'reachable', latency_ms: 1.2, detail: 'demo mode' }
    return { status: 'ok', database: ok, redis: ok, hmac: { status: 'configured', latency_ms: 0, detail: 'demo mode' } }
  }
  try {
    const res = await fetchWithTimeout('/health/dependencies', {}, 6000)
    if (!res.ok) return null
    return await res.json() as DependencyHealth
  } catch {
    return null
  }
}

export type ManagedUser = { username: string; role: 'admin' | 'user'; display_name: string }

async function authJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...init, headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) } })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : `Request failed (HTTP ${res.status})`)
  return body as T
}

export const listUsers = () => authJson<{ items: ManagedUser[] }>('/api/auth/users')
export const createUser = (user: { username: string; password: string; role: 'admin' | 'user'; display_name: string }) =>
  authJson<ManagedUser>('/api/auth/users', { method: 'POST', body: JSON.stringify(user) })
export const deleteUser = (username: string) => authJson<{ deleted: string }>(`/api/auth/users/${encodeURIComponent(username)}`, { method: 'DELETE' })
export const changePassword = (username: string, password: string) =>
  authJson<{ updated: boolean }>(`/api/auth/users/${encodeURIComponent(username)}/password`, { method: 'POST', body: JSON.stringify({ password }) })

export type SystemStatus = {
  mode: 'standalone' | 'distributed'
  database: string
  auth_required: boolean
  detector: { running: boolean; watch_folder: string; interval_seconds: number; last_cycle: string | null; files_tracked: number; findings_recorded: number; last_error: string | null } | null
  prevention: { dry_run: boolean; automatic_enforcement: boolean; authorization_required: boolean }
}
export async function getSystemStatus(): Promise<SystemStatus | null> {
  if (isDemoMode()) return null
  try {
    const res = await fetch('/api/system/status')
    return res.ok ? await res.json() as SystemStatus : null
  } catch {
    return null
  }
}
