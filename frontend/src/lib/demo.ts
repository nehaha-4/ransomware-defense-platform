/**
 * Presentation / demo data.
 *
 * Generated locally in the browser when "Demo mode" is switched on in Settings,
 * so the dashboard, charts and alerts can be shown without PostgreSQL, Redis or
 * the monitoring workers running. Every record carries `demo: true` and the UI
 * shows a DEMO DATA badge. Nothing here is real telemetry.
 *
 * Data is deterministic (seeded) for the history, and a new event "arrives"
 * every DEMO_TICK_MS so live alerting can be demonstrated.
 */
import type { FileEvent, HostEvent, ResponseEvent, RiskEvent, SignalDetail } from '../types'
import type { FileEntropyRecord } from '../api'

export const DEMO_TICK_MS = 40_000
const HOUR = 3_600_000
const HOSTS = ['WS-FINANCE-01', 'WS-HR-07', 'SRV-FILES-02', 'LAB-PC-14']

function rng(seed: number) {
  // Scramble the seed first so neighbouring seeds (tick numbers) give unrelated sequences.
  let h = (seed ^ 0x9e3779b9) >>> 0
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b) >>> 0
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35) >>> 0
  let state = (h ^ (h >>> 16)) >>> 0
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0
    return state / 4294967296
  }
}

type Plane = 'filesystem' | 'host' | 'network' | 'ml'
const SIGNALS: Array<{ signal: string; source: Plane; evidence: string; weight: number }> = [
  { signal: 'high_entropy_file_activity', source: 'filesystem', evidence: 'Mean write entropy 7.91 bits/byte across 46 files', weight: 30 },
  { signal: 'high_file_rename_activity', source: 'filesystem', evidence: '38 renames in 30s window (extension changed to .locked)', weight: 20 },
  { signal: 'high_file_write_activity', source: 'filesystem', evidence: 'Write rate 41 MB/s sustained for 30s', weight: 15 },
  { signal: 'unusual_process_activity', source: 'host', evidence: 'Unsigned process spawned 12 children, 310 open handles', weight: 15 },
  { signal: 'unusual_network_activity', source: 'network', evidence: '27 distinct remote endpoints in 5 min, 3 on uncommon ports', weight: 10 },
  { signal: 'ml_model_agreement', source: 'ml', evidence: 'Random Forest p=0.93, XGBoost p=0.89', weight: 10 },
]
/** Everyday activity: what normal files and programs look like. Scores LOW. */
const BENIGN_SIGNALS: Array<{ signal: string; source: Plane; evidence: string; weight: number }> = [
  { signal: 'routine_document_save', source: 'filesystem', evidence: 'notes.txt saved by notepad.exe, entropy 4.6 bits/byte (normal text)', weight: 5 },
  { signal: 'normal_file_write_rate', source: 'filesystem', evidence: '3 files written in 60 s, all with their original extensions', weight: 4 },
  { signal: 'signed_process_activity', source: 'host', evidence: 'chrome.exe (signed by Google LLC) wrote to Downloads', weight: 3 },
  { signal: 'compressed_file_seen', source: 'filesystem', evidence: 'archive.zip has high entropy, which is normal for ZIP files', weight: 6 },
  { signal: 'known_good_connection', source: 'network', evidence: 'HTTPS to a known update server on port 443', weight: 2 },
]

const ACTIONS: Record<Plane | 'multi', string> = {
  multi: 'Escalate to incident response: correlated multi-plane activity',
  filesystem: 'Review recently modified files and take a snapshot of the watched directory',
  host: 'Inspect the process tree and verify the binary signature',
  network: 'Review outbound connections and confirm destinations',
  ml: 'Review model evidence alongside rule results',
}

function buildRiskEvent(id: string, timestamp: number, rand: () => number, forceHigh = false): RiskEvent {
  const roll = rand()
  // Realistic mix: most activity on a PC is normal. ~62% LOW, ~25% MEDIUM, ~9% HIGH, ~4% CRITICAL.
  const tier = forceHigh ? (rand() < 0.35 ? 3 : 2) : roll < 0.62 ? 0 : roll < 0.87 ? 1 : roll < 0.96 ? 2 : 3
  const signalCount = [1, 2, 3, 5][tier]
  const pool = tier === 0 ? BENIGN_SIGNALS : SIGNALS
  const offset = Math.floor(rand() * pool.length)
  const chosen = Array.from({ length: Math.min(signalCount, pool.length) }, (_, i) => pool[(offset + i) % pool.length])
  const ranges = [[6, 24], [25, 49], [50, 74], [75, 97]][tier]
  const risk = Math.round(ranges[0] + rand() * (ranges[1] - ranges[0]))
  const planes = Array.from(new Set(chosen.map(s => s.source)))
  const details: SignalDetail[] = chosen.map(s => ({ ...s, triggered: true, details: {} }))
  const actions = tier === 0
    ? ['No action needed: normal activity, logged for the record']
    : planes.length >= 2 && tier >= 2 ? [ACTIONS.multi, ...planes.map(p => ACTIONS[p])] : [ACTIONS[planes[0]]]
  return {
    id,
    timestamp: new Date(timestamp).toISOString(),
    host_id: HOSTS[Math.floor(rand() * HOSTS.length)],
    process_guid: tier >= 2 ? `demo-proc-${Math.floor(rand() * 9000 + 1000)}` : null,
    risk,
    confidence: Math.round((0.45 + rand() * 0.5) * 100) / 100,
    contributing_signals: chosen.map(s => s.signal),
    signal_details: details,
    explanation: tier === 0 ? 'Demo event: normal activity. Nothing about it looks like ransomware, so it scores LOW.' : `Demo event: ${planes.length} detection plane(s) triggered (${planes.join(', ')}).`,
    recommended_actions: Array.from(new Set(actions)),
    classification: tier >= 3 ? 'possible_ransomware' : tier === 2 ? 'suspicious' : 'benign_or_unconfirmed',
    status: tier >= 2 ? 'open' : null,
    ml_prediction: tier >= 2 ? 'malicious' : 'benign',
    demo: true,
  }
}

export function demoRiskEvents(now = Date.now()): RiskEvent[] {
  const rand = rng(20261202)
  const anchor = Math.floor(now / HOUR) * HOUR
  const history: RiskEvent[] = []
  for (let i = 0; i < 90; i++) {
    const ts = anchor - Math.floor(rand() * 7 * 24 * HOUR)
    history.push(buildRiskEvent(`demo-h-${i}`, ts, rand))
  }
  // Live events: one per tick for the last ~20 ticks. Most are normal; about one in eight is a real threat.
  const tick = Math.floor(now / DEMO_TICK_MS)
  for (let t = tick - 20; t <= tick; t++) {
    const tickRand = rng(t)
    history.push(buildRiskEvent(`demo-t-${t}`, t * DEMO_TICK_MS + 1000, tickRand, t % 8 === 0))
  }
  return history
    .filter(event => Date.parse(event.timestamp) <= now)
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
    .slice(0, 200)
}

export function demoResponseEvents(now = Date.now()): ResponseEvent[] {
  const rand = rng(77)
  return demoRiskEvents(now).filter(event => event.risk >= 50).slice(0, 20).map((event, index) => {
    const roll = rand()
    const execution = roll < 0.5 ? 'dry-run (no host change)' : roll < 0.7 ? 'pending operator approval' : roll < 0.85 ? 'executed: success' : roll < 0.93 ? 'blocked by safeguard' : 'failed: access denied'
    return {
      id: `demo-r-${index}`,
      timestamp: event.timestamp,
      risk: event.risk,
      action: event.risk >= 75 ? 'quarantine_file' : 'terminate_process',
      recommendation: event.recommended_actions[0] ?? 'log_only',
      policy_result: execution.startsWith('pending') ? 'approval required' : 'allowed',
      safeguard_result: execution.startsWith('blocked') ? 'blocked: protected system path' : 'passed',
      execution_status: execution,
      explanation: 'Demo response decision.',
      contributing_signals: event.contributing_signals,
      signal_details: event.signal_details,
      demo: true,
    }
  })
}

export function demoFileEntropy(now = Date.now()): FileEntropyRecord[] {
  const rand = rng(4242)
  const names = ['report_q3.docx', 'budget.xlsx', 'photo_0912.jpg', 'notes.txt', 'archive.zip', 'thesis_draft.pdf', 'data.csv', 'slides.pptx']
  const out: FileEntropyRecord[] = []
  for (let i = 0; i < 100; i++) {
    const encrypted = i < 18 // a recent burst of high-entropy rewrites
    const ts = encrypted ? now - i * 4000 : now - (18 * 4000) - Math.floor(rand() * 6 * HOUR)
    const name = names[Math.floor(rand() * names.length)]
    const before = name.endsWith('.zip') || name.endsWith('.jpg') ? 7.5 + rand() * 0.4 : 3.5 + rand() * 2
    const after = encrypted ? 7.85 + rand() * 0.14 : Math.min(8, before + (rand() - 0.5) * 0.4)
    const event = encrypted ? (i % 2 ? 'rename' : 'write') : ['create', 'write', 'write', 'rename', 'delete'][Math.floor(rand() * 5)]
    out.push({
      id: `demo-f-${i}`,
      timestamp: new Date(ts).toISOString(),
      event,
      path: `data/watch/${encrypted ? 'projects' : 'shared'}/${encrypted ? name + '.locked' : name}`,
      previous_path: encrypted && event === 'rename' ? `data/watch/projects/${name}` : null,
      extension: encrypted ? '.locked' : name.slice(name.lastIndexOf('.')),
      size_before: Math.floor(20_000 + rand() * 900_000),
      size_after: Math.floor(20_000 + rand() * 900_000),
      entropy_before: Math.round(before * 100) / 100,
      entropy_after: Math.round(after * 100) / 100,
      entropy_delta: Math.round((after - before) * 100) / 100,
      measurement_mode: 'exact',
      measurement_error: null,
      bytes_measured: 65536,
      sample_layout: null,
      content_sha256: null,
      sensor: 'demo',
      host_id: HOSTS[0],
      entropy_scale: 'Shannon entropy, bits per byte (0-8). Demo data.',
      risk_score: null,
    })
  }
  return out.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
}

export function demoFileEvents(now = Date.now()): FileEvent[] {
  return demoFileEntropy(now).map(item => ({
    id: item.id,
    filename: item.path.split('/').pop() ?? item.path,
    path: item.path,
    event: item.event,
    entropy: item.entropy_after ?? 0,
    size: item.size_after ?? 0,
    timestamp: item.timestamp,
    risk: (item.entropy_after ?? 0) > 7.8 ? 'high' : 'low',
    action: 'observed',
    demo: true,
  }))
}

export function demoHostEvents(now = Date.now()): HostEvent[] {
  const rand = rng(99)
  const names = ['explorer.exe', 'chrome.exe', 'python.exe', 'svchost.exe', 'code.exe', 'unknown_updater.exe']
  return Array.from({ length: 64 }, (_, i) => ({
    id: `demo-p-${i}`,
    pid: 1000 + Math.floor(rand() * 9000),
    process_guid: null,
    name: names[Math.floor(rand() * names.length)],
    image_path: null,
    parent_pid: null,
    parent_guid: null,
    cpu_percent: Math.round(rand() * 60 * 10) / 10,
    memory_bytes: Math.floor(rand() * 800_000_000),
    file_handles: Math.floor(rand() * 400),
    create_time: null,
    timestamp: new Date(now - i * 15_000).toISOString(),
    demo: true,
  }))
}

export function demoNetworkEvents(now = Date.now()) {
  const rand = rng(1234)
  const protocols = ['tcp', 'tcp', 'tcp', 'udp']
  return Array.from({ length: 48 }, (_, i) => ({
    id: `demo-n-${i}`,
    timestamp: new Date(now - i * 20_000).toISOString(),
    src_ip: '10.0.0.12',
    dst_ip: `203.0.113.${Math.floor(rand() * 200)}`,
    port: [443, 443, 80, 53, 4444, 8443][Math.floor(rand() * 6)],
    protocol: protocols[Math.floor(rand() * protocols.length)],
    bytes: Math.floor(rand() * 90_000),
    status: 'ESTABLISHED',
    demo: true,
  }))
}

export function demoNetworkOverview(now = Date.now()): Record<string, unknown> {
  const rand = rng(5150)
  const procs = ['chrome.exe', 'svchost.exe', 'unknown_updater.exe', 'python.exe', 'Teams.exe']
  const items = Array.from({ length: 40 }, (_, i) => {
    const suspicious = i % 7 === 0
    return {
      id: `demo-s-${i}`,
      timestamp: new Date(now - i * 9000).toISOString(),
      src_ip: '10.0.0.12',
      src_port: 49152 + Math.floor(rand() * 10000),
      dst_ip: suspicious ? '203.0.113.45' : `142.250.${Math.floor(rand() * 200)}.${Math.floor(rand() * 200)}`,
      dst_port: suspicious ? 4444 : [443, 443, 80, 53][Math.floor(rand() * 4)],
      protocol: rand() < 0.85 ? 'tcp' : 'udp',
      status: 'ESTABLISHED',
      pid: 1000 + Math.floor(rand() * 8000),
      process_name: suspicious ? 'unknown_updater.exe' : procs[Math.floor(rand() * procs.length)],
      bytes_sent: null,
      bytes_recv: null,
      direction_note: 'Demo data',
    }
  })
  const endpoints = new Map<string, number>()
  items.forEach(item => { const key = `${item.dst_ip}:${item.dst_port}`; endpoints.set(key, (endpoints.get(key) ?? 0) + 1) })
  return {
    available: true,
    items,
    detail: null,
    notice: 'Demo mode: generated sample connections, not real telemetry.',
    anomalies: [{
      rule_id: 'uncommon_port_repeated_endpoint',
      summary: 'unknown_updater.exe repeatedly connected to 203.0.113.45:4444',
      evidence: '6 connections in 60 s to a port outside the common-port list',
      confidence_note: 'Demo finding for presentation.',
    }],
    top_endpoints: [...endpoints.entries()].map(([endpoint, count]) => ({ endpoint, count })).sort((a, b) => b.count - a.count).slice(0, 8),
    protocols: { tcp: items.filter(i => i.protocol === 'tcp').length, udp: items.filter(i => i.protocol === 'udp').length },
    collection: { sensor_enabled: true, live_socket_count: items.length },
    last_refresh: new Date(now).toISOString(),
  }
}

export function demoAuditLogs(now = Date.now()) {
  const detections = demoRiskEvents(now).slice(0, 80).map(event => ({
    id: `audit-${event.id}`,
    kind: 'detection',
    event_type: 'risk_scored',
    timestamp: event.timestamp,
    host_id: event.host_id,
    process_guid: event.process_guid,
    risk: event.risk,
    confidence: event.confidence,
    severity: event.risk >= 75 ? 'critical' : event.risk >= 50 ? 'high' : event.risk >= 25 ? 'medium' : 'low',
    contributing_signals: event.contributing_signals,
    recommended_action: event.recommended_actions[0] ?? null,
    executed: false,
    explanation: event.explanation,
    risk_event_id: event.id,
  }))
  const responses = demoResponseEvents(now).slice(0, 12).map(item => ({
    id: `audit-${item.id}`,
    kind: 'response_decision',
    event_type: 'response_decision',
    timestamp: item.timestamp,
    host_id: 'demo',
    risk: item.risk,
    severity: item.risk >= 75 ? 'critical' : 'high',
    contributing_signals: item.contributing_signals,
    action: item.action,
    decision: item.recommendation,
    policy_result: item.policy_result,
    safeguard_result: item.safeguard_result,
    execution_status: item.execution_status,
    executed: item.execution_status.startsWith('executed'),
    dry_run: item.execution_status.startsWith('dry-run'),
    success: item.execution_status.includes('success'),
    explanation: item.explanation,
  }))
  return [...detections, ...responses].sort((a, b) => Date.parse(b.timestamp ?? '') - Date.parse(a.timestamp ?? ''))
}
