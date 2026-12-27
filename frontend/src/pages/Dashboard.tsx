import React, { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import StatusCard from '../components/StatusCard'
import {
  getDependencyHealth,
  getHealth,
  getPacketCaptureStatus,
  getRiskEvents,
  getFileEvents,
  getHostEvents,
  getNetworkEvents,
  getResponseEvents,
  DependencyHealth,
  HealthPayload,
  PacketCaptureStatus,
} from '../api'
import type { ResponseEvent, RiskEvent, Severity } from '../types'
import Badge from '../components/Badge'
import PageHeader from '../components/PageHeader'
import ChartCard from '../components/charts/ChartCard'
import { DailySeverityChart, HorizontalBars, RiskTimelineChart, SeverityDonut, SignalFrequencyChart } from '../components/charts/DashboardCharts'
import { SERIES, SEVERITY_COLOR } from '../components/charts/theme'
import { buildDailySeverity, buildHourlyRisk, buildSignalFrequency } from '../lib/metrics'
import { usePreferences } from '../lib/preferences'
import PageGuide from '../components/PageGuide'
import { ActionsCell, AllClear, formatTimestamp, isRecent, RiskCell, shortAction, shortProcess, SignalsCell, TimeCell } from '../components/TableBits'
import { getLiveStatus } from '../lib/live'
import { downloadReport, getActivity, type Activity } from '../lib/extras'

const POLL_INTERVAL = 15000
const CACHE_KEY = 'rdp-dashboard-cache-v1'
const CACHE_MAX_AGE_MS = 24 * 60 * 60 * 1000

type DashboardCache = {
  savedAt?: number
  risks?: RiskEvent[]
  activity?: Activity
  responses?: ResponseEvent[]
  files?: Awaited<ReturnType<typeof getFileEvents>>['items']
  hosts?: Awaited<ReturnType<typeof getHostEvents>>['items']
  network?: Awaited<ReturnType<typeof getNetworkEvents>>['items']
  health?: HealthPayload
}

function readDashboardCache(): DashboardCache | null {
  try {
    const raw = localStorage.getItem(CACHE_KEY)
    if (!raw) return null
    const data = JSON.parse(raw) as DashboardCache
    return data.savedAt && Date.now() - data.savedAt < CACHE_MAX_AGE_MS ? data : null
  } catch {
    return null
  }
}

function writeDashboardCache(data: DashboardCache) {
  try { localStorage.setItem(CACHE_KEY, JSON.stringify(data)) } catch { /* storage full or blocked: skip */ }
}

/** Grey placeholder shown while the first data is on its way. */
function Skeleton({ className = 'h-56' }: { className?: string }) {
  return <div className={`animate-pulse rounded-lg bg-gray-700/40 ${className}`} data-testid="skeleton" aria-label="Loading" />
}
const DAY_MS = 24 * 60 * 60 * 1000
const DASHBOARD_EVENT_LIMIT = 200

function severityFor(risk: number): Severity {
  return risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low'
}

type ActivityDay = { key: string; label: string; count: number }
type SeverityCount = { severity: Severity; count: number }
type ResponseCount = { status: string; count: number }

export function buildActivityDays(events: RiskEvent[], now = new Date()): ActivityDay[] {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
  const days = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(today - (6 - index) * DAY_MS)
    return {
      key: date.toISOString().slice(0, 10),
      label: date.toLocaleDateString('en', { weekday: 'short', timeZone: 'UTC' }),
      count: 0,
    }
  })
  const byDay = new Map(days.map(day => [day.key, day]))
  for (const event of events) {
    const timestamp = Date.parse(event.timestamp)
    if (!Number.isFinite(timestamp)) continue
    const day = byDay.get(new Date(timestamp).toISOString().slice(0, 10))
    if (day) day.count += 1
  }
  return days
}

export function buildSeverityCounts(events: RiskEvent[], now = new Date()): SeverityCount[] {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
  const counts: Record<'critical' | 'high' | 'medium' | 'low', number> = {
    critical: 0, high: 0, medium: 0, low: 0,
  }
  for (const event of events) {
    const timestamp = Date.parse(event.timestamp)
    if (!Number.isFinite(timestamp) || timestamp < today - 6 * DAY_MS || timestamp >= today + DAY_MS) continue
    const severity = severityFor(event.risk)
    if (severity !== 'info') counts[severity] += 1
  }
  return (['critical', 'high', 'medium', 'low'] as const).map(severity => ({
    severity,
    count: counts[severity],
  }))
}

export function buildResponseCounts(events: ResponseEvent[]): ResponseCount[] {
  const counts: Record<string, number> = {
    Proposed: 0,
    'Dry-run': 0,
    'Pending approval': 0,
    Succeeded: 0,
    Failed: 0,
    Blocked: 0,
  }
  for (const event of events) {
    const execution = event.execution_status.toLowerCase()
    const policy = event.policy_result.toLowerCase()
    const safeguard = event.safeguard_result.toLowerCase()
    let status = 'Proposed'
    if (execution.includes('dry-run')) status = 'Dry-run'
    else if (execution.includes('pending') || policy.includes('pending approval') || policy.includes('approval required')) status = 'Pending approval'
    else if (execution.includes('fail')) status = 'Failed'
    else if (policy.includes('refus') || safeguard.includes('block') || safeguard.includes('refus')) status = 'Blocked'
    else if (execution.includes('success') || /^executed\b/.test(execution)) status = 'Succeeded'
    counts[status] += 1
  }
  return Object.entries(counts).map(([status, count]) => ({ status, count }))
}

/** What Live Protection really did with the files it flagged, in the order of the Live Protection page. */
export function buildProtectionCounts(counts: Record<string, number>): ResponseCount[] {
  const rows: Array<[string, string[]]> = [
    ['Quarantined', ['quarantined']],
    ['Held for review', ['held', 'would_quarantine']],
    ['Monitoring', ['monitoring', 'logged']],
    ['Released (safe)', ['released']],
    ['Removed', ['deleted']],
  ]
  return rows.map(([status, states]) => ({ status, count: states.reduce((sum, state) => sum + (counts[state] ?? 0), 0) }))
}

const PLANE_LABELS: Record<string, string> = {
  filesystem: 'Filesystem',
  host: 'Host / Process',
  network: 'Network',
  ml: 'ML',
  correlation: 'Correlation',
}

function planeLabel(source: string): string {
  return PLANE_LABELS[source] ?? source
}

type MonitoringState = 'observed' | 'no-data' | 'unknown'

function monitoringDot(state: MonitoringState): string {
  if (state === 'observed') return 'bg-green-500'
  return state === 'no-data' ? 'bg-amber-400' : 'bg-gray-500'
}

export default function Dashboard(){
  const [health, setHealth] = useState<HealthPayload | null>(null)
  const [healthError, setHealthError] = useState<string | null>(null)
  const [deps, setDeps] = useState<DependencyHealth | null>(null)
  const [riskItems, setRiskItems] = useState<RiskEvent[]>([])
  const [riskAvailable, setRiskAvailable] = useState(false)
  const [activity, setActivity] = useState<Activity | null>(null)
  const [reportError, setReportError] = useState<string | null>(null)
  const [responseItems, setResponseItems] = useState<ResponseEvent[]>([])
  const [protection, setProtection] = useState<Record<string, number> | null>(null)
  const [responseAvailable, setResponseAvailable] = useState(false)
  const [packetCaptureStatus, setPacketCaptureStatus] = useState<PacketCaptureStatus | null>(null)
  const [fileItems, setFileItems] = useState<Awaited<ReturnType<typeof getFileEvents>>['items']>([])
  const [hostItems, setHostItems] = useState<Awaited<ReturnType<typeof getHostEvents>>['items']>([])
  const [networkItems, setNetworkItems] = useState<Awaited<ReturnType<typeof getNetworkEvents>>['items']>([])
  const [fileCount, setFileCount] = useState<number | null>(null)
  const [hostCount, setHostCount] = useState<number | null>(null)
  const [networkCount, setNetworkCount] = useState<number | null>(null)
  const [lastUpdated, setLastUpdated] = useState<string | null>(null)
  const { alertThreshold, demoMode } = usePreferences()

  const [loading, setLoading] = useState(true)
  const [fromCache, setFromCache] = useState(false)

  useEffect(()=>{
    let mounted = true
    let requestInFlight = false
    // Paint the last dashboard straight away (saved in this browser), then refresh it live.
    const cached = demoMode ? null : readDashboardCache()
    if (cached) {
      if (cached.risks) { setRiskAvailable(true); setRiskItems(cached.risks) }
      if (cached.activity) setActivity(cached.activity)
      if (cached.responses) { setResponseAvailable(true); setResponseItems(cached.responses) }
      if (cached.files) { setFileCount(cached.files.length); setFileItems(cached.files) }
      if (cached.hosts) { setHostCount(cached.hosts.length); setHostItems(cached.hosts) }
      if (cached.network) { setNetworkCount(cached.network.length); setNetworkItems(cached.network) }
      if (cached.health) setHealth(cached.health)
      if (cached.savedAt) setLastUpdated(new Date(cached.savedAt).toLocaleTimeString())
      setFromCache(true)
      setLoading(false)
    }
    const snapshot: DashboardCache = { ...(cached ?? {}) }
    const save = () => { if (!demoMode) writeDashboardCache({ ...snapshot, savedAt: Date.now() }) }

    const load = async () => {
      if (!mounted || requestInFlight) return
      requestInFlight = true
      // Every source is requested at the same time and shown as soon as it answers,
      // so one slow source never holds up the rest of the page.
      const tasks: Promise<unknown>[] = [
        getRiskEvents().then(risks => {
          if (!mounted || !risks.available) return
          setRiskAvailable(true); setRiskItems(risks.items); snapshot.risks = risks.items
          setLoading(false); setFromCache(false)
          setLastUpdated(new Date().toLocaleTimeString())
        }),
        getActivity().then(a => { if (mounted && a) { setActivity(a); snapshot.activity = a } }),
        getResponseEvents().then(responses => {
          if (mounted && responses.available) { setResponseAvailable(true); setResponseItems(responses.items); snapshot.responses = responses.items }
        }),
        getLiveStatus().then(status => { if (mounted) setProtection(status.protection.counts) }).catch(() => undefined),
        getFileEvents().then(files => {
          if (mounted && files.available) { setFileCount(files.items.length); setFileItems(files.items); snapshot.files = files.items }
        }),
        getHostEvents().then(hosts => {
          if (mounted && hosts.available) { setHostCount(hosts.items.length); setHostItems(hosts.items); snapshot.hosts = hosts.items }
        }),
        getNetworkEvents().then(network => {
          if (mounted && network.available) { setNetworkCount(network.items.length); setNetworkItems(network.items); snapshot.network = network.items }
        }),
        getPacketCaptureStatus().then(capture => { if (mounted) setPacketCaptureStatus(capture) }).catch(() => { if (mounted) setPacketCaptureStatus(null) }),
        getHealth().then(h => { if (mounted) { setHealth(h); setHealthError(null); snapshot.health = h } })
          .catch(error => { if (mounted) setHealthError(String(error)) }),
        getDependencyHealth().then(d => { if (mounted) setDeps(d) }).catch(() => undefined),
      ]
      try {
        const results = await Promise.allSettled(tasks)
        if (mounted) {
          setLoading(false)
          if (results.some(r => r.status === 'fulfilled') && snapshot.health) {
            setFromCache(false)
            setLastUpdated(new Date().toLocaleTimeString())
          }
          save()
        }
      } finally {
        requestInFlight = false
      }
    }
    void load()
    const interval = window.setInterval(load, POLL_INTERVAL)
    return ()=>{ mounted = false; window.clearInterval(interval) }
  },[demoMode])

  const latest = riskItems[0] ?? null
  const hourlyRisk = useMemo(() => buildHourlyRisk(riskItems), [riskItems])
  const dailySeverity = useMemo(() => buildDailySeverity(riskItems), [riskItems])
  const hourlyActivity = useMemo(() => hourlyRisk.map(bucket => {
    const start = Math.floor(Date.parse(bucket.key) / 1000)
    return activity?.hours.find(h => Math.abs(h.start - start) < 1800)?.files ?? 0
  }), [hourlyRisk, activity])
  const dailyActivity = useMemo(() => dailySeverity.map(day => activity?.days.find(d => d.day === day.key)?.files ?? 0), [dailySeverity, activity])
  const signalFrequency = useMemo(() => buildSignalFrequency(riskItems), [riskItems])
  const severityCounts = useMemo(() => buildSeverityCounts(riskItems), [riskItems])
  const responseCounts = useMemo(() => protection ? buildProtectionCounts(protection) : buildResponseCounts(responseItems), [protection, responseItems])
  const sourceCounts = [
    { label: 'Filesystem', count: fileItems.length },
    { label: 'Host / process', count: hostItems.length },
    { label: 'Network', count: networkItems.length },
  ]
  // "Current" status looks at the last hour only; older events are history, not an active threat.
  const recentRisk = useMemo(() => riskItems.filter(event => isRecent(event.timestamp, 60)), [riskItems])
  const highestRisk = recentRisk.length > 0 ? Math.max(...recentRisk.map(event => event.risk)) : riskItems.length > 0 ? 0 : null
  const currentSeverity: Severity | null = highestRisk != null ? severityFor(highestRisk) : null
  const highCriticalCount = useMemo(
    () => riskItems.filter(event => severityFor(event.risk) === 'critical' || severityFor(event.risk) === 'high').length,
    [riskItems],
  )

  const bannerEvent = useMemo(()=>{
    const recent = riskItems.filter(event => isRecent(event.timestamp))
    if (recent.length === 0) return null
    let top = recent[0]
    for (const item of recent) { if (item.risk > top.risk) top = item }
    return top.risk >= 50 ? top : null
  }, [riskItems])

  const bannerSeverity = bannerEvent ? severityFor(bannerEvent.risk) : null
  const bannerPlanes = bannerEvent
    ? Array.from(new Set(bannerEvent.signal_details.map(signal => signal.source)))
    : []
  const bannerTitle = bannerEvent && bannerPlanes.includes('filesystem') && bannerPlanes.length > 1
    ? 'Possible ransomware behavior'
    : bannerEvent && bannerPlanes.includes('filesystem')
      ? 'Suspicious file activity'
      : 'Elevated multi-signal risk'

  const fileState: MonitoringState = fileCount == null ? 'unknown' : fileCount > 0 ? 'observed' : 'no-data'
  const hostState: MonitoringState = hostCount == null ? 'unknown' : hostCount > 0 ? 'observed' : 'no-data'
  const networkState: MonitoringState = networkCount == null ? 'unknown' : networkCount > 0 ? 'observed' : 'no-data'

  return (
    <div>
      <PageHeader
        title="Security Overview"
        subtitle="Real-time ransomware risk across the filesystem, host and network planes."
        actions={
          <div className="text-xs text-gray-400 flex items-center gap-3">
            <span>Source: <span className={demoMode ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>{demoMode ? 'DEMO DATA' : riskAvailable ? 'LIVE DATA' : 'No records yet'}</span></span>
            {lastUpdated ? <span>{fromCache ? `Saved view from ${lastUpdated} · refreshing…` : `Updated ${lastUpdated}`}</span> : loading ? <span>Loading live data…</span> : null}
            <button className="btn" onClick={() => {
              setReportError(null)
              downloadReport('summary').catch(exc => setReportError(exc instanceof Error ? exc.message : 'Report failed'))
            }}>Security report (PDF)</button>
            <Link className="btn btn-primary" to="/scanner">Test a file</Link>
            <Link className="btn" to="/negotiation">Practice negotiation</Link>
          </div>
        }
      />
      <PageGuide page="dashboard" />
      {reportError ? <div role="alert" className="mb-4 text-sm text-rose-300">{reportError}</div> : null}

      {/* HIGH/CRITICAL live alert banner */}
      {bannerEvent && bannerSeverity ? (
        <div className={`${bannerSeverity === 'critical' ? 'bg-red-900/60 border-red-600' : 'bg-amber-900/50 border-amber-600'} border p-4 rounded mb-4`}>
          <div className="font-semibold text-red-50 text-lg">
            {bannerSeverity.toUpperCase()} ALERT — Risk {bannerEvent.risk} — {bannerTitle} (evidence-based risk score, not a probability)
          </div>
          <div className="text-sm text-red-100 mt-1">
            <span title={bannerEvent.timestamp ?? undefined}>{formatTimestamp(bannerEvent.timestamp).date} {formatTimestamp(bannerEvent.timestamp).time}</span> | Host: {bannerEvent.host_id}
            {bannerEvent.process_guid ? <> | Process: <span title={bannerEvent.process_guid}>{shortProcess(bannerEvent.process_guid)}</span></> : null}
          </div>
          <div className="text-sm text-red-100 mt-1">
            Signals ({bannerEvent.contributing_signals.length}): {bannerEvent.contributing_signals.join(', ') || 'stored risk event'}
          </div>
          {bannerPlanes.length > 0 ? (
            <div className="text-sm text-red-100 mt-1">Planes: {bannerPlanes.map(planeLabel).join(' + ')}</div>
          ) : null}
          <div className="text-sm text-red-100 mt-1">
            Recommended: {bannerEvent.recommended_actions.map(shortAction).join(' · ') || 'no action recorded'}
          </div>
        </div>
      ) : riskAvailable ? <AllClear total={riskItems.length} /> : null}

      {/* Top-level security status */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <StatusCard title="Highest Risk (last hour)" accent={currentSeverity ? SEVERITY_COLOR[currentSeverity] : undefined}>
          <span className={currentSeverity === 'critical' ? 'text-red-400' : currentSeverity === 'high' ? 'text-amber-400' : 'text-gray-100'}>
            {highestRisk != null ? String(highestRisk) : loading ? <Skeleton className="h-8 w-16 inline-block align-middle" /> : '—'}
          </span>
          {highestRisk != null ? <span className="text-xs text-gray-500 ml-2">of 100 (evidence index)</span> : null}
        </StatusCard>
        <StatusCard title="Severity">
          {currentSeverity
            ? <Badge severity={currentSeverity}>{currentSeverity.toUpperCase()}</Badge>
            : <span className="text-gray-500">no data</span>}
          <div className="text-xs text-gray-500 mt-1">0–24 LOW · 25–49 MEDIUM · 50–74 HIGH · 75–100 CRITICAL</div>
        </StatusCard>
        <StatusCard title="Latest Threat">
          {latest ? (
            <>
              <div>Risk {latest.risk} — {severityFor(latest.risk).toUpperCase()}</div>
              <div className="text-xs text-gray-400 mt-1">{latest.timestamp ? new Date(latest.timestamp).toLocaleString() : 'n/a'} | {latest.host_id}</div>
              <div className="text-xs text-gray-300 mt-1 truncate">{latest.contributing_signals.slice(0, 3).join(', ')}{latest.contributing_signals.length > 3 ? ', …' : ''}</div>
            </>
          ) : <span className="text-gray-500">no events recorded</span>}
        </StatusCard>
      </div>

      <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-4">
        <StatusCard title="Recommended Response">
          {latest ? (
            <div className="text-sm text-gray-200">{latest.recommended_actions.map(shortAction).join(' · ') || 'none recorded'}</div>
          ) : <span className="text-gray-500 text-sm">no data</span>}
        </StatusCard>
        <StatusCard title="Recent Risk Events">
          {riskAvailable ? `${riskItems.length}` : loading ? <Skeleton className="h-8 w-12" /> : <span className="text-gray-500">unavailable</span>}
        </StatusCard>
        <StatusCard title="Recent HIGH / CRITICAL Events">
          {riskAvailable ? `${highCriticalCount}` : loading ? <Skeleton className="h-8 w-12" /> : <span className="text-gray-500">unavailable</span>}
        </StatusCard>
      </div>

      <section className="mt-6 grid grid-cols-1 xl:grid-cols-3 gap-4" aria-label="Security activity charts">
        <ChartCard className="xl:col-span-2" title="Risk timeline" subtitle="Highest and average risk per hour, grey bars = files checked · last 24 hours"
          footnote={<>Dashed lines mark the CRITICAL band (75) and your alert threshold ({alertThreshold}). Change the threshold in Settings.</>}>
          {riskAvailable ? <RiskTimelineChart data={hourlyRisk} threshold={alertThreshold} activity={hourlyActivity} /> : loading ? <Skeleton /> : <div className="chart-empty">Finding history is unavailable or has no records yet.</div>}
        </ChartCard>
        <ChartCard title="Severity distribution" subtitle="Risk score bands · last 7 UTC days"
          footnote="0–24 LOW · 25–49 MEDIUM · 50–74 HIGH · 75–100 CRITICAL">
          {riskAvailable ? <SeverityDonut counts={severityCounts.filter((item): item is { severity: 'critical' | 'high' | 'medium' | 'low'; count: number } => item.severity !== 'info')} /> : loading ? <Skeleton /> : <div className="chart-empty">No records yet.</div>}
        </ChartCard>
        <ChartCard className="xl:col-span-2" title="Findings per day" subtitle="Findings stacked by severity, line = files checked · last 7 days"
          footnote={`Counts use the newest ${DASHBOARD_EVENT_LIMIT} findings returned by the API.`}>
          {riskAvailable ? <DailySeverityChart data={dailySeverity} activity={dailyActivity} /> : loading ? <Skeleton /> : <div className="chart-empty">Finding history is unavailable or has no records yet.</div>}
        </ChartCard>
        <ChartCard title="Top detection signals" subtitle="How often each rule contributed to a finding">
          {riskAvailable ? <SignalFrequencyChart data={signalFrequency} /> : loading ? <Skeleton /> : <div className="chart-empty">No records yet.</div>}
        </ChartCard>
        <ChartCard title="Telemetry source breakdown" subtitle="Recent records returned by each monitoring API"
          footnote="These are sample sizes, not total system activity counts.">
          <HorizontalBars data={sourceCounts} colors={[SERIES[0], SERIES[1], SERIES[2]]} emptyText="No filesystem, host, or network telemetry is available." />
        </ChartCard>
        <ChartCard className="xl:col-span-2" title="Response status" subtitle={protection ? 'What Live Protection did with the files it flagged' : 'Latest persisted response decisions'}
          footnote={protection ? 'Counts the entries in Live Protection; a file flagged twice has two entries. Monitoring includes files that were only logged.' : 'A dry-run is not a successful host action.'}>
          {protection || responseAvailable ? (
            <HorizontalBars
              data={responseCounts.map(({ status, count }) => ({ label: status, count }))}
              colors={responseCounts.map(({ status }) => status === 'Succeeded' || status === 'Released (safe)' ? '#0aac23'
                : status === 'Failed' || status === 'Blocked' || status === 'Quarantined' ? SEVERITY_COLOR.critical
                  : status === 'Pending approval' || status === 'Held for review' ? SEVERITY_COLOR.medium
                    : status === 'Dry-run' || status === 'Monitoring' ? SERIES[0] : '#6b7280')}
              emptyText="No response decisions are recorded."
            />
          ) : loading ? <Skeleton /> : <div className="chart-empty">Response history is unavailable or has no records yet.</div>}
        </ChartCard>
      </section>

      {/* Monitoring health */}
      <div className="mt-6 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-gray-800 p-4 rounded">
          <div className="flex items-center gap-2">
            <span className={`inline-block w-2.5 h-2.5 rounded-full ${monitoringDot(fileState)}`} />
            <div className="text-sm text-gray-400">Filesystem telemetry</div>
          </div>
          <div className="mt-2 text-lg font-semibold">{fileCount == null ? 'UNKNOWN' : fileCount > 0 ? 'DATA OBSERVED' : 'NO RECENT DATA'}</div>
          <div className="text-sm text-gray-300 mt-1">{fileCount != null ? `${fileCount} recent file events returned by the API` : 'Telemetry endpoint unavailable; sensor state unknown.'}</div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="flex items-center gap-2">
            <span className={`inline-block w-2.5 h-2.5 rounded-full ${monitoringDot(hostState)}`} />
            <div className="text-sm text-gray-400">Host / process telemetry</div>
          </div>
          <div className="mt-2 text-lg font-semibold">{hostCount == null ? 'UNKNOWN' : hostCount > 0 ? 'DATA OBSERVED' : 'NO RECENT DATA'}</div>
          <div className="text-sm text-gray-300 mt-1">{hostCount != null ? `${hostCount} recent host samples returned by the API` : 'Telemetry endpoint unavailable; sensor state unknown.'}</div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="flex items-center gap-2">
            <span className={`inline-block w-2.5 h-2.5 rounded-full ${monitoringDot(networkState)}`} />
            <div className="text-sm text-gray-400">Network connection telemetry</div>
          </div>
          <div className="mt-2 text-lg font-semibold">{networkCount == null ? 'UNKNOWN' : networkCount > 0 ? 'DATA OBSERVED' : 'NO RECENT DATA'}</div>
          <div className="text-sm text-gray-300 mt-1">{networkCount != null ? `${networkCount} recent connection samples returned by the API` : 'Telemetry endpoint unavailable; sensor state unknown.'}</div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="text-sm text-gray-400">Packet capture</div>
          <div className="mt-2 text-lg font-semibold">{packetCaptureStatus?.status ?? 'UNKNOWN'}</div>
          <div className="text-sm text-gray-300 mt-1">
            {packetCaptureStatus
              ? `${packetCaptureStatus.session_packets_received} packets received this session · payload capture disabled`
              : 'Capture status API unavailable.'}
          </div>
          {packetCaptureStatus?.reason ? <div className="text-xs text-gray-500 mt-1">{packetCaptureStatus.reason}</div> : null}
        </div>
      </div>

      {/* Backend health (compact) */}
      <div className="mt-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-gray-800 p-4 rounded">
          <div className="text-sm text-gray-400">Backend API reachability</div>
          <div className="mt-2 text-sm text-gray-200">
            {healthError
              ? <span className="text-red-400">Unable to reach API: {healthError}</span>
              : health
                ? <>Reachable — {health.service ?? 'API'}{health.prevention_dry_run ? ' (prevention dry-run)' : ''}</>
                : 'Unknown'}
          </div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="text-sm text-gray-400">Schema</div>
          <div className="mt-2 text-sm text-gray-200">{health?.schema_version ?? '—'} / expected {health?.expected_schema_version ?? '—'}</div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="text-sm text-gray-400">Config Loaded</div>
          <div className="mt-2 text-sm text-gray-200">{health?.config_files_loaded?.length ?? 0} config file(s){health?.config_dir ? <> from {health.config_dir}</> : null}</div>
        </div>
        <div className="bg-gray-800 p-4 rounded">
          <div className="text-sm text-gray-400">Dependencies</div>
          {deps ? (
            <div className="mt-2 text-sm space-y-0.5">
              <div>Database: <span className={['reachable', 'not_required'].includes(deps.database.status) ? 'text-emerald-300' : 'text-red-300'}>{deps.database.status.replace('_', ' ')}</span></div>
              <div>Redis: <span className={['reachable', 'not_required'].includes(deps.redis.status) ? 'text-emerald-300' : 'text-red-300'}>{deps.redis.status.replace('_', ' ')}</span></div>
              <div className="text-xs text-gray-500">Detection worker liveness is not reported by the API.</div>
            </div>
          ) : <div className="mt-2 text-sm text-gray-200">UNKNOWN<div className="text-xs text-gray-500 mt-1">Dependency check unavailable.</div></div>}
        </div>
      </div>

      {/* Latest threats */}
      <div className="mt-6 bg-gray-800 p-4 rounded">
        <div className="flex items-center justify-between">
          <div className="text-sm text-gray-400">Latest Threats (newest high and critical events)</div>
          <div className="text-sm text-gray-400">Source: <span className="text-yellow-300">{demoMode ? 'DEMO' : riskAvailable ? 'LIVE' : 'No records yet'}</span></div>
        </div>
        {riskItems.length > 0 ? (
          <table className="w-full table-fixed text-sm mt-3">
            <colgroup><col className="w-[15%]" /><col className="w-[12%]" /><col className="w-[13%]" /><col className="w-[23%]" /><col /><col className="w-[12%]" /></colgroup>
            <thead className="text-gray-400 text-left">
              <tr><th className="pb-2 pr-3">Time</th><th className="pb-2 pr-3">Risk</th><th className="pb-2 pr-3">Severity</th><th className="pb-2 pr-3">Main signals</th><th className="pb-2 pr-3">Recommended action</th><th className="pb-2"></th></tr>
            </thead>
            <tbody>
              {riskItems.filter(event => event.risk >= 50).slice(0, 8).map(event => {
                const sev = severityFor(event.risk)
                return (
                  <tr key={event.id} className="border-t border-gray-700 align-top">
                    <td className="py-2.5 pr-3"><TimeCell ts={event.timestamp} /></td>
                    <td className="py-2.5 pr-3"><RiskCell risk={event.risk} /></td>
                    <td className="py-2.5 pr-3"><Badge severity={sev}>{sev.toUpperCase()}</Badge></td>
                    <td className="py-2.5 pr-3"><SignalsCell signals={event.contributing_signals} /></td>
                    <td className="py-2.5 pr-3"><ActionsCell actions={event.recommended_actions} /></td>
                    <td className="py-2.5 text-right"><Link className="text-yellow-300 hover:underline" to={`/detection/${event.id}`}>Investigate</Link></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        ) : (
          <div className="mt-3 text-sm text-gray-400">
            No persisted risk events yet. Threats appear here automatically as the live detection
            worker persists RiskScores to the database.
          </div>
        )}
      </div>
    </div>
  )
}