import React, { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useAlerts, type OperatorAlert } from '../alerts/AlertContext'
import { ALERT_STYLE } from '../components/AlertToasts'
import ChartCard, { ChartEmpty } from '../components/charts/ChartCard'
import { axisProps, CHART, SEVERITY_COLOR, tooltipProps } from '../components/charts/theme'
import Icon from '../components/Icon'
import PageHeader from '../components/PageHeader'
import StatusCard from '../components/StatusCard'
import { useRole } from '../lib/role'
import { usePreferences } from '../lib/preferences'
import { getFileChecks, type FileCheck } from '../lib/live'
import PageGuide from '../components/PageGuide'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
const HOUR = 3_600_000

export function buildAlertTimeline(alerts: OperatorAlert[], now = Date.now(), hours = 12) {
  // Whole hours on the clock of this PC (India is 5½ hours ahead of UTC, so rounding UTC would be half an hour off).
  const end = new Date(now).setMinutes(0, 0, 0)
  const buckets = Array.from({ length: hours }, (_, index) => {
    const start = end - (hours - 1 - index) * HOUR
    return { start, label: `${String(new Date(start).getHours()).padStart(2, '0')}:00`, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  })
  for (const alert of alerts) {
    const ts = Date.parse(alert.createdAt)
    if (!Number.isFinite(ts) || ts < buckets[0].start || ts >= end + HOUR) continue
    buckets[Math.floor((ts - buckets[0].start) / HOUR)][alert.severity] += 1
  }
  return buckets
}

export function formatDuration(ms: number): string {
  const minutes = Math.round(ms / 60_000)
  if (minutes < 1) return 'under 1 min'
  if (minutes < 60) return `${minutes} min`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return minutes % 60 ? `${hours} h ${minutes % 60} min` : `${hours} h`
  const days = Math.floor(hours / 24)
  return hours % 24 ? `${days} d ${hours % 24} h` : `${days} d`
}

/** "5 min ago", for showing how fresh the newest alert is. */
export function formatAgo(iso: string, now = Date.now()): string {
  const ms = now - Date.parse(iso)
  return ms < 60_000 ? 'just now' : `${formatDuration(ms)} ago`
}

/** Older stored alerts list signals by their internal names; file names keep their underscores. */
export function readableMessage(message: string): string {
  const at = message.indexOf('Signals: ')
  return at < 0 ? message : message.slice(0, at) + message.slice(at).replace(/_/g, ' ')
}

/** Mean time between an alert and its acknowledgement, for alerts raised in the last 7 days. */
export function meanAcknowledgeMs(alerts: OperatorAlert[], now = Date.now()): number | null {
  const times = alerts
    .filter(alert => alert.acknowledged && alert.acknowledgedAt && now - Date.parse(alert.createdAt) < 7 * 24 * HOUR)
    .map(alert => Math.max(0, Date.parse(alert.acknowledgedAt!) - Date.parse(alert.createdAt)))
    .filter(Number.isFinite)
  return times.length ? times.reduce((sum, value) => sum + value, 0) / times.length : null
}

const LOW_PREFIX = 'low-'
const LOW_LIMIT = 30

/**
 * Low-risk notes: files checked in the last 24 hours that had a small warning sign (risk 1 to 24), newest check per file.
 * They come from the saved file checks and are only listed: no sound, no pop-up, not in the red number, and not in the
 * alert history, so they can never push a serious alert out of it.
 */
export function lowRiskNotes(checks: FileCheck[], now = Date.now()): OperatorAlert[] {
  const seen = new Set<string>()
  const notes: OperatorAlert[] = []
  for (const check of [...checks].sort((a, b) => b.at - a.at)) {
    const file = check.path ?? check.name
    if (check.risk < 1 || check.risk >= 25 || now - check.at * 1000 >= 24 * HOUR || seen.has(file)) continue
    seen.add(file)
    notes.push({
      id: `${LOW_PREFIX}${check.id}`,
      kind: 'risk',
      severity: 'low',
      title: 'Low-risk file noted',
      message: `${check.name}: risk ${check.risk}/100 (${check.indicators.slice(0, 2).join(', ').toLowerCase() || check.verdict}).`,
      createdAt: new Date(check.at * 1000).toISOString(),
      risk: check.risk,
      hostId: 'this computer',
      acknowledged: false,
    })
    if (notes.length >= LOW_LIMIT) break
  }
  return notes
}

function csvEscape(value: unknown): string {
  const text = value == null ? '' : String(value)
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

function exportCsv(alerts: OperatorAlert[]) {
  const header = ['created_at', 'severity', 'kind', 'title', 'message', 'risk', 'host', 'risk_event_id', 'acknowledged', 'acknowledged_at', 'demo']
  const rows = alerts.map(a => [a.createdAt, a.severity, a.kind, a.title, a.message, a.risk, a.hostId, a.riskEventId, a.acknowledged, a.acknowledgedAt, a.demo === true])
  const csv = [header, ...rows].map(row => row.map(csvEscape).join(',')).join('\n')
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }))
  const link = document.createElement('a')
  link.href = url
  link.download = `rdp-alerts-${new Date().toISOString().slice(0, 19).replace(/:/g, '')}.csv`
  link.click()
  URL.revokeObjectURL(url)
}

export default function Alerts() {
  const role = useRole()
  const { alerts, unreadCount, acknowledge, acknowledgeAll, clearHistory, raiseTestAlert, lastCheck, apiOnline } = useAlerts()
  const { alertThreshold } = usePreferences()
  const [severity, setSeverity] = useState<string>('all')
  const [state, setState] = useState<'all' | 'open' | 'acknowledged'>('all')
  const [query, setQuery] = useState('')

  const [low, setLow] = useState<OperatorAlert[]>([])

  useEffect(() => {
    let mounted = true
    const load = () => getFileChecks(200, 'safe').then(result => { if (mounted) setLow(lowRiskNotes(result.items)) }).catch(() => undefined)
    void load()
    const timer = window.setInterval(load, 5000)
    return () => { mounted = false; window.clearInterval(timer) }
  }, [])

  const listed = useMemo(() => [...alerts, ...low].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)), [alerts, low])
  const filtered = useMemo(() => listed.filter(alert =>
    (severity === 'all' || alert.severity === severity)
    && (state === 'all' || (!alert.id.startsWith(LOW_PREFIX) && (state === 'open' ? !alert.acknowledged : alert.acknowledged)))
    && (!query || `${alert.title} ${alert.message} ${alert.hostId ?? ''}`.toLowerCase().includes(query.toLowerCase()))
  ), [listed, severity, state, query])

  const timeline = useMemo(() => buildAlertTimeline(listed), [listed, lastCheck])
  const last24h = listed.filter(alert => Date.now() - Date.parse(alert.createdAt) < 24 * HOUR)
  const criticalOpen = alerts.filter(alert => alert.severity === 'critical' && !alert.acknowledged).length
  const meanAck = meanAcknowledgeMs(alerts)

  return (
    <div>
      <PageHeader
        title="Alert Center"
        subtitle={<>Operator alerts raised for new findings with risk ≥ {alertThreshold} and for API connectivity changes. Risk 1 to 24 is listed as LOW, for information. {lastCheck ? `Last check ${new Date(lastCheck).toLocaleTimeString()}.` : ''}</>}
        actions={<>
          {role === 'admin' ? <button className="btn" onClick={raiseTestAlert}><Icon name="bell" /> Send test alert</button> : null}
          <button className="btn" onClick={() => exportCsv(filtered)} disabled={filtered.length === 0}><Icon name="download" /> Export CSV</button>
          <button className="btn btn-primary" onClick={acknowledgeAll} disabled={unreadCount === 0}><Icon name="check" /> Acknowledge all</button>
        </>}
      />
      <PageGuide page="alerts" />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatusCard title="Open alerts" accent={unreadCount ? SEVERITY_COLOR.high : undefined}>{unreadCount}</StatusCard>
        <StatusCard title="Open critical" accent={criticalOpen ? SEVERITY_COLOR.critical : undefined}>{criticalOpen}</StatusCard>
        <StatusCard title="Alerts · last 24h">{last24h.length}</StatusCard>
        <StatusCard title="Mean time to acknowledge" hint="Alerts from the last 7 days">{meanAck == null ? '—' : formatDuration(meanAck)}</StatusCard>
      </div>

      <div className="mt-4">
        <ChartCard title="Alert volume" subtitle="Alerts raised per hour by severity · last 12 hours">
          {timeline.some(bucket => SEVERITIES.some(sev => bucket[sev] > 0)) ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timeline} margin={{ top: 8, right: 12, bottom: 0, left: -18 }} barCategoryGap="25%">
                  <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
                  <XAxis dataKey="label" {...axisProps} />
                  <YAxis allowDecimals={false} {...axisProps} />
                  <Tooltip {...tooltipProps} cursor={{ fill: 'rgb(255 255 255 / 0.04)' }} />
                  <Legend formatter={(value) => <span style={{ color: CHART.text }}>{value}</span>} verticalAlign="top" align="right" height={24} iconType="square" wrapperStyle={{ fontSize: 12 }} />
                  {[...SEVERITIES].reverse().map((sev, index) => (
                    <Bar key={sev} dataKey={sev} name={sev.toUpperCase()} stackId="a" fill={SEVERITY_COLOR[sev]} stroke={CHART.surface} strokeWidth={1}
                      radius={index === SEVERITIES.length - 1 ? [4, 4, 0, 0] : 0} />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <ChartEmpty>No alerts in the last 12 hours.{alerts.length ? ` The latest one was on ${new Date(alerts[0].createdAt).toLocaleString()}.` : ''}</ChartEmpty>}
        </ChartCard>
      </div>

      <section className="card mt-4 p-4">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mb-3 text-xs text-gray-400" data-testid="alerts-live">
          <span className={`inline-flex items-center gap-1.5 font-semibold ${apiOnline === false ? 'text-red-300' : 'text-emerald-300'}`}>
            <span className={`w-2 h-2 rounded-full ${apiOnline === false ? 'bg-red-400' : 'bg-emerald-400 animate-pulse'}`} />
            {apiOnline === false ? 'Not connected' : 'Live'}
          </span>
          <span>{lastCheck ? `Last checked ${new Date(lastCheck).toLocaleTimeString()}` : 'Checking…'}</span>
          <span>{listed.length ? `Newest alert ${formatAgo(listed[0].createdAt)}` : 'No alerts yet'}</span>
          <span>New alerts appear here by themselves.</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 mb-3">
          <select className="input" value={severity} onChange={event => setSeverity(event.target.value)} aria-label="Severity filter">
            <option value="all">All severities</option>
            {SEVERITIES.map(sev => <option key={sev} value={sev}>{sev.toUpperCase()}</option>)}
          </select>
          <select className="input" value={state} onChange={event => setState(event.target.value as typeof state)} aria-label="Status filter">
            <option value="all">All statuses</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
          </select>
          <input className="input flex-1 min-w-[12rem]" placeholder="Search title, host or message" value={query} onChange={event => setQuery(event.target.value)} />
          {role === 'admin' ? <button className="btn btn-danger" onClick={() => { if (window.confirm('Clear the alert history in this browser?')) clearHistory() }} disabled={alerts.length === 0}>Clear history</button> : null}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-gray-400 text-left">
              <tr><th className="py-2 pr-3">Raised</th><th className="py-2 pr-3">Severity</th><th className="py-2 pr-3">Alert</th><th className="py-2 pr-3">Host</th><th className="py-2 pr-3">Risk</th><th className="py-2 pr-3">Status</th><th className="py-2"></th></tr>
            </thead>
            <tbody>
              {filtered.map(alert => {
                const style = ALERT_STYLE[alert.severity] ?? ALERT_STYLE.info
                return (
                  <tr key={alert.id} className="border-t border-gray-800 align-top">
                    <td className="py-2.5 pr-3 whitespace-nowrap text-gray-300">
                      <div>{new Date(alert.createdAt).toLocaleTimeString()}</div>
                      <div className="text-xs text-gray-500">{new Date(alert.createdAt).toLocaleDateString()}</div>
                    </td>
                    <td className="py-2.5 pr-3"><span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${style.chip}`}>{alert.severity.toUpperCase()}</span></td>
                    <td className="py-2.5 pr-3 max-w-xl">
                      <div className="font-medium text-gray-100">{alert.title}{alert.demo ? <span className="ml-2 text-[10px] text-amber-300">DEMO</span> : null}</div>
                      <div className="text-xs text-gray-400 mt-0.5 [overflow-wrap:anywhere]">{readableMessage(alert.message)}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-gray-300">{alert.hostId ?? '—'}</td>
                    <td className="py-2.5 pr-3 tabular-nums">{alert.risk ?? '—'}</td>
                    <td className="py-2.5 pr-3">{alert.id.startsWith(LOW_PREFIX) ? <span className="text-gray-400 text-xs">No action needed</span> : alert.acknowledged ? <span className="text-emerald-300 text-xs">Acknowledged</span> : <span className="text-amber-300 text-xs font-semibold">Open</span>}</td>
                    <td className="py-2.5 whitespace-nowrap text-xs">
                      <div className="flex flex-col items-start gap-1">
                      {!alert.acknowledged && !alert.id.startsWith(LOW_PREFIX) ? <button className="text-sky-300 hover:underline" onClick={() => acknowledge(alert.id)}>Acknowledge</button> : null}
                      {alert.riskEventId && !alert.demo ? <Link className="text-sky-300 hover:underline" to={`/detection/${alert.riskEventId}`}>Investigate</Link> : null}
                      </div>
                    </td>
                  </tr>
                )
              })}
              {filtered.length === 0 ? (
                <tr><td colSpan={7} className="py-10 text-center text-gray-400">
                  {listed.length === 0 ? 'No alerts yet. Alerts appear when a new finding reaches your threshold, or use "Send test alert".' : 'No alerts match these filters.'}
                </td></tr>
              ) : null}
            </tbody>
          </table>
        </div>
        <p className="text-xs text-gray-500 mt-3">Alerts are notifications only. They never start a response action; response policy is governed by <code>config/prevention.yaml</code>. Alert history is kept in this browser.</p>
      </section>
    </div>
  )
}
