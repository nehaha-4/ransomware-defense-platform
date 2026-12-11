import React, {useEffect, useMemo, useState} from 'react'
import { isDemoMode } from '../lib/preferences'
import { Link } from 'react-router-dom'
import { getRiskEvents } from '../api'
import type { RiskEvent, Severity, SignalDetail } from '../types'
import Badge from '../components/Badge'
import PageGuide from '../components/PageGuide'
import LiveFeed from '../components/LiveFeed'
import { AllClear, formatTimestamp, isRecent, shortProcess, shortAction, StatusPill, RiskCell, SignalsCell } from '../components/TableBits'

const FILTERS = ['all', 'critical', 'high', 'medium', 'low'] as const
const POLL_INTERVAL = 2000

type Filter = typeof FILTERS[number]

const CLASS_LABEL: Record<string, string> = {
  benign_or_unconfirmed: 'Benign',
  possible_ransomware: 'Ransomware',
  suspicious: 'Suspicious',
}

function severityFor(risk: number): Severity {
  return risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low'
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


function SignalRow({ signal }: { signal: SignalDetail }) {
  const detailKeys = signal.details ? Object.keys(signal.details) : []
  return (
    <div className="border-l-2 border-gray-600 pl-3 py-1">
      <div className="text-gray-200">
        <span className="font-semibold">{signal.signal}</span>
        <span className="text-gray-500"> — plane: {planeLabel(signal.source)} | weight/points: {signal.weight}</span>
        {signal.triggered === false ? <span className="text-gray-500"> (not triggered)</span> : null}
      </div>
      <div className="text-gray-400 mt-0.5">Evidence: {signal.evidence}</div>
      {detailKeys.length > 0 ? (
        <div className="text-gray-500 mt-0.5">
          Details: {detailKeys.map(key => `${key}=${String(signal.details?.[key])}`).join(', ')}
        </div>
      ) : null}
    </div>
  )
}

export default function ThreatDetection(){
  const [filter, setFilter] = useState<Filter>('all')
  const [live, setLive] = useState(false)
  const [riskItems, setRiskItems] = useState<RiskEvent[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<string | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)

  useEffect(()=>{
    let mounted = true
    let requestInFlight = false
    let hasLiveData = false
    const controller = new AbortController()
    const load = async () => {
      if (!mounted || requestInFlight) return
      requestInFlight = true
      try {
        const risks = await getRiskEvents(controller.signal)
        if (!mounted) return
        setLoadError(risks.error ?? null)
        if (risks.available && risks.items.length > 0) {
          hasLiveData = true
          setLive(true)
          setRiskItems(risks.items)
          setLastUpdated(new Date().toLocaleTimeString())
        } else if (!hasLiveData) {
          setLive(false)
        }
      } catch (error) {
        console.error('Failed to refresh threat detections', error)
        if (mounted) setLoadError(error instanceof Error ? error.message : 'Request failed')
      } finally {
        requestInFlight = false
        if (mounted) setIsLoading(false)
      }
    }
    void load()
    const interval = window.setInterval(load, POLL_INTERVAL)
    return ()=>{
      mounted = false
      controller.abort()
      window.clearInterval(interval)
    }
  },[])

  const list = useMemo(()=>{
    return riskItems.filter(event => filter === 'all' ? true : severityFor(event.risk) === filter)
  }, [riskItems, filter])

  const counts = useMemo(()=>({
    critical: riskItems.filter(e => severityFor(e.risk) === 'critical').length,
    high: riskItems.filter(e => severityFor(e.risk) === 'high').length,
    medium: riskItems.filter(e => severityFor(e.risk) === 'medium').length,
    low: riskItems.filter(e => severityFor(e.risk) === 'low').length,
  }), [riskItems])

  // Highest-risk recent event drives the alert banner.
  const alertEvent = useMemo(()=>{
    const recent = riskItems.filter(event => isRecent(event.timestamp))
    if (recent.length === 0) return null
    let top = recent[0]
    for (const item of recent) { if (item.risk > top.risk) top = item }
    return top.risk >= 50 ? top : null
  }, [riskItems])

  const alertSeverity = alertEvent ? severityFor(alertEvent.risk) : null
  const alertPlanes = alertEvent
    ? Array.from(new Set(alertEvent.signal_details.map(signal => signal.source)))
    : []
  const alertTitle = alertEvent && alertPlanes.includes('filesystem') && alertPlanes.length > 1
    ? 'Possible ransomware behavior'
    : alertEvent && alertPlanes.includes('filesystem')
      ? 'Suspicious file activity'
      : 'Elevated multi-signal risk'

  return (
    <div>
      <div className="flex items-center justify-between">
        <h1 className="page-title mb-4">Threat Detection</h1>
        <div className="text-sm text-gray-400">
          Source: <span className="text-yellow-300">{isDemoMode() ? 'DEMO DATA' : live ? 'LIVE DATA' : isLoading ? 'Loading' : 'No records yet'}</span>
          {lastUpdated ? <span className="ml-3">Last updated: {lastUpdated}</span> : null}
        </div>
      </div>

      <PageGuide page="detection" />
      <LiveFeed />
      <h2 className="text-lg font-semibold text-white mb-3">Risk events (full evidence)</h2>

      {loadError ? (
        <div role="alert" className="bg-red-900/40 border border-red-700 p-4 rounded mb-4 text-sm text-red-100">
          Could not refresh persisted risk events: {loadError}
          {riskItems.length > 0 ? ' Showing the last successfully loaded events.' : null}
        </div>
      ) : null}

      {!live && isLoading ? (
        <div role="status" className="bg-gray-800 p-6 rounded mb-4 text-sm text-gray-300">
          Loading persisted risk events…
        </div>
      ) : null}

      {!live && !isLoading && !loadError ? (
        <div className="bg-gray-800 p-6 rounded mb-4 text-sm text-gray-300">
          No persisted risk events are available yet. This page shows only real RiskScore records
          persisted by the live detection worker. Run a detection (e.g. the controlled high-risk
          fixture) or generate monitored activity to populate threats.
        </div>
      ) : null}

      {alertEvent && alertSeverity ? (
        <div className={`${alertSeverity === 'critical' ? 'bg-red-900/60 border-red-600' : 'bg-amber-900/50 border-amber-600'} border p-4 rounded mb-4`}>
          <div className="font-semibold text-red-50 text-lg">
            {alertSeverity.toUpperCase()} — {alertTitle} (evidence-based risk score, not a probability)
          </div>
          <div className="text-sm text-red-100 mt-1">
            Risk {alertEvent.risk} | Confidence {alertEvent.confidence.toFixed(3)} | <span title={alertEvent.timestamp ?? undefined}>{formatTimestamp(alertEvent.timestamp).date} {formatTimestamp(alertEvent.timestamp).time}</span> | Host: {alertEvent.host_id}
            {alertEvent.process_guid ? <> | Process: <span title={alertEvent.process_guid}>{shortProcess(alertEvent.process_guid)}</span></> : null}
          </div>
          <div className="text-sm text-red-100 mt-1">
            Contributing signals ({alertEvent.contributing_signals.length}): {alertEvent.contributing_signals.map(sig => sig.replace(/_/g, ' ')).join(', ') || 'stored risk event'}
          </div>
          <div className="text-sm text-red-100 mt-1">
            Planes: {alertPlanes.map(planeLabel).join(' + ')}
          </div>
          <div className="text-sm text-red-100 mt-1">
            Recommended response: {alertEvent.recommended_actions.map(shortAction).join(' · ') || 'no action recorded'}
          </div>
        </div>
      ) : live ? <AllClear total={riskItems.length} /> : null}

      <div className="bg-gray-800 p-4 rounded mb-4">
        <div className="flex items-center gap-3 flex-wrap">
          {FILTERS.map(f => (
            <button key={f} onClick={()=>setFilter(f)} className={`px-3 py-1 rounded text-sm ${filter===f ? 'bg-gray-700 text-white' : 'bg-gray-850 text-gray-300 hover:bg-gray-700'}`}>
              {f.toUpperCase()}
              {f !== 'all' ? <span className="ml-2 text-xs opacity-75">{counts[f]}</span> : null}
            </button>
          ))}
          <div className="ml-auto text-xs text-gray-500">{list.length} of {riskItems.length} events</div>
        </div>
      </div>

      <div className="bg-gray-800 p-4 rounded">
        <div className="overflow-x-auto">
        <table className="w-full min-w-[880px] table-fixed text-sm">
          <colgroup>
            <col className="w-[92px]" />
            <col className="w-[106px]" />
            <col className="w-[116px]" />
            <col className="w-[88px]" />
            <col className="w-[104px]" />
            <col />
            <col className="w-[19%]" />
            <col className="w-[104px]" />
          </colgroup>
          <thead className="text-gray-400 text-left text-xs uppercase tracking-wider">
            <tr className="border-b border-gray-700">
              <th className="pb-2 pr-3 font-semibold">Severity</th>
              <th className="pb-2 pr-3 font-semibold">Detected</th>
              <th className="pb-2 pr-3 font-semibold">Host / Process</th>
              <th className="pb-2 pr-3 font-semibold">Risk</th>
              <th className="pb-2 pr-3 font-semibold">Classification</th>
              <th className="pb-2 pr-3 font-semibold">Signals</th>
              <th className="pb-2 pr-3 font-semibold">Recommended Response</th>
              <th className="pb-2 font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {list.map(event => {
              const planes = Array.from(new Set(event.signal_details.map(signal => signal.source)))
              const sev = severityFor(event.risk)
              const isExpanded = expandedId === event.id
              const when = formatTimestamp(event.timestamp)
              const classification = CLASS_LABEL[event.classification ?? ''] ?? (event.classification ?? event.ml_prediction ?? 'rule-based').replace(/_/g, ' ')
              const signals = event.contributing_signals
              const actions = event.recommended_actions
              return (
                <React.Fragment key={event.id}>
                  <tr
                    className={`align-top border-t border-gray-700/70 cursor-pointer transition-colors ${isExpanded ? 'bg-gray-700/40' : 'hover:bg-gray-700/25'}`}
                    onClick={()=>setExpandedId(isExpanded ? null : event.id)}
                    title="Click for the full 'Why?' breakdown"
                  >
                    <td className="py-3 pr-3"><Badge severity={sev}>{sev.toUpperCase()}</Badge></td>
                    <td className="py-3 pr-3" title={event.timestamp || undefined}>
                      <div className="text-gray-200 tabular-nums">{when.time}</div>
                      <div className="text-xs text-gray-500">{when.date}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="text-gray-200 truncate" title={event.host_id}>{event.host_id}</div>
                      <div className="text-xs text-gray-500 font-mono truncate" title={event.process_guid ?? undefined}>{shortProcess(event.process_guid)}</div>
                    </td>
                    <td className="py-3 pr-3"><RiskCell risk={event.risk} confidence={event.confidence} /></td>
                    <td className="py-3 pr-3 text-gray-200 truncate first-letter:uppercase" title={event.classification ?? classification}>{classification}</td>
                    <td className="py-3 pr-3"><SignalsCell signals={signals} sub={planes.length > 0 ? planes.map(planeLabel).join(' + ') : undefined} /></td>
                    <td className="py-3 pr-3 text-gray-200" title={actions.join('\n')}>
                      <div className="line-clamp-2 break-words">{actions.length > 0 ? shortAction(actions[0]) : 'none recorded'}</div>
                      {actions.length > 1 ? <div className="text-xs text-gray-500 mt-0.5">+{actions.length - 1} more action{actions.length > 2 ? 's' : ''} · see Why?</div> : null}
                    </td>
                    <td className="py-3"><StatusPill status={event.status ?? 'observed'} /></td>
                  </tr>
                  {isExpanded ? (
                    <tr className="border-t border-gray-700 bg-gray-900/60">
                      <td colSpan={8} className="py-4 px-4">
                        <div className="space-y-2 text-xs break-words">
                          <div className="font-semibold text-gray-200 text-sm">Why? — what caused this risk</div>
                          <div><span className="text-gray-400">Event ID:</span> <span className="text-gray-300 font-mono">{event.id}</span></div>
                          <div>
                            <span className="text-gray-400">Detected:</span> <span className="text-gray-300">{event.timestamp || 'n/a'}</span>
                            <span className="text-gray-400 ml-3">Host:</span> <span className="text-gray-300">{event.host_id}</span>
                            <span className="text-gray-400 ml-3">Process:</span> <span className="text-gray-300 font-mono">{event.process_guid ?? 'n/a'}</span>
                          </div>
                          <Link className="text-yellow-300" to={`/detection/${event.id}`} onClick={(click) => click.stopPropagation()}>Open file, process, and network evidence</Link>
                          <div>
                            <span className="text-gray-400">Total risk:</span> <span className="text-gray-300">{event.risk} of 100 — an uncalibrated evidence index, not a probability</span>
                            <span className="text-gray-300"> | Confidence: {event.confidence.toFixed(3)} (signal agreement/observability)</span>
                          </div>
                          <div><span className="text-gray-400">Severity band:</span> <span className="text-gray-300">{sev.toUpperCase()} (0–24 LOW, 25–49 MEDIUM, 50–74 HIGH, 75–100 CRITICAL)</span></div>
                          <div><span className="text-gray-400">Signal planes:</span> <span className="text-gray-300">{planes.length > 0 ? planes.map(planeLabel).join(' + ') : 'not recorded'}</span></div>
                          <div><span className="text-gray-400">Contributing signals:</span> <span className="text-gray-300">{signals.join(', ') || 'none recorded'}</span></div>
                          <div className="pt-1 space-y-2">
                            {event.signal_details.length > 0 ? event.signal_details.map((signal, index) => (
                              <SignalRow key={`${event.id}-${signal.signal}-${index}`} signal={signal} />
                            )) : <div className="text-gray-500">No per-signal details were stored for this event.</div>}
                          </div>
                          {event.explanation ? <div className="pt-1"><span className="text-gray-400">Explanation:</span> <span className="text-gray-300">{event.explanation}</span></div> : null}
                          <div>
                            <span className="text-gray-400">Recommended actions:</span>
                            {actions.length > 0 ? (
                              <ol className="list-decimal ml-5 mt-1 space-y-0.5 text-gray-300">
                                {actions.map((action, index) => <li key={index}>{action}</li>)}
                              </ol>
                            ) : <span className="text-gray-300"> none recorded</span>}
                          </div>
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </React.Fragment>
              )
            })}
            {list.length === 0 ? (
              <tr><td colSpan={8} className="py-6 text-center text-gray-400">{live ? 'No events match this severity filter.' : 'No threat events available.'}</td></tr>
            ) : null}
          </tbody>
        </table>
        </div>
      </div>

      <div className="mt-4 text-xs text-gray-500">
        Events come from the persisted <code>risk_events</code> table (same source as Risk Analysis,
        Response & Prevention, and Audit Logs). Click any row for the full "Why?" breakdown:
        signal name, source plane, weight, evidence, detail values, and explanation.
      </div>
    </div>
  )
}