import React, {useEffect, useMemo, useState} from 'react'
import { isDemoMode } from '../lib/preferences'
import { getAuditLogs } from '../api'
import type { AuditRecord } from '../types'
import Badge from '../components/Badge'
import PageGuide from '../components/PageGuide'
import FileChecksPanel from '../components/FileChecksPanel'
import { TimeCell, shortProcess, shortAction, humanize, StatusPill, RiskCell, SignalsCell } from '../components/TableBits'

const FILTERS = ['all', 'critical', 'high', 'medium', 'low'] as const
const POLL_INTERVAL = 2000

type Filter = typeof FILTERS[number]

function stageBadges(record: AuditRecord): { label: string; tone: string }[] {
  // Truthful pipeline stages derived ONLY from stored state.
  if (record.kind === 'detection') {
    return [
      { label: 'DETECTED', tone: 'bg-blue-700 text-white' },
      record.recommended_action
        ? { label: 'RECOMMENDED', tone: 'bg-purple-700 text-white' }
        : { label: 'NO ACTION RECORDED', tone: 'bg-gray-600 text-white' },
      { label: 'EXECUTION NOT REQUESTED', tone: 'bg-gray-600 text-gray-200' },
    ]
  }
  const stages = [
    { label: 'DETECTED', tone: 'bg-blue-700 text-white' },
    { label: 'POLICY-EVALUATED', tone: 'bg-purple-700 text-white' },
    { label: 'SAFEGUARD-EVALUATED', tone: 'bg-teal-700 text-white' },
  ]
  if (record.executed && record.success) {
    stages.push({ label: 'EXECUTED', tone: 'bg-green-700 text-white' })
  } else if (record.executed) {
    stages.push({ label: 'EXECUTION FAILED', tone: 'bg-red-700 text-white' })
  } else {
    stages.push({ label: 'NOT EXECUTED', tone: 'bg-gray-600 text-gray-200' })
  }
  return stages
}

function executionTone(record: AuditRecord): string {
  if (record.kind === 'detection') return 'text-gray-400'
  if (record.executed && record.success) return 'text-green-300'
  if (record.executed) return 'text-red-300'
  return 'text-yellow-200'
}

export default function AuditLogs(){
  const [live, setLive] = useState(false)
  const [items, setItems] = useState<AuditRecord[]>([])
  const [lastUpdated, setLastUpdated] = useState<string | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const [expandedId, setExpandedId] = useState<string | null>(null)

  useEffect(()=>{
    let mounted = true
    let requestInFlight = false
    let hasLiveData = false
    const load = async () => {
      if (!mounted || requestInFlight) return
      requestInFlight = true
      try {
        const res = await getAuditLogs()
        if (!mounted) return
        if (res.available && res.items.length > 0){
          hasLiveData = true
          setLive(true)
          setItems(res.items)
          setLastUpdated(new Date().toLocaleTimeString())
        } else if (!hasLiveData) {
          setLive(false)
        }
        // On transient failure or empty response, keep the last valid items.
      } catch (error) {
        console.error('Failed to refresh audit logs', error)
      } finally {
        requestInFlight = false
      }
    }
    void load()
    const interval = window.setInterval(load, POLL_INTERVAL)
    return ()=>{ mounted = false; window.clearInterval(interval) }
  },[])

  const filtered = useMemo(()=>{
    return filter === 'all' ? items : items.filter(item => item.severity === filter)
  }, [items, filter])

  const counts = useMemo(()=>({
    critical: items.filter(i => i.severity === 'critical').length,
    high: items.filter(i => i.severity === 'high').length,
    medium: items.filter(i => i.severity === 'medium').length,
    low: items.filter(i => i.severity === 'low').length,
  }), [items])

  return (
    <div>
      <div className="flex items-center justify-between">
        <h1 className="page-title mb-4">Audit Logs</h1>
        <div className="text-sm text-gray-400">
          Source: <span className="text-yellow-300">{isDemoMode() ? 'DEMO DATA' : live ? 'LIVE DATA' : 'No records yet'}</span>
          {lastUpdated ? <span className="ml-3">Last updated: {lastUpdated}</span> : null}
        </div>
      </div>
      <PageGuide page="audit" />
      <FileChecksPanel />
      <h2 className="text-lg font-semibold text-white mb-3">Detections and response decisions</h2>

      {!live ? (
        <div className="bg-gray-800 p-6 rounded mb-4 text-sm text-gray-300">
          No detections or response decisions recorded yet. Ordinary safe files only appear in "Live file checks" above;
          a file that looks suspicious or like ransomware is also recorded here as a detection, with any action taken.
        </div>
      ) : null}

      <div className="bg-gray-800 p-4 rounded mb-4">
        <div className="flex items-center gap-3 flex-wrap">
          {FILTERS.map(f=> (
            <button key={f} onClick={()=>setFilter(f)} className={`px-3 py-1 rounded text-sm ${filter===f ? 'bg-gray-700 text-white' : 'bg-gray-850 text-gray-300 hover:bg-gray-700'}`}>
              {f.toUpperCase()}
              {f !== 'all' ? <span className="ml-2 text-xs opacity-75">{counts[f]}</span> : null}
            </button>
          ))}
          <div className="ml-auto text-xs text-gray-500">{filtered.length} of {items.length} records</div>
        </div>
      </div>

      <div className="bg-gray-800 p-4 rounded">
        <div className="overflow-x-auto">
        <table className="w-full min-w-[900px] table-fixed text-sm">
          <colgroup>
            <col className="w-[104px]" />
            <col className="w-[156px]" />
            <col className="w-[120px]" />
            <col className="w-[92px]" />
            <col />
            <col className="w-[18%]" />
            <col className="w-[150px]" />
          </colgroup>
          <thead className="text-gray-400 text-left text-xs uppercase tracking-wider">
            <tr className="border-b border-gray-700">
              <th className="pb-2 pr-3 font-semibold">Time</th>
              <th className="pb-2 pr-3 font-semibold">Event</th>
              <th className="pb-2 pr-3 font-semibold">Host / Target</th>
              <th className="pb-2 pr-3 font-semibold">Risk</th>
              <th className="pb-2 pr-3 font-semibold">Signals</th>
              <th className="pb-2 pr-3 font-semibold">Action</th>
              <th className="pb-2 font-semibold">Execution / checks</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map(record => {
              const stages = stageBadges(record)
              const isExpanded = expandedId === record.id
              const action = record.action ?? record.recommended_action ?? null
              const lastStage = record.kind === 'detection' ? stages[1] : stages[stages.length - 1]
              return (
                <React.Fragment key={record.id}>
                  <tr
                    className={`align-top border-t border-gray-700/70 cursor-pointer transition-colors ${isExpanded ? 'bg-gray-700/40' : 'hover:bg-gray-700/25'}`}
                    onClick={()=>setExpandedId(isExpanded ? null : record.id)}
                    title="Click for the full audit detail"
                  >
                    <td className="py-3 pr-3"><TimeCell ts={record.timestamp} /></td>
                    <td className="py-3 pr-3">
                      <div className="text-gray-200 truncate first-letter:uppercase" title={record.event_type}>{humanize(record.event_type)}</div>
                      <div className="mt-1.5 flex items-center gap-1" title={stages.map(stage => stage.label).join(' → ')}>
                        {stages.map(stage => <span key={stage.label} className={`h-1.5 w-4 rounded-full ${stage.tone.split(' ')[0]}`} />)}
                      </div>
                      <div className="mt-1 text-[10px] font-semibold tracking-wide text-gray-500 truncate">{lastStage.label}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="text-gray-200 truncate" title={record.host_id}>{record.host_id}</div>
                      <div className="text-xs text-gray-500 font-mono truncate" title={record.process_guid ?? undefined}>{shortProcess(record.process_guid)}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="mb-1"><Badge severity={record.severity}>{record.severity.toUpperCase()}</Badge></div>
                      <RiskCell risk={record.risk} />
                    </td>
                    <td className="py-3 pr-3"><SignalsCell signals={record.contributing_signals} /></td>
                    <td className="py-3 pr-3 text-gray-200" title={action ?? undefined}>
                      <div className="line-clamp-2 break-words first-letter:uppercase">{action ? humanize(shortAction(action)) : '—'}</div>
                    </td>
                    <td className="py-3 text-xs">
                      <StatusPill status={record.execution_status ?? 'not requested'} />
                      {record.kind === 'detection' ? (
                        <div className="mt-1 text-gray-500">Recommendation only</div>
                      ) : (
                        <>
                          <div className="mt-1 truncate" title={record.policy_result ?? undefined}><span className="text-gray-500">Policy </span><span className="text-gray-300">{record.policy_result ?? '—'}</span></div>
                          <div className="truncate" title={record.safeguard_result ?? undefined}><span className="text-gray-500">Safeguard </span><span className="text-gray-300">{record.safeguard_result ?? '—'}</span></div>
                        </>
                      )}
                    </td>
                  </tr>
                  {isExpanded ? (
                    <tr className="border-t border-gray-700 bg-gray-900/60">
                      <td colSpan={7} className="py-4 px-4">
                        <div className="space-y-2 text-xs break-words">
                          <div className="font-semibold text-gray-200 text-sm">Why? — full audit detail</div>
                          <div><span className="text-gray-400">Record ID:</span> <span className="text-gray-300">{record.id}</span></div>
                          <div className="flex gap-1 flex-wrap">{stageBadges(record).map(stage => <span key={stage.label} className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${stage.tone}`}>{stage.label}</span>)}</div>
                          <div><span className="text-gray-400">Record kind:</span> <span className="text-gray-300">{record.kind === 'detection' ? 'risk detection (risk_events)' : 'response decision (action_audit)'}</span></div>
                          {record.risk_event_id ? <div><span className="text-gray-400">Linked risk event:</span> <span className="text-gray-300">{record.risk_event_id}</span></div> : null}
                          <div><span className="text-gray-400">Timestamp:</span> <span className="text-gray-300">{record.timestamp ?? 'n/a'}</span></div>
                          <div><span className="text-gray-400">Host:</span> <span className="text-gray-300">{record.host_id}</span></div>
                          <div><span className="text-gray-400">Process / Target:</span> <span className="text-gray-300">{record.process_guid ?? 'not recorded'}</span></div>
                          <div><span className="text-gray-400">Risk score:</span> <span className="text-gray-300">{record.risk != null ? `${record.risk} (evidence index, not a probability)` : 'not recorded'}</span>{record.confidence != null ? <span className="text-gray-300"> | Confidence: {record.confidence.toFixed(3)}</span> : null}</div>
                          <div><span className="text-gray-400">Severity band:</span> <span className="text-gray-300">{record.severity.toUpperCase()} (0–24 LOW, 25–49 MEDIUM, 50–74 HIGH, 75–100 CRITICAL)</span></div>
                          <div><span className="text-gray-400">Contributing signals:</span> <span className="text-gray-300">{record.contributing_signals.join(', ') || 'none recorded'}</span></div>
                          {record.kind === 'detection' ? (
                            <>
                              <div><span className="text-gray-400">Recommended action:</span> <span className="text-gray-300">{record.recommended_action ?? 'none recorded'}</span></div>
                              <div><span className="text-gray-400">Pipeline stage:</span> <span className="text-gray-300">detected and recommended only — no policy evaluation was performed and no execution was requested for this record.</span></div>
                            </>
                          ) : (
                            <>
                              <div><span className="text-gray-400">Action:</span> <span className="text-gray-300">{record.action}</span></div>
                              <div><span className="text-gray-400">Decision status:</span> <span className="text-gray-300">{record.decision ?? 'not recorded'}</span></div>
                              <div><span className="text-gray-400">Policy result:</span> <span className="text-gray-300">{record.policy_result ?? 'not recorded'}</span></div>
                              <div><span className="text-gray-400">Safeguard result:</span> <span className="text-gray-300">{record.safeguard_result ?? 'not recorded'}</span></div>
                              <div><span className="text-gray-400">Execution status:</span> <span className="text-gray-300">{record.execution_status}{record.dry_run === true ? ' (dry-run mode; no host changes were made)' : ''}</span></div>
                              <div><span className="text-gray-400">Actually executed:</span> <span className={executionTone(record)}>{record.executed ? (record.success ? 'YES — executor reported success' : 'YES — but executor reported failure') : 'NO — no execution audit claims execution'}</span></div>
                            </>
                          )}
                          {record.explanation ? <div><span className="text-gray-400">Explanation:</span> <span className="text-gray-300">{record.explanation}</span></div> : null}
                          {record.detail ? <div><span className="text-gray-400">Detail / refusal reason:</span> <span className="text-gray-300">{record.detail}</span></div> : null}
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </React.Fragment>
              )
            })}
            {filtered.length === 0 ? (
              <tr><td colSpan={7} className="py-6 text-center text-gray-400">{live ? 'No records match this severity filter.' : 'No audit records available.'}</td></tr>
            ) : null}
          </tbody>
        </table>
        </div>
      </div>

      <div className="mt-4 text-xs text-gray-500">
        Detections come from the platform's database (risk events and response decisions, data\rdp.db). An action is
        shown as EXECUTED only when the executor reported success. Every ordinary file check is in "Live file checks" above.
      </div>
    </div>
  )
}