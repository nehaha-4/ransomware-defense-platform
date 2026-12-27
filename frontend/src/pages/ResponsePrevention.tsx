import React, {useEffect, useState} from 'react'
import { isDemoMode } from '../lib/preferences'
import { formatTimestamp, isRecent, TimeCell } from '../components/TableBits'
import { useSearchParams } from 'react-router-dom'
import { DEMO_AUDIT } from '../data/demo'
import { containThreatCase, getResponseEvents, getThreatCase, getThreatCases } from '../api'
import type { ResponseEvent, Severity, ThreatResponseCase } from '../types'
import Badge from '../components/Badge'
import ThreatResponseCenter from '../components/ThreatResponseCenter'
import PageGuide from '../components/PageGuide'
import { downloadReport } from '../lib/extras'

type Containment = NonNullable<ThreatResponseCase['containment']>
const CONTAIN_RISK = 50

const HEADINGS: Record<string, { title: string; text: string; style: string }> = {
  contained: { title: 'Threat Contained', text: 'Every containment step finished. The threatening files are locked in the quarantine vault and the program writing them is no longer running.', style: 'border-emerald-600 bg-emerald-950/50 text-emerald-100' },
  partially_contained: { title: 'Threat Partially Contained', text: 'The main steps finished, but at least one step needs your attention. See the reason next to it below.', style: 'border-amber-600 bg-amber-950/50 text-amber-100' },
  simulated: { title: 'Containment Simulated', text: 'Protection is in Simulate mode, so the steps were checked and recorded but no file was moved and no program was stopped. Switch to Automatic or Manual review in Live Protection to act for real.', style: 'border-violet-600 bg-violet-950/50 text-violet-100' },
  containment_in_progress: { title: 'Containment In Progress', text: 'The steps are running.', style: 'border-sky-600 bg-sky-950/50 text-sky-100' },
  failed: { title: 'Containment Could Not Complete', text: 'No step could be carried out. The reasons are listed below; usually the file was already removed or the program needs administrator rights to stop.', style: 'border-red-700 bg-red-950/50 text-red-100' },
}
const STEP_LABEL: Record<string, string> = {
  stop_process: 'Stop the program writing the files',
  process_termination: 'Stop the program writing the files',
  quarantine_files: 'Move the affected files to quarantine',
  restore_clean_copies: 'Restore clean copies from the backup',
  file_recovery_copy: 'Keep a recovery copy of the files',
  network_block: 'Block the attacker\'s network address',
}
const STEP_STATUS: Record<string, { label: string; style: string }> = {
  succeeded: { label: 'Done', style: 'bg-emerald-500/20 text-emerald-200' },
  recorded: { label: 'Recorded', style: 'bg-emerald-500/20 text-emerald-200' },
  not_needed: { label: 'Not needed', style: 'bg-slate-500/20 text-slate-200' },
  simulated: { label: 'Simulated', style: 'bg-violet-500/20 text-violet-200' },
  skipped: { label: 'Skipped', style: 'bg-slate-500/20 text-slate-200' },
  refused: { label: 'Refused for safety', style: 'bg-orange-500/20 text-orange-200' },
  failed: { label: 'Failed', style: 'bg-red-500/20 text-red-200' },
  partial: { label: 'Partly done', style: 'bg-amber-500/20 text-amber-200' },
}

function ContainmentResult({ result }: { result: Containment }) {
  const head = HEADINGS[result.status] ?? HEADINGS.failed
  return (
    <div role={result.status === 'containment_in_progress' ? 'status' : 'alert'} className={`mt-3 rounded border p-3 ${head.style}`} data-testid="containment-result">
      <div className="font-semibold text-base flex items-center gap-2">{result.status === 'contained' ? '✓ ' : ''}{head.title}</div>
      <p className="text-sm mt-1 opacity-90">{head.text}</p>
      <ul className="mt-3 space-y-2">
        {result.actions?.map(step => {
          const chip = STEP_STATUS[step.status] ?? { label: step.status, style: 'bg-slate-500/20 text-slate-200' }
          return (
            <li key={step.action} className="rounded bg-black/20 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`px-2 py-0.5 rounded text-xs font-semibold ${chip.style}`}>{chip.label}</span>
                <span className="font-medium text-sm">{STEP_LABEL[step.action] ?? step.action.replace(/_/g, ' ')}</span>
              </div>
              <div className="text-xs mt-1 opacity-90">{step.detail}</div>
              {step.verification ? <div className="text-[11px] mt-0.5 opacity-70">Check: {step.verification}</div> : null}
            </li>
          )
        })}
      </ul>
      {result.process_attribution ? <div className="text-xs mt-2 opacity-80">Program: {result.process_attribution}</div> : null}
      {result.file_activity_verification?.detail ? <div className="text-xs mt-1 opacity-80">File activity: {result.file_activity_verification.detail}</div> : null}
      {result.requested_by ? <div className="text-[11px] mt-1 opacity-60">Requested by {result.requested_by}{result.completed_at ? ` · ${new Date(result.completed_at).toLocaleString()}` : ''}</div> : null}
    </div>
  )
}

export default function ResponsePrevention({
  operatorToken,
  onOperatorTokenChange,
  sessionAuthorized = false,
}: {
  operatorToken: string
  onOperatorTokenChange: (value: string) => void
  sessionAuthorized?: boolean
}){
  const [params] = useSearchParams()
  const requestedCase = params.get('case')
  const [live, setLive] = useState(false)
  const [items, setItems] = useState<ResponseEvent[] | null>(null)
  const [lastUpdated, setLastUpdated] = useState<string | null>(null)
  const [responseCase, setResponseCase] = useState<ThreatResponseCase | null>(null)
  const [containmentLoading, setContainmentLoading] = useState(false)
  const [containmentError, setContainmentError] = useState<string | null>(null)
  const [reportError, setReportError] = useState<string | null>(null)

  useEffect(()=>{
    let mounted = true
    let requestInFlight = false
    let hasLiveData = false
    const load = async () => {
      if (!mounted || requestInFlight) return
      requestInFlight = true
      try {
        const res = await getResponseEvents()
        if (!mounted) return
        if (res.available && res.items.length > 0){
          hasLiveData = true
          setLive(true)
          setItems(res.items)
          setLastUpdated(new Date().toLocaleTimeString())
        } else if (!hasLiveData) {
          setLive(false)
        }
      } catch (error) {
        console.error('Failed to refresh response events', error)
      } finally {
        requestInFlight = false
      }
    }
    void load()
    const interval = window.setInterval(load, 2000)
    return ()=>{ mounted = false; window.clearInterval(interval) }
  },[])

  useEffect(() => {
    let mounted = true
    let requestInFlight = false
    const loadCase = async () => {
      if (requestInFlight) return
      requestInFlight = true
      try {
        if (requestedCase) {
          const item = await getThreatCase(requestedCase)
          if (mounted) setResponseCase(item)
          return
        }
        const list = await getThreatCases(false)
        if (mounted) setResponseCase(list.items[0] ?? null)
      } catch (error) {
        console.error('Failed to load threat response case', error)
      } finally {
        requestInFlight = false
      }
    }
    void loadCase()
    const interval = window.setInterval(loadCase, 2000)
    return () => { mounted = false; window.clearInterval(interval) }
  }, [requestedCase])

  const submitContainment = async () => {
    if (!responseCase || responseCase.risk_score < CONTAIN_RISK || !operatorToken || containmentLoading) return
    const confirmed = window.confirm(
      `Request containment for incident ${responseCase.incident_id} (risk ${responseCase.risk_score})?\n\n` +
      'This will:\n• stop the program that was writing the files (system programs are never stopped)\n• move the affected files into the quarantine vault (they can be restored later)\n• record every step in the audit log',
    )
    if (!confirmed) return
    setContainmentLoading(true)
    setContainmentError(null)
    try {
      const updated = await containThreatCase(responseCase.incident_id, operatorToken)
      setResponseCase(updated)
    } catch (error) {
      setContainmentError(error instanceof Error ? error.message : 'Containment request failed.')
      if (requestedCase) {
        try {
          const current = await getThreatCase(requestedCase)
          if (current) setResponseCase(current)
        } catch (refreshError) {
          console.error('Failed to refresh containment result', refreshError)
        }
      }
    } finally {
      setContainmentLoading(false)
    }
  }

  const demoItems: ResponseEvent[] = DEMO_AUDIT.map(a=>({
    id: a.id,
    timestamp: a.timestamp,
    risk: a.severity === 'critical' ? 90 : a.severity === 'high' ? 65 : a.severity === 'medium' ? 35 : 10,
    action: a.event,
    recommendation: a.event,
    policy_result: 'demo policy result',
    safeguard_result: 'demo safeguard result',
    execution_status: a.result === 'success' ? 'execution recorded' : 'not executed',
    explanation: 'Demo data only',
    contributing_signals: [],
    signal_details: [],
    demo: true,
  }))
  const displayItems = items ?? demoItems
  const severityFor = (risk: number): Severity => risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low'
  const highestRiskEvent = displayItems.filter(event => isRecent(event.timestamp)).reduce<ResponseEvent | null>((highest, event) => (
    highest === null || event.risk > highest.risk ? event : highest
  ), null)
  const activeAlert = highestRiskEvent && highestRiskEvent.risk >= 50 ? highestRiskEvent : null
  const recommendedEvent = activeAlert ?? displayItems[0] ?? null

  return (
    <div>
      <div className="flex items-center justify-between">
        <h1 className="page-title mb-4">Response & Prevention</h1>
        <div className="text-sm text-gray-400">Source: <span className="text-yellow-300">{isDemoMode() ? 'DEMO DATA' : live ? 'LIVE DATA' : 'No records yet'}</span>{lastUpdated ? <span className="ml-3">Last updated: {lastUpdated}</span> : null}</div>
      </div>
      <PageGuide page="response" />

      {responseCase ? (
        <div className="mb-4 space-y-4">
          <div className="flex flex-wrap items-center justify-end gap-2">
            {reportError ? <span className="text-xs text-rose-300" role="alert">{reportError}</span> : null}
            <button className="btn" onClick={() => {
              setReportError(null)
              downloadReport('incident', responseCase.incident_id).catch(exc => setReportError(exc instanceof Error ? exc.message : 'Report failed'))
            }}>Download incident report (PDF)</button>
          </div>
          <ThreatResponseCenter item={responseCase} />
          {responseCase.risk_score >= CONTAIN_RISK ? (
            <section className="bg-gray-800 border border-red-700 p-4 rounded" aria-labelledby="containment-heading">
              <h3 id="containment-heading" className="text-lg font-semibold text-red-100">Contain this threat</h3>
              <p className="text-sm text-gray-300 mt-1">
                Incident {responseCase.incident_id} has risk {responseCase.risk_score}. "Stop Suspicious Activity" stops the program that wrote the files,
                moves the affected files into the quarantine vault and records each step. Quarantined files can be restored from Live Protection.
              </p>
              {sessionAuthorized ? (
                <p className="text-sm text-emerald-300 mt-3">Authorized by your administrator sign-in.</p>
              ) : (<>
              <label className="block text-sm text-gray-300 mt-3" htmlFor="operator-token">Operator bearer token</label>
              <input
                id="operator-token"
                type="password"
                autoComplete="off"
                value={operatorToken}
                onChange={(event) => onOperatorTokenChange(event.target.value)}
                className="mt-1 w-full max-w-xl rounded border border-gray-600 bg-gray-900 px-3 py-2 text-gray-100"
              />
              <p className="text-xs text-gray-500 mt-1">Held in application memory only; it is not saved to browser storage.</p>
              </>)}
              {containmentError ? <div role="alert" className="mt-3 text-red-200">{containmentError}</div> : null}
              {responseCase.containment ? <ContainmentResult result={responseCase.containment} /> : null}
              <button
                type="button"
                onClick={() => void submitContainment()}
                disabled={!operatorToken || containmentLoading || Boolean(responseCase.containment)}
                className="mt-3 rounded bg-red-700 px-4 py-2 font-semibold text-white hover:bg-red-600 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {containmentLoading ? 'Containment in progress…' : 'Stop Suspicious Activity'}
              </button>
            </section>
          ) : null}
        </div>
      ) : null}

      {activeAlert ? <div className="bg-red-900/60 border border-red-600 p-4 rounded mb-4"><div className="font-semibold text-red-100">{severityFor(activeAlert.risk).toUpperCase()} ALERT: Elevated risk</div><div className="text-sm text-red-100 mt-1">Risk {activeAlert.risk} | {formatTimestamp(activeAlert.timestamp).date} {formatTimestamp(activeAlert.timestamp).time}</div><div className="text-sm text-red-100 mt-1">Recommended response: {activeAlert.recommendation}</div><div className="text-sm text-red-100 mt-1">{activeAlert.execution_status}</div></div> : null}

      <div className="bg-gray-800 p-4 rounded mb-4">
        <div className="text-sm text-gray-400">Recommended action</div>
        <div className="mt-2 text-gray-200">{recommendedEvent?.recommendation ?? 'No response recommendations recorded.'}</div>
      </div>

      <div className="bg-gray-800 p-4 rounded">
        <div className="text-sm text-gray-400">Recent response decisions ({displayItems.length})</div>
        <div className="mt-2 text-gray-300">
          <table className="w-full text-sm">
            <thead className="text-gray-400 text-left"><tr><th className="pr-3">Time</th><th className="pr-3">Risk</th><th className="pr-3">Recommendation</th><th className="pr-3">Policy</th><th className="pr-3">Safeguards</th><th className="pr-3">Execution</th><th className="pr-3">Explanation</th><th className="pr-3">Signals</th></tr></thead>
            <tbody>
              {displayItems.map(event=> (<tr key={event.id} className="border-t border-gray-700"><td className="py-2 pr-3"><TimeCell ts={event.timestamp} /></td><td className="py-2 pr-3"><Badge severity={severityFor(event.risk)}>{event.risk}</Badge></td><td className="py-2 pr-3 text-gray-200">{event.recommendation}</td><td className="py-2 pr-3 text-gray-300">{event.policy_result}</td><td className="py-2 pr-3 text-gray-300">{event.safeguard_result}</td><td className="py-2 pr-3 text-gray-300">{event.execution_status}</td><td className="py-2 pr-3 text-gray-300">{event.explanation}</td><td className="py-2 pr-3 text-gray-300"><details><summary className="cursor-pointer text-yellow-300">Why?</summary><div className="mt-2 min-w-64 space-y-1">{event.contributing_signals.length > 0 ? <div>{event.contributing_signals.join(', ')}</div> : null}{event.signal_details.length > 0 ? event.signal_details.map(signal=><div key={`${event.id}-${signal.signal}`}><span className="text-gray-200">{signal.signal}</span> <span className="text-gray-500">({signal.source}, weight {signal.weight})</span><div className="text-gray-400">{signal.evidence}</div></div>) : <div className="text-gray-500">No signal details were stored.</div>}</div></details></td></tr>))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
