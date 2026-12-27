import { Link } from 'react-router-dom'
import Badge from './Badge'
import { STATE_LABEL, STATE_STYLE } from '../lib/live'
import type { Severity, ThreatResponseAction, ThreatResponseCase } from '../types'

const STATUS_STYLE: Record<string, string> = {
  pending: 'text-slate-300',
  in_progress: 'text-sky-300',
  simulated: 'text-amber-200',
  succeeded: 'text-emerald-300',
  contained: 'text-emerald-300',
  recorded: 'text-emerald-300',
  not_needed: 'text-slate-300',
  refused: 'text-orange-300',
  partial: 'text-amber-300',
  partially_contained: 'text-amber-300',
  containment_in_progress: 'text-sky-300',
  failed: 'text-red-300',
  skipped: 'text-slate-400',
  manual_review: 'text-orange-300',
}

function severityOf(value: string): Severity {
  if (value === 'critical' || value === 'high' || value === 'medium' || value === 'low') return value
  return 'info'
}

function titleFor(action: string): string {
  if (action === 'containment_request') return 'Operator containment request'
  if (action === 'process_termination') return 'Process termination'
  if (action === 'network_block') return 'Network block'
  if (action === 'file_protection') return 'File protection and recovery'
  if (action === 'live_containment') return 'Stop Suspicious Activity'
  return 'Administrator alert and evidence'
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' ? value as Record<string, unknown> : null
}

function text(value: unknown): string {
  if (value == null || value === '') return 'not recorded'
  return String(value)
}

function ActionBody({ action, onRestore }: { action: ThreatResponseAction, onRestore?: (path: string, replaceExisting: boolean) => void }) {
  const network = asRecord(action.network)
  const file = asRecord(action.file)
  const alert = asRecord(action.alert)
  const results = Array.isArray(file?.results) ? file.results : []
  return (
    <div className="mt-2 space-y-2 text-xs text-gray-300">
      <div>Result: {action.result_summary || 'pending'}</div>
      {action.error_details ? <div className="text-red-300">Error: {action.error_details}</div> : null}
      <div>Verification: {action.verification_status}</div>
      {network ? (
        <div className="grid grid-cols-2 gap-x-3 gap-y-1">
          <div>Remote IP: {text(network.remote_ip)}</div>
          <div>Port / protocol: {text(network.remote_port)} / {text(network.protocol)}</div>
          <div>Host: {text(network.host_id)}</div>
          <div>Interface: {text(network.interface)}</div>
          <div className="col-span-2">Why suspicious: {text(network.suspicious_reason)}</div>
          <div>Rule: {text(network.rule_name)}</div>
          <div>{network.simulated ? 'Simulated' : 'Real firewall request'} · changed: {String(network.firewall_changed === true)}</div>
          <div className="col-span-2">Removal: {text(network.removal)}</div>
        </div>
      ) : null}
      {file ? (
        <div className="space-y-2">
          {results.length === 0 ? <div>No file operation was performed.</div> : null}
          {results.map((item) => {
            const row = asRecord(item)
            if (!row) return null
            const states = Array.isArray(row.states_reached) ? row.states_reached.map(String) : []
            return (
              <div key={text(row.path)} className="border border-gray-700 rounded p-2">
                <div className="text-gray-100 break-all">{text(row.path)}</div>
                <div>Entropy: {text(row.entropy)} · State: {text(row.file_state)}</div>
                <div>Recovery copy: {text(row.recovery_copy)}</div>
                <div>Integrity: {text(row.integrity)} · source {text(row.source_sha256)} · copy {text(row.copy_sha256)}</div>
                <div>Restored: {String(row.restored === true)}</div>
                {states.length > 0 ? <div>States reached: {states.join(', ')}</div> : null}
                {row.error ? <div className="text-red-300">{text(row.error)}</div> : null}
                {onRestore && row.integrity === 'verified' && row.recovery_copy && row.restored !== true ? (
                  <button
                    className="mt-1 border border-slate-500 rounded px-2 py-1"
                    onClick={() => onRestore(text(row.path), false)}
                  >
                    Restore from verified copy
                  </button>
                ) : null}
              </div>
            )
          })}
        </div>
      ) : null}
      {alert ? (
        <div className="grid grid-cols-2 gap-x-3 gap-y-1">
          <div>Created: {String(alert.created === true)}</div>
          <div>Queued: {String(alert.queued === true)}</div>
          <div>Delivered: {String(alert.delivered === true)}</div>
          <div>Acknowledged: {String(alert.acknowledged === true)}</div>
          <div>Channel: {text(alert.channel)}</div>
          <div>Email attempted: {String(alert.email_attempted === true)}</div>
          <div className="col-span-2 break-all">Evidence SHA-256: {text(alert.evidence_sha256)}</div>
        </div>
      ) : null}
    </div>
  )
}

export default function ThreatResponseCenter({
  item,
  onDismiss,
  onAcknowledge,
  onRestore,
}: {
  item: ThreatResponseCase
  onDismiss?: () => void
  onAcknowledge?: () => void
  onRestore?: (path: string, replaceExisting: boolean) => void
}) {
  const manual = item.manual_review_required || item.actions.some((action) => action.status === 'manual_review')
  return (
    <section className="bg-gray-850 border border-slate-600 rounded-lg shadow-xl text-sm text-gray-100 max-h-[80vh] overflow-auto">
      <header className="sticky top-0 bg-slate-900/95 border-b border-slate-700 px-4 py-3 flex items-start justify-between gap-3">
        <div>
          <div className="text-xs tracking-widest text-slate-400">RESPONSE CENTER</div>
          <h2 className="text-lg font-semibold">AUTOMATED THREAT RESPONSE</h2>
        </div>
        <div className="flex items-center gap-2">
          <Badge severity={severityOf(item.severity)}>{item.severity.toUpperCase()}</Badge>
          <span className={`text-xs px-2 py-1 rounded ${item.mode === 'real' ? 'bg-red-900 text-red-100' : 'bg-amber-900 text-amber-100'}`}>{item.mode_label}</span>
          {onDismiss ? <button className="text-xs border border-slate-500 rounded px-2 py-1" onClick={onDismiss}>Dismiss</button> : null}
        </div>
      </header>
      <div className="px-4 py-3 space-y-3">
        {item.risk_score >= 80 ? (
          <div role="alert" className="bg-red-950 border-2 border-red-500 text-red-50 rounded px-4 py-3">
            <div className="font-bold text-lg">HIGH-RISK THREAT — OPERATOR ATTENTION REQUIRED</div>
            <div className="mt-1">Incident {item.incident_id} · risk {item.risk_score} · {item.severity.toUpperCase()}</div>
            <div className="mt-1 text-sm">Evidence: {item.signals.join(', ') || 'No contributing signals recorded.'}</div>
            <Link className="inline-block mt-2 underline font-semibold" to={`/response?case=${encodeURIComponent(item.incident_id)}`}>
              Open Response &amp; Prevention
            </Link>
          </div>
        ) : null}
        {manual ? <div className="bg-orange-950 border border-orange-600 text-orange-100 rounded px-3 py-2 font-semibold">MANUAL REVIEW REQUIRED</div> : null}
        <div className="grid grid-cols-2 gap-2 text-xs">
          <div>Incident: <span className="text-gray-300 break-all">{item.incident_id}</span></div>
          <div>Status: <span className="text-gray-300">{item.incident_status}</span></div>
          <div>Threat: <span className="text-gray-300">{item.threat_classification}</span></div>
          <div>Host: <span className="text-gray-300">{item.host_id}</span></div>
          <div>Risk index: <span className="text-gray-300">{item.risk_score}</span> · confidence {item.confidence}</div>
          <div>Detected: <span className="text-gray-300">{item.detected_at ? new Date(item.detected_at).toLocaleString() : 'not recorded'}</span></div>
          <div className="col-span-2">Signals: <span className="text-gray-300">{item.signals.length > 0 ? item.signals.join(', ') : 'none stored'}</span></div>
          <div>Entropy peak: <span className="text-gray-300">{item.entropy_peak ?? 'not observed'}</span></div>
          <div>Suspected exfiltration: <span className="text-gray-300">{item.suspected_exfiltration}</span></div>
        </div>
        {item.classification_note ? <p className="text-xs text-slate-400">{item.classification_note}</p> : null}
        {item.suspected_exfiltration_note ? <p className="text-xs text-slate-400">{item.suspected_exfiltration_note}</p> : null}
        {item.risk_scale ? <p className="text-xs text-slate-400">{item.risk_scale}</p> : null}
        {item.protection_decisions && item.protection_decisions.length > 0 ? (
          <div className="mb-4" data-testid="protection-decisions">
            <div className="text-xs uppercase tracking-wide text-slate-400 mb-2">Live protection: what the system did with each file</div>
            <ul className="space-y-1.5">
              {item.protection_decisions.map(d => (
                <li key={d.threat_id} className="flex flex-wrap items-center gap-2 text-sm">
                  <span className={`px-2 py-0.5 rounded-full border text-xs font-semibold ${STATE_STYLE[d.state] ?? STATE_STYLE.logged}`}>{STATE_LABEL[d.state] ?? d.state}</span>
                  <span className="text-slate-100 break-all">{d.name}</span>
                  <span className="text-xs text-slate-400">{d.reason}</span>
                </li>
              ))}
            </ul>
            <Link to="/protection" className="text-xs text-sky-300 hover:underline">Change a decision in Live Protection</Link>
          </div>
        ) : null}
        <div>
          <div className="text-xs uppercase tracking-wide text-slate-400 mb-2">Response timeline</div>
          <ol className="space-y-2">
            {item.actions.map((action) => (
              <li key={action.action_id} className="border border-gray-700 rounded p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-medium">{titleFor(action.action_type)}</div>
                  <div className={STATUS_STYLE[action.status] ?? 'text-slate-300'}>{action.status.replace('_', ' ')} · {action.mode}</div>
                </div>
                <ActionBody action={action} onRestore={onRestore} />
                <details className="mt-2">
                  <summary className="cursor-pointer text-yellow-300">WHY DID THE SYSTEM TAKE THIS ACTION?</summary>
                  <div className="mt-2 space-y-1 text-xs text-gray-300">
                    <div>Decision rule: {action.explanation?.rule_id ?? action.rule_id}</div>
                    <div>Evidence: {action.explanation?.evidence_source ?? 'not recorded'}</div>
                    <div>Risk policy: {action.explanation?.risk_policy ?? 'not recorded'}</div>
                    <div>Threshold: {action.explanation?.threshold ?? 'not recorded'}</div>
                    <div>Why the rule matched: {action.explanation?.why_matched ?? 'not recorded'}</div>
                    <div>Why selected: {action.explanation?.why_selected ?? 'not recorded'}</div>
                    <div>Safeguards: {(action.explanation?.safeguards_checked ?? []).join('; ') || 'not recorded'}</div>
                    {action.explanation?.skip_reason ? <div>Skipped: {action.explanation.skip_reason}</div> : null}
                  </div>
                </details>
              </li>
            ))}
          </ol>
        </div>
        <details>
          <summary className="cursor-pointer text-xs uppercase tracking-wide text-slate-400">Evidence</summary>
          <div className="mt-2 text-xs text-gray-400 space-y-1">
            <div className="break-all">Manifest SHA-256: {item.evidence?.artifact_sha256 ?? 'not recorded'}</div>
            <div>Model p_rf: {item.model_scores?.p_rf ?? 'not supplied'} · p_xgb: {item.model_scores?.p_xgb ?? 'not supplied'}</div>
            <div>Policy: {item.policy?.policy_name ?? 'response-thresholds-v1'} · low {item.policy?.low ?? '0–24'} · medium {item.policy?.medium ?? '25–49'} · high {item.policy?.high ?? '50–74'} · critical {item.policy?.critical ?? '75–100'}</div>
            {item.policy?.note ? <div>{item.policy.note}</div> : null}
          </div>
        </details>
        <div className="flex items-center justify-between text-xs">
          <Link className="text-yellow-300" to={`/response?case=${item.incident_id}`}>Open full incident</Link>
          {onAcknowledge ? <button className="border border-slate-500 rounded px-2 py-1" onClick={onAcknowledge}>Acknowledge in-app alert</button> : null}
        </div>
      </div>
    </section>
  )
}
