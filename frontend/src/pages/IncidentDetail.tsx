import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { getIncidentForensics } from '../api'
import Badge from '../components/Badge'
import type { Severity } from '../types'

function text(value: unknown): string {
  if (value == null || value === '') return 'unavailable'
  return String(value)
}

export default function IncidentDetail() {
  const { incidentId } = useParams()
  const [item, setItem] = useState<Record<string, unknown> | null | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!incidentId) return
    let mounted = true
    getIncidentForensics(incidentId)
      .then((payload) => { if (mounted) setItem(payload) })
      .catch((reason) => { if (mounted) setError(String(reason)) })
    return () => { mounted = false }
  }, [incidentId])

  if (error) return <div className="text-red-300">{error}</div>
  if (item === undefined) return <div className="text-gray-400">Loading incident evidence…</div>
  if (item === null) return (
    <div className="space-y-3">
      <Link className="text-sm text-yellow-300" to="/detection">Back to Threat Detection</Link>
      <div className="bg-gray-800 p-6 rounded text-sm text-gray-300">This event's evidence is no longer stored (it may be older than the retention window, or it was demo data). Open a newer event from Threat Detection.</div>
    </div>
  )
  const severity = text(item.severity) as Severity
  const full = item.detail_level === 'full'
  const process = (item.process ?? {}) as Record<string, unknown>
  const files = Array.isArray(item.files) ? item.files as Array<Record<string, unknown>> : []
  const network = Array.isArray(item.network) ? item.network as Array<Record<string, unknown>> : []
  const timeline = Array.isArray(item.timeline) ? item.timeline as Array<Record<string, unknown>> : []
  const unavailable = Array.isArray(process.unavailable) ? process.unavailable.map(String) : []
  const assessment = (item.network_assessment ?? {}) as Record<string, string>

  return (
    <div className="space-y-4">
      <Link className="text-sm text-yellow-300" to="/detection">Back to incidents</Link>
      <div className="flex items-center gap-3">
        <h1 className="page-title">Incident evidence</h1>
        <Badge severity={severity}>{severity.toUpperCase()}</Badge>
        <span className="text-xs text-gray-400">{full ? 'Full evidence' : 'Compact summary'}</span>
      </div>
      <div className="grid grid-cols-2 gap-2 text-sm text-gray-300">
        <div>Incident: {text(item.incident_id)}</div>
        <div>Host: {text(item.host_id)}</div>
        <div>Risk index: {text(item.risk_score)}</div>
        <div>Detected: {item.detected_at ? new Date(String(item.detected_at)).toLocaleString() : 'unavailable'}</div>
        <div className="col-span-2">{text(item.risk_scale)}</div>
        <div className="col-span-2">{text(item.severity_reason)}</div>
        <div className="col-span-2">Rules: {Array.isArray(item.rules) ? item.rules.join(', ') || 'none recorded' : 'unavailable'}</div>
        <div>Model p_rf: {text((item.model_scores as Record<string, unknown> | undefined)?.p_rf)}</div>
        <div>Model p_xgb: {text((item.model_scores as Record<string, unknown> | undefined)?.p_xgb)}</div>
      </div>
      <section className="bg-gray-800 p-4 rounded text-sm">
        <h3 className="font-medium mb-2">Process</h3>
        <div>Process GUID: {text(process.process_guid)}</div>
        <div>PIDs from correlated sockets: {Array.isArray(process.pids) && process.pids.length > 0 ? process.pids.join(', ') : 'unavailable'}</div>
        <div>Process names: {Array.isArray(process.names) && process.names.length > 0 ? process.names.join(', ') : 'unavailable'}</div>
        {unavailable.map((line) => <div key={line} className="text-gray-400">{line}</div>)}
      </section>
      <details open={full} className="bg-gray-800 p-4 rounded">
        <summary className="cursor-pointer">File events in the correlation window ({files.length})</summary>
        {files.length === 0 ? <div className="text-sm text-gray-400 mt-2">No file entropy events were stored for this host and window.</div> : null}
        {files.map((file) => (
          <div key={text(file.id)} className="border-t border-gray-700 py-2 text-sm">
            <div className="break-all">{text(file.path)} · {text(file.event)}</div>
            <div className="text-gray-400">Entropy {text(file.entropy_before)} → {text(file.entropy_after)} ({text(file.entropy_delta)}) · {text(file.measurement_mode)}</div>
          </div>
        ))}
      </details>
      <details open={full} className="bg-gray-800 p-4 rounded">
        <summary className="cursor-pointer">Network events in the correlation window ({network.length})</summary>
        <div className="text-sm text-gray-300 mt-2">{assessment.label}: {assessment.note}</div>
        {network.map((row) => (
          <div key={text(row.id)} className="border-t border-gray-700 py-2 text-sm">
            <div>{text(row.protocol)} {text(row.src_ip)}:{text(row.src_port)} → {text(row.dst_ip)}:{text(row.dst_port)}</div>
            <div className="text-gray-400">Process {text(row.process_name)} · bytes sent {text(row.bytes_sent)} · {text(row.direction_note)}</div>
          </div>
        ))}
      </details>
      <section className="bg-gray-800 p-4 rounded">
        <h3 className="font-medium mb-2">Timeline</h3>
        <p className="text-xs text-gray-500 mb-2">{text(item.correlation_note)}</p>
        {timeline.map((entry, index) => (
          <div key={`${text(entry.timestamp)}-${index}`} className="border-t border-gray-700 py-2 text-sm">
            <span className="text-gray-400">{text(entry.timestamp)}</span> · {text(entry.kind)} · {text(entry.provenance)} · {text(entry.summary)}
          </div>
        ))}
      </section>
    </div>
  )
}
