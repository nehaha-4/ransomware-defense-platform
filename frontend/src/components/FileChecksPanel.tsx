import React, { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { getFileChecks, getLiveStatus, STATE_LABEL, STATE_STYLE, timeAgo, type FileCheck, type FileChecksResult, type FileCondition, type LiveStatus } from '../lib/live'
import { usePreferences } from '../lib/preferences'
import { ProbabilityNote, RiskCell } from './TableBits'

const POLL = 2000
const CONDITIONS: Array<{ key: 'all' | FileCondition; label: string }> = [
  { key: 'all', label: 'All files' },
  { key: 'safe', label: 'Safe' },
  { key: 'suspicious', label: 'Suspicious' },
  { key: 'ransomware', label: 'Ransomware' },
]
const CONDITION_STYLE: Record<FileCondition, string> = {
  safe: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
  suspicious: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
  ransomware: 'bg-red-500/20 text-red-300 ring-red-500/40',
}
const CONDITION_LABEL: Record<FileCondition, string> = { safe: 'Safe', suspicious: 'Suspicious', ransomware: 'Ransomware' }
const HOW: Record<string, string> = { file: 'Real-time', watch: 'Watch folder', upload: 'Upload', scan: 'Folder scan', decoy: 'Decoy file' }

function reasonFor(item: FileCheck): string {
  if (item.indicators.length > 0) return item.indicators.join(', ')
  if (item.condition === 'safe') return item.entropy != null ? `No ransomware signs (entropy ${item.entropy.toFixed(2)} bits/byte is normal)` : 'No ransomware signs'
  return item.verdict || 'Flagged by the detection rules'
}

/** Live, persistent record of every real file the engine checked on this PC, with its condition and why. */
export default function FileChecksPanel() {
  const { demoMode } = usePreferences()
  const [result, setResult] = useState<FileChecksResult | null>(null)
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [condition, setCondition] = useState<'all' | FileCondition>('all')
  const [query, setQuery] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [fresh, setFresh] = useState<Set<string>>(new Set())
  const known = useRef<Set<string>>(new Set())

  useEffect(() => {
    let alive = true
    known.current = new Set()
    const load = async () => {
      try {
        const [res, s] = await Promise.all([getFileChecks(300, condition === 'all' ? undefined : condition, query), getLiveStatus()])
        if (!alive) return
        const added = res.items.filter(item => !known.current.has(item.id)).map(item => item.id)
        if (known.current.size > 0 && added.length) {
          setFresh(new Set(added))
          window.setTimeout(() => { if (alive) setFresh(new Set()) }, 2500)
        }
        res.items.forEach(item => known.current.add(item.id))
        setResult(res)
        setStatus(s)
        setError(null)
      } catch (exc) {
        if (alive) setError(exc instanceof Error ? exc.message : 'Live file checks unavailable')
      }
    }
    void load()
    const timer = window.setInterval(() => { void load() }, POLL)
    return () => { alive = false; window.clearInterval(timer) }
  }, [condition, query, demoMode])

  const counts = result?.counts ?? { safe: 0, suspicious: 0, ransomware: 0 }
  const total = (result?.total ?? 0)
  const watching = (status?.folders ?? []).filter(folder => folder.watching)

  return (
    <section className="card p-4 mb-5" data-testid="file-checks">
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3 mb-3">
        <div className="min-w-0">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${status?.running ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'}`} />
            Live file checks on this PC
            {demoMode ? <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-amber-400/15 text-amber-300 border border-amber-400/40">DEMO</span> : <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">LIVE</span>}
          </h2>
          <p className="text-xs text-gray-400 mt-0.5">
            {status
              ? status.running
                ? `Every file created or changed in ${watching.length} watched folder${watching.length === 1 ? '' : 's'} is checked within seconds and recorded here · ${total.toLocaleString()} files recorded · last change ${timeAgo(status.last_event_at)}`
                : 'The real-time watcher is not running. Start the platform with start.bat to check your folders live.'
              : error ?? 'Connecting…'}
          </p>
          {watching.length ? <p className="text-[11px] text-gray-500 mt-0.5 truncate" title={watching.map(f => f.path).join('\n')}>{watching.map(f => f.path).join(' · ')}</p> : null}
        </div>
        <div className="grid grid-cols-3 gap-2 shrink-0 text-center">
          {(['safe', 'suspicious', 'ransomware'] as FileCondition[]).map(key => (
            <div key={key} className={`rounded-lg px-3 py-1.5 ring-1 ring-inset ${CONDITION_STYLE[key]}`}>
              <div className="text-lg font-semibold tabular-nums leading-tight">{counts[key].toLocaleString()}</div>
              <div className="text-[10px] uppercase tracking-wider">{CONDITION_LABEL[key]}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="flex items-center gap-2 flex-wrap mb-3">
        {CONDITIONS.map(item => (
          <button key={item.key} onClick={() => setCondition(item.key)}
            className={`px-3 py-1 rounded text-sm ${condition === item.key ? 'bg-gray-700 text-white' : 'bg-gray-850 text-gray-300 hover:bg-gray-700'}`}>
            {item.label}
            {item.key !== 'all' ? <span className="ml-2 text-xs opacity-75">{counts[item.key]}</span> : null}
          </button>
        ))}
        <input className="input ml-auto w-56" placeholder="Search file name or folder" value={query} onChange={event => setQuery(event.target.value)} />
      </div>

      <div className="max-h-[460px] overflow-auto rounded-lg border border-gray-700">
        <table className="w-full min-w-[860px] table-fixed text-sm">
          <colgroup>
            <col className="w-[104px]" />
            <col />
            <col className="w-[116px]" />
            <col className="w-[84px]" />
            <col className="w-[30%]" />
            <col className="w-[132px]" />
          </colgroup>
          <thead className="text-gray-400 text-left text-xs uppercase tracking-wider sticky top-0 bg-gray-900 z-10">
            <tr>
              <th className="px-3 py-2 font-semibold">When</th>
              <th className="px-3 py-2 font-semibold">File</th>
              <th className="px-3 py-2 font-semibold">Condition</th>
              <th className="px-3 py-2 font-semibold">Risk</th>
              <th className="px-3 py-2 font-semibold">Why</th>
              <th className="px-3 py-2 font-semibold">Action taken</th>
            </tr>
          </thead>
          <tbody>
            {(result?.items ?? []).map(item => (
              <tr key={item.id} className={`border-t border-gray-800 align-top transition-colors ${fresh.has(item.id) ? 'bg-sky-500/15' : item.condition === 'ransomware' ? 'bg-red-500/5' : ''}`}>
                <td className="px-3 py-2" title={new Date(item.at * 1000).toLocaleString()}>
                  <div className="text-gray-200 tabular-nums whitespace-nowrap">{new Date(item.at * 1000).toLocaleTimeString()}</div>
                  <div className="text-[11px] text-gray-500 whitespace-nowrap">{timeAgo(item.at)} · {HOW[item.kind] ?? item.kind}</div>
                </td>
                <td className="px-3 py-2">
                  <div className={`font-medium truncate ${item.condition === 'ransomware' ? 'text-red-200' : 'text-gray-200'}`} title={item.path ?? item.name}>{item.name}</div>
                  <div className="text-[11px] text-gray-500 truncate" title={item.path ?? undefined}>{item.operation}{item.folder ? ` · ${item.folder}` : ''}</div>
                </td>
                <td className="px-3 py-2">
                  <span className={`inline-block px-2 py-0.5 rounded-full text-xs font-semibold ring-1 ring-inset ${CONDITION_STYLE[item.condition]}`}>{CONDITION_LABEL[item.condition]}</span>
                </td>
                <td className="px-3 py-2"><RiskCell risk={item.risk} /><ProbabilityNote value={item.probability} /></td>
                <td className="px-3 py-2 text-xs text-gray-300">
                  <div className="line-clamp-2 break-words" title={reasonFor(item)}>{reasonFor(item)}</div>
                  <div className="text-[11px] text-gray-500 truncate">
                    {item.ml ? <span title={item.ml.reasons.join('; ')}>ML {Math.round(item.ml.probability * 100)}% ransomware</span> : null}
                    {item.ml && item.process ? ' · ' : null}
                    {item.process ? <span title={item.process.exe ?? undefined}>by {item.process.name} (PID {item.process.pid})</span> : null}
                  </div>
                </td>
                <td className="px-3 py-2">
                  {item.response ? (
                    <span title={item.response.reason} className={`inline-flex whitespace-nowrap px-2 py-0.5 rounded-full border text-[11px] font-semibold ${STATE_STYLE[item.response.state] ?? STATE_STYLE.logged}`}>
                      {STATE_LABEL[item.response.state] ?? item.response.state}
                    </span>
                  ) : <span className={`text-xs ${item.condition === 'safe' ? 'text-emerald-400' : 'text-gray-400'}`}>{item.condition === 'safe' ? 'None needed' : 'Recorded'}</span>}
                  {item.risk_event_id ? <div><Link to={`/detection/${item.risk_event_id}`} className="text-[11px] text-sky-300 hover:underline">Evidence</Link></div> : null}
                </td>
              </tr>
            ))}
            {result && result.items.length === 0 ? (
              <tr><td colSpan={6} className="px-3 py-8 text-center text-sm text-gray-400">
                {total === 0 ? 'No files checked yet. Save, copy or rename any file in your Desktop, Documents or Downloads folder and it appears here within a few seconds.' : 'No files match this filter.'}
              </td></tr>
            ) : null}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11px] text-gray-500">Conditions: Safe = risk 0–24 · Suspicious = 25–74 · Ransomware = 75–100. "Chance" is the estimated probability for that score, measured on generated test files. The newest 5,000 checks are kept in data\file_checks.jsonl, so this history survives a restart.</p>
    </section>
  )
}
