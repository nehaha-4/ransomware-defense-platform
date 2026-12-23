import React, { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import Badge from './Badge'
import { ProbabilityNote } from './TableBits'
import { getLiveFeed, getLiveStatus, STATE_LABEL, STATE_STYLE, timeAgo, type LiveFeedItem, type LiveStatus } from '../lib/live'
import { useRole } from '../lib/role'

const POLL = 2000
const KIND_LABEL: Record<string, string> = { file: 'Real-time', watch: 'Watch folder', upload: 'Upload', scan: 'Folder scan', process: 'Process', network: 'Network', decoy: 'Decoy file' }

/** Live stream of every file change the protection engine checked on this PC. */
export default function LiveFeed() {
  const role = useRole()
  const [items, setItems] = useState<LiveFeedItem[]>([])
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [onlyThreats, setOnlyThreats] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [fresh, setFresh] = useState<Set<string>>(new Set())
  const known = useRef<Set<string>>(new Set())

  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        const [feed, s] = await Promise.all([getLiveFeed(0, 0, 200), getLiveStatus()])
        if (!alive) return
        const added = feed.filter(item => !known.current.has(item.id)).map(item => item.id)
        if (known.current.size > 0 && added.length) {
          setFresh(new Set(added))
          window.setTimeout(() => { if (alive) setFresh(new Set()) }, 2500)
        }
        feed.forEach(item => known.current.add(item.id))
        setItems(feed)
        setStatus(s)
        setError(null)
      } catch (exc) {
        if (alive) setError(exc instanceof Error ? exc.message : 'Live feed unavailable')
      }
    }
    void load()
    const timer = window.setInterval(() => { void load() }, POLL)
    return () => { alive = false; window.clearInterval(timer) }
  }, [])

  const shown = onlyThreats ? items.filter(item => item.risk >= 25) : items
  const watching = (status?.folders ?? []).filter(f => f.watching)

  return (
    <section className="card p-4 mb-5" data-testid="live-feed">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 mb-3">
        <div>
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${status?.running ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'}`} />
            Live file activity on this PC
          </h2>
          <p className="text-xs text-gray-400 mt-0.5">
            {status
              ? status.running
                ? `Watching ${watching.length} folder${watching.length === 1 ? '' : 's'} in real time · ${status.files_scanned} files checked · last change ${timeAgo(status.last_event_at)}`
                : 'The real-time watcher is not running. Start the platform with start.bat to watch your folders.'
              : error ?? 'Connecting…'}
          </p>
          {watching.length ? <p className="text-[11px] text-gray-500 mt-0.5 break-all">{watching.map(f => f.path).join(' · ')}</p> : null}
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-gray-300">
            <input type="checkbox" checked={onlyThreats} onChange={e => setOnlyThreats(e.target.checked)} /> Threats only
          </label>
          {role === 'admin' ? <Link to="/protection" className="btn btn-primary text-xs">Open Live Protection</Link> : null}
        </div>
      </div>
      <div className="max-h-[420px] overflow-y-auto rounded-lg border border-gray-700">
        <table className="w-full text-sm">
          <thead className="text-gray-400 text-left text-xs sticky top-0 bg-gray-900">
            <tr>
              <th className="px-3 py-2">When</th>
              <th className="px-3 py-2">File / activity</th>
              <th className="px-3 py-2">Risk</th>
              <th className="px-3 py-2 hidden sm:table-cell">ML</th>
              <th className="px-3 py-2 hidden md:table-cell">Why</th>
              <th className="px-3 py-2 hidden lg:table-cell">Program</th>
              <th className="px-3 py-2">Response</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(item => {
              const threat = item.risk >= 50
              return (
                <tr key={item.id} className={`border-t border-gray-800 align-top transition-colors ${fresh.has(item.id) ? 'bg-sky-500/15' : threat ? 'bg-rose-500/5' : ''}`} data-testid="feed-row">
                  <td className="px-3 py-2 text-xs text-gray-400 whitespace-nowrap">{timeAgo(item.at)}<div className="text-[10px] text-gray-500">{KIND_LABEL[item.kind] ?? item.kind} · {item.operation}</div></td>
                  <td className="px-3 py-2">
                    <div className={`font-medium truncate max-w-[240px] ${threat ? 'text-rose-200' : 'text-gray-200'}`} title={item.name}>{item.name}</div>
                    <div className="text-[11px] text-gray-500 truncate max-w-[240px]" title={item.relative_path}>{item.folder ? `${item.folder} › ` : ''}{item.relative_path !== item.name ? item.relative_path : ''}</div>
                  </td>
                  <td className="px-3 py-2"><Badge severity={item.severity}>{item.risk}</Badge><ProbabilityNote value={item.probability} /></td>
                  <td className="px-3 py-2 hidden sm:table-cell text-xs tabular-nums" title={item.ml?.reasons.join('; ')}>
                    {item.ml ? <span className={item.ml.probability >= 0.5 ? 'text-rose-300 font-semibold' : 'text-emerald-300'}>{Math.round(item.ml.probability * 100)}%</span> : <span className="text-gray-600">—</span>}
                  </td>
                  <td className="px-3 py-2 hidden md:table-cell text-xs text-gray-300 max-w-xs">
                    {item.indicators.length ? item.indicators.join(', ') : <span className="text-gray-500">No ransomware signs</span>}
                    {item.entropy != null ? <div className="text-[10px] text-gray-500">entropy {item.entropy.toFixed(2)} bits/byte</div> : null}
                  </td>
                  <td className="px-3 py-2 hidden lg:table-cell text-xs text-gray-300">{item.process ? `${item.process.name} (PID ${item.process.pid})` : <span className="text-gray-500">—</span>}</td>
                  <td className="px-3 py-2">
                    {item.response ? (
                      <span title={item.response.reason} className={`inline-flex whitespace-nowrap px-2 py-0.5 rounded-full border text-[11px] font-semibold ${STATE_STYLE[item.response.state] ?? STATE_STYLE.logged}`}>
                        {STATE_LABEL[item.response.state] ?? item.response.state}
                      </span>
                    ) : item.risk >= 25 ? <span className="text-xs text-gray-400">Recorded</span> : <span className="text-xs text-emerald-400">Clean</span>}
                    {item.risk_event_id ? <div><Link to={`/detection/${item.risk_event_id}`} className="text-[11px] text-sky-300 hover:underline">Evidence</Link></div> : null}
                  </td>
                </tr>
              )
            })}
            {shown.length === 0 ? (
              <tr><td colSpan={7} className="px-3 py-6 text-center text-sm text-gray-400">
                {onlyThreats ? 'No threats seen yet. That is good news.' : 'Waiting for file activity. Create, save or rename a file in a watched folder and it appears here within a few seconds.'}
              </td></tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </section>
  )
}
