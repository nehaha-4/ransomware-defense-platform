import React, { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import PageGuide from '../components/PageGuide'
import StatusCard from '../components/StatusCard'
import { getProcesses, type HostProcess, type HostSummary } from '../lib/live'
import { usePreferences } from '../lib/preferences'
import { useRole } from '../lib/role'

const POLL = 2000
type SortKey = 'level' | 'cpu' | 'memory' | 'writes' | 'name' | 'pid'

function bytes(value: number): string {
  if (value >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(1)} GB`
  if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(1)} MB`
  if (value >= 1024) return `${Math.round(value / 1024)} KB`
  return `${value} B`
}

function Meter({ value, max = 100, tone }: { value: number; max?: number; tone: string }) {
  return (
    <div className="mt-1 h-1 w-full max-w-[90px] rounded bg-gray-700 overflow-hidden">
      <div className={`h-full ${tone}`} style={{ width: `${Math.max(2, Math.min(100, (value / max) * 100))}%` }} />
    </div>
  )
}

const LEVEL_STYLE: Record<HostProcess['level'], { label: string; cls: string }> = {
  high: { label: 'Suspicious', cls: 'bg-red-500/20 text-red-300 ring-red-500/40' },
  medium: { label: 'Watch', cls: 'bg-amber-500/15 text-amber-300 ring-amber-500/30' },
  normal: { label: 'Normal', cls: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/25' },
}

export default function HostMonitoring() {
  const role = useRole()
  const { demoMode } = usePreferences()
  const [items, setItems] = useState<HostProcess[]>([])
  const [summary, setSummary] = useState<HostSummary | null>(null)
  const [updated, setUpdated] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [sort, setSort] = useState<SortKey>('level')
  const [query, setQuery] = useState('')
  const [onlySuspicious, setOnlySuspicious] = useState(false)
  const [expanded, setExpanded] = useState<number | null>(null)

  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        const res = await getProcesses()
        if (!alive) return
        setItems(res.items)
        setSummary(res.summary)
        setUpdated(new Date().toLocaleTimeString())
        setError(null)
      } catch (exc) {
        if (alive) setError(exc instanceof Error ? exc.message : 'Process list unavailable')
      }
    }
    void load()
    const timer = window.setInterval(() => { void load() }, POLL)
    return () => { alive = false; window.clearInterval(timer) }
  }, [demoMode])

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const rank = { high: 0, medium: 1, normal: 2 }
    const list = items.filter(item => (!onlySuspicious || item.level !== 'normal') && (!needle || `${item.name} ${item.pid} ${item.user ?? ''}`.toLowerCase().includes(needle)))
    const by: Record<SortKey, (a: HostProcess, b: HostProcess) => number> = {
      level: (a, b) => rank[a.level] - rank[b.level] || b.cpu_percent - a.cpu_percent,
      cpu: (a, b) => b.cpu_percent - a.cpu_percent,
      memory: (a, b) => b.memory_bytes - a.memory_bytes,
      writes: (a, b) => b.write_bytes_10s - a.write_bytes_10s,
      name: (a, b) => a.name.localeCompare(b.name),
      pid: (a, b) => a.pid - b.pid,
    }
    return [...list].sort(by[sort]).slice(0, 300)
  }, [items, sort, query, onlySuspicious])

  const header = (key: SortKey, label: string, extra = '') => (
    <th className={`px-3 py-2 font-semibold ${extra}`}>
      <button className={`uppercase tracking-wider ${sort === key ? 'text-sky-300' : 'hover:text-white'}`} onClick={() => setSort(key)}>{label}{sort === key ? ' ↓' : ''}</button>
    </th>
  )

  return (
    <div>
      <div className="flex items-center justify-between">
        <h1 className="page-title mb-4">Host Monitoring</h1>
        <div className="text-sm text-gray-400">
          Source: <span className={demoMode ? 'text-amber-300' : 'text-emerald-300'}>{demoMode ? 'DEMO DATA' : 'LIVE · this PC'}</span>
          {updated ? <span className="ml-3">Updated {updated} (every 2 s)</span> : null}
        </div>
      </div>
      <PageGuide page="host" />
      {error ? <div role="alert" className="mb-4 rounded border border-red-700 bg-red-900/40 p-3 text-sm text-red-100">Could not read the process list: {error}</div> : null}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-5">
        <StatusCard title="Running processes">{summary ? summary.processes : '—'}</StatusCard>
        <StatusCard title="Suspicious processes" accent={summary && summary.suspicious > 0 ? '#ef4444' : undefined}>
          <span className={summary && summary.suspicious > 0 ? 'text-red-400' : 'text-emerald-300'}>{summary ? summary.suspicious : '—'}</span>
          {summary ? <span className="text-xs text-gray-500 ml-2">{summary.watch} to watch</span> : null}
        </StatusCard>
        <StatusCard title="Total CPU">
          {summary ? `${Math.round(summary.cpu_percent)}%` : '—'}
          {summary ? <><Meter value={summary.cpu_percent} tone="bg-sky-500" /><div className="text-xs text-gray-500 mt-1">{summary.cpus} logical CPUs</div></> : null}
        </StatusCard>
        <StatusCard title="Memory in use">
          {summary ? `${Math.round(summary.memory_percent)}%` : '—'}
          {summary ? <><Meter value={summary.memory_percent} tone="bg-violet-500" /><div className="text-xs text-gray-500 mt-1">{bytes(summary.memory_used)} of {bytes(summary.memory_total)}</div></> : null}
        </StatusCard>
      </div>

      <section className="card p-4">
        <div className="flex items-center gap-3 flex-wrap mb-3">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${summary?.sampler_running ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'}`} />
            Processes on this PC
          </h2>
          <span className="text-xs text-gray-500">{summary ? `${summary.commands_flagged} ransomware-style command${summary.commands_flagged === 1 ? '' : 's'} caught since start` : ''}</span>
          <label className="ml-auto flex items-center gap-2 text-xs text-gray-300">
            <input type="checkbox" checked={onlySuspicious} onChange={event => setOnlySuspicious(event.target.checked)} /> Suspicious only
          </label>
          <input className="input w-56" placeholder="Search name, PID or user" value={query} onChange={event => setQuery(event.target.value)} />
        </div>
        <div className="max-h-[620px] overflow-auto rounded-lg border border-gray-700">
          <table className="w-full min-w-[860px] table-fixed text-sm">
            <colgroup>
              <col className="w-[116px]" />
              <col />
              <col className="w-[84px]" />
              <col className="w-[120px]" />
              <col className="w-[116px]" />
              <col className="w-[124px]" />
              <col className="w-[130px]" />
            </colgroup>
            <thead className="text-gray-400 text-left text-xs sticky top-0 bg-gray-900 z-10">
              <tr>
                {header('level', 'Status')}
                {header('name', 'Process')}
                {header('pid', 'PID')}
                {header('cpu', 'CPU')}
                {header('memory', 'Memory')}
                {header('writes', 'Disk writes')}
                <th className="px-3 py-2 font-semibold uppercase tracking-wider">User</th>
              </tr>
            </thead>
            <tbody>
              {shown.map(item => {
                const style = LEVEL_STYLE[item.level]
                const open = expanded === item.pid
                return (
                  <React.Fragment key={item.pid}>
                    <tr className={`border-t border-gray-800 align-top cursor-pointer ${item.level === 'high' ? 'bg-red-500/5' : ''} ${open ? 'bg-gray-700/40' : 'hover:bg-gray-700/25'}`} onClick={() => setExpanded(open ? null : item.pid)}>
                      <td className="px-3 py-2"><span className={`inline-block px-2 py-0.5 rounded-full text-xs font-semibold ring-1 ring-inset ${style.cls}`}>{style.label}</span></td>
                      <td className="px-3 py-2">
                        <div className={`font-medium truncate ${item.level === 'high' ? 'text-red-200' : 'text-gray-200'}`} title={item.exe ?? item.name}>{item.name}</div>
                        <div className="text-[11px] text-gray-500 truncate" title={item.flags.map(flag => flag.reason).join('\n') || item.exe || undefined}>{item.flags[0]?.reason ?? item.exe ?? `${item.threads} threads · ${item.status}`}</div>
                      </td>
                      <td className="px-3 py-2 font-mono text-gray-300 tabular-nums">{item.pid}</td>
                      <td className="px-3 py-2 tabular-nums text-gray-200">{item.cpu_percent.toFixed(1)}%<Meter value={item.cpu_percent} tone={item.cpu_percent > 50 ? 'bg-red-500' : item.cpu_percent > 15 ? 'bg-amber-500' : 'bg-sky-500'} /></td>
                      <td className="px-3 py-2 tabular-nums text-gray-200">{bytes(item.memory_bytes)}</td>
                      <td className="px-3 py-2 tabular-nums">
                        <span className={item.write_bytes_10s > 50 * 1024 * 1024 ? 'text-amber-300' : item.write_bytes_10s > 0 ? 'text-gray-200' : 'text-gray-500'}>{item.write_bytes_10s > 0 ? `${bytes(item.write_bytes_10s)}` : '—'}</span>
                        <div className="text-[10px] text-gray-500">last 10 s</div>
                      </td>
                      <td className="px-3 py-2 text-gray-300 truncate" title={item.user ?? undefined}>{item.user ?? <span className="text-gray-500">system / hidden</span>}</td>
                    </tr>
                    {open ? (
                      <tr className="bg-gray-900/60 border-t border-gray-800">
                        <td colSpan={7} className="px-4 py-3 text-xs space-y-1 break-words">
                          <div><span className="text-gray-400">Program file:</span> <span className="text-gray-300">{item.exe ?? 'not readable (system process)'}</span></div>
                          <div><span className="text-gray-400">Started:</span> <span className="text-gray-300">{item.started ? new Date(item.started * 1000).toLocaleString() : 'unknown'}</span> · <span className="text-gray-400">Threads:</span> <span className="text-gray-300">{item.threads}</span> · <span className="text-gray-400">State:</span> <span className="text-gray-300">{item.status}</span></div>
                          <div><span className="text-gray-400">Why this status:</span> <span className="text-gray-300">{item.flags.length ? item.flags.map(flag => flag.reason).join(' · ') : 'Normal: no ransomware-style command and no dangerous file written.'}</span></div>
                          {item.level === 'high' && role === 'admin' ? <Link to="/protection" className="text-sky-300 hover:underline" onClick={event => event.stopPropagation()}>Stop this process in Live Protection</Link> : null}
                        </td>
                      </tr>
                    ) : null}
                  </React.Fragment>
                )
              })}
              {shown.length === 0 ? <tr><td colSpan={7} className="px-3 py-8 text-center text-gray-400">{items.length ? 'No processes match.' : 'Reading the process list…'}</td></tr> : null}
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-[11px] text-gray-500">CPU is the share of the whole machine (all cores). Disk writes are bytes written in the last 10 seconds. Some Windows system processes hide their user and program file unless the platform runs as administrator.</p>
      </section>
    </div>
  )
}
