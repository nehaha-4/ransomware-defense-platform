import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import PageHeader from '../components/PageHeader'
import PageGuide from '../components/PageGuide'
import Badge from '../components/Badge'
import AlwaysOnCard from '../components/AlwaysOnCard'
import DecoyCard from '../components/DecoyCard'
import PausedPrograms from '../components/PausedPrograms'
import { formatProbability, PROBABILITY_HELP } from '../components/TableBits'
import {
  actOnThreat, getLiveStatus, getThreatQueue, MODE_INFO, scanFolderNow, setProtectionMode, STATE_LABEL, STATE_STYLE, timeAgo,
  type LiveStatus, type ProtectionMode, type ThreatAction, type ThreatEntry,
} from '../lib/live'
import { recoverAll } from '../lib/extras'

const POLL = 2000
const FILTERS: { id: string; label: string }[] = [
  { id: 'open', label: 'Needs attention' },
  { id: 'all', label: 'All' },
  { id: 'quarantined', label: 'Quarantined' },
  { id: 'held', label: 'Held' },
  { id: 'monitoring', label: 'Monitoring' },
  { id: 'released', label: 'Released' },
  { id: 'deleted', label: 'Removed' },
]
const OPEN_STATES = new Set(['held', 'quarantined', 'would_quarantine', 'monitoring'])

const ACTION_LABEL: Record<string, string> = {
  hold: 'Held', release: 'Released', quarantine: 'Quarantined', delete: 'Deleted', stop_process: 'Stop process',
  recover: 'Recovered from backup', quarantined: 'Quarantined', held: 'Held', monitoring: 'Monitoring', released: 'Released', would_quarantine: 'Would quarantine', logged: 'Logged',
}

function StateChip({ state }: { state: string }) {
  return <span className={`inline-flex items-center px-2 py-0.5 rounded-full border text-xs font-semibold ${STATE_STYLE[state] ?? STATE_STYLE.logged}`}>{STATE_LABEL[state] ?? state}</span>
}

function Counter({ label, value, tone }: { label: string; value: number | string; tone: string }) {
  return (
    <div className="card p-4">
      <div className="text-xs uppercase tracking-wide text-gray-400">{label}</div>
      <div className={`text-2xl font-bold mt-1 ${tone}`}>{value}</div>
    </div>
  )
}

function ThreatCard({ threat, busy, onAct }: { threat: ThreatEntry; busy: boolean; onAct: (action: ThreatAction) => void }) {
  const [open, setOpen] = useState(threat.state === 'held')
  const done = threat.state === 'deleted'
  const reasons = threat.decision.reasons
  const proc = threat.process
  return (
    <article className={`card p-4 border ${threat.state === 'held' ? 'border-amber-500/50' : threat.state === 'quarantined' ? 'border-rose-500/40' : 'border-transparent'}`} data-testid="threat-card">
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <Badge severity={threat.severity}>{threat.risk}/100</Badge>
            <StateChip state={threat.state} />
            <span className="font-semibold text-white break-all">{threat.name}</span>
            {threat.probability != null ? <span className="text-xs text-gray-400" title={PROBABILITY_HELP}>{formatProbability(threat.probability)} estimated probability</span> : null}
          </div>
          <div className="text-xs text-gray-400 mt-1 break-all">{threat.path}</div>
          <div className="text-sm text-gray-300 mt-2">
            <span className="text-gray-500">System decision{threat.decision.mode !== 'automatic' ? ` (${MODE_INFO[threat.decision.mode]?.label ?? threat.decision.mode} mode)` : ''}: </span>
            {reasons[reasons.length - 1]}
          </div>
          {threat.ml ? (
            <div className="text-xs text-gray-400 mt-1">
              ML model: <span className={threat.ml.probability >= 0.5 ? 'text-rose-300 font-semibold' : 'text-emerald-300 font-semibold'}>{Math.round(threat.ml.probability * 100)}% ransomware</span>
              {threat.ml.reasons.length ? <> · {threat.ml.reasons.join('; ')}</> : null}
            </div>
          ) : null}
          {threat.recovery?.status === 'succeeded' ? (
            <div className="text-xs text-emerald-300 mt-1">Recovered: {threat.recovery.detail}</div>
          ) : threat.backup?.available ? (
            <div className="text-xs text-sky-300 mt-1">Clean backup available from {threat.backup.backed_up_at ? new Date(threat.backup.backed_up_at * 1000).toLocaleString() : 'earlier'}</div>
          ) : null}
          {proc ? (
            <div className="text-xs text-gray-400 mt-1">
              Written by <span className="text-gray-200 font-medium">{proc.name}</span> (PID {proc.pid})
              {proc.method ? <> · identified by {proc.method}{proc.confidence ? `, ${proc.confidence} confidence` : ''}</> : null}
              {threat.process_action ? <> · process: <span className="text-gray-200">{threat.process_action.status.replace('_', ' ')}</span></> : null}
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          {!done && threat.state !== 'held' && !threat.quarantine ? <button className="btn" disabled={busy} onClick={() => onAct('hold')} title="Keep it flagged for review">Hold</button> : null}
          {!done && !threat.quarantine ? <button className="btn btn-danger" disabled={busy} onClick={() => onAct('quarantine')} title="Move the file into the locked quarantine vault">Quarantine</button> : null}
          {!done && threat.state !== 'released' ? <button className="btn btn-primary" disabled={busy} onClick={() => onAct('release')} title="Mark safe and restore the original file">Release{threat.quarantine ? ' & restore' : ''}</button> : null}
          {threat.backup?.available && threat.recovery?.status !== 'succeeded' && threat.state !== 'released' ? (
            <button className="btn btn-primary" disabled={busy} onClick={() => onAct('recover')} title="Put back the clean copy of the original file from the backup">Recover original</button>
          ) : null}
          {!done && proc ? <button className="btn" disabled={busy} onClick={() => onAct('stop_process')} title="Stop the program that wrote this file">Stop process</button> : null}
          {!done ? (
            <button className="btn btn-danger" disabled={busy} onClick={() => {
              if (window.confirm(`Permanently delete "${threat.name}"? This cannot be undone.`)) onAct('delete')
            }} title="Remove the threat permanently">Delete</button>
          ) : null}
          <button className="btn" onClick={() => setOpen(v => !v)} aria-expanded={open}>{open ? 'Less' : 'Details'}</button>
        </div>
      </div>
      {open ? (
        <div className="mt-4 grid gap-4 md:grid-cols-2 text-sm">
          <div>
            <h4 className="text-xs uppercase tracking-wide text-gray-400 mb-1">Why the system decided this</h4>
            <ul className="list-disc pl-5 space-y-1 text-gray-300">{reasons.map(r => <li key={r}>{r}</li>)}</ul>
            {threat.indicators.length ? <div className="mt-2 flex flex-wrap gap-1">{threat.indicators.map(i => <span key={i} className="px-2 py-0.5 rounded bg-gray-700 text-xs text-gray-200">{i}</span>)}</div> : null}
            {threat.quarantine ? (
              <p className="mt-2 text-xs text-gray-400">In vault since {timeAgo(threat.quarantine.at)} · {Math.round(threat.quarantine.size / 1024)} KB · SHA-256 {threat.quarantine.sha256.slice(0, 16)}…</p>
            ) : null}
            {threat.risk_event_id ? <p className="mt-2 text-xs"><Link className="text-sky-300 hover:underline" to="/response">Open the incident in Response &amp; Prevention</Link></p> : null}
          </div>
          <div>
            <h4 className="text-xs uppercase tracking-wide text-gray-400 mb-1">History</h4>
            <ol className="space-y-1.5">
              {threat.history.map((h, i) => (
                <li key={i} className="text-xs text-gray-300">
                  <span className="text-gray-500">{new Date(h.at * 1000).toLocaleTimeString()}</span>{' '}
                  <span className="font-semibold text-gray-100">{ACTION_LABEL[h.action] ?? h.action}</span>{' '}
                  <span className="text-gray-500">by {h.by}</span> · {h.note}
                </li>
              ))}
            </ol>
          </div>
        </div>
      ) : null}
    </article>
  )
}

export default function LiveProtection() {
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [threats, setThreats] = useState<ThreatEntry[]>([])
  const [mode, setMode] = useState<ProtectionMode>('automatic')
  const [filter, setFilter] = useState('open')
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [scanFolder, setScanFolder] = useState('')
  const [scanResult, setScanResult] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      const [s, q] = await Promise.all([getLiveStatus(), getThreatQueue()])
      setStatus(s)
      setThreats(q.items)
      setMode(q.mode)
      setError(null)
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'The protection service is not reachable.')
    }
  }, [])

  useEffect(() => {
    void refresh()
    const timer = window.setInterval(() => { void refresh() }, POLL)
    return () => window.clearInterval(timer)
  }, [refresh])

  const visible = useMemo(() => threats.filter(t =>
    filter === 'all' ? true : filter === 'open' ? OPEN_STATES.has(t.state) : t.state === filter), [threats, filter])
  const counts = status?.protection.counts ?? {}

  async function changeMode(next: ProtectionMode) {
    try {
      setMode(await setProtectionMode(next))
      setNotice(`Protection mode set to ${MODE_INFO[next].label}.`)
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Could not change the mode.')
    }
  }

  async function act(threat: ThreatEntry, action: ThreatAction) {
    setBusy(threat.id)
    try {
      const updated = await actOnThreat(threat.id, action)
      setThreats(list => list.map(t => (t.id === updated.id ? updated : t)))
      const last = updated.history[updated.history.length - 1]
      setNotice(`${threat.name}: ${last?.note ?? 'done'}`)
      setError(null)
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'The action failed.')
    } finally {
      setBusy(null)
      void refresh()
    }
  }

  async function recoverEverything() {
    try {
      const result = await recoverAll()
      setNotice(result.summary + ' ' + result.results.filter(r => r.status !== 'succeeded').map(r => `${r.name}: ${r.detail}`).join(' '))
      setError(null)
      void refresh()
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Recovery failed.')
    }
  }

  async function scan() {
    const folder = scanFolder || status?.folders[0]?.path || ''
    if (!folder) return
    setScanResult('Scanning…')
    try {
      const result = await scanFolderNow(folder)
      setScanResult(`Scanned ${result.summary.file_count ?? 0} files in ${result.folder}: ${result.flagged.length} flagged.${result.truncated ? ' (Stopped at the file limit.)' : ''}`)
      void refresh()
    } catch (exc) {
      setScanResult(exc instanceof Error ? exc.message : 'Scan failed.')
    }
  }

  return (
    <div>
      <PageHeader
        title="Live Protection"
        subtitle="Real-time decisions on every threat found on this PC, and your controls to override them."
        actions={<>
          <button className="btn" onClick={() => { void recoverEverything() }}>Recover all affected files</button>
          <span className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-semibold ${status?.running ? 'bg-emerald-500/15 text-emerald-300' : 'bg-gray-700 text-gray-300'}`}>
            <span className={`w-2 h-2 rounded-full ${status?.running ? 'bg-emerald-400 animate-pulse' : 'bg-gray-400'}`} />
            {status?.running ? `Protection active · last event ${timeAgo(status.last_event_at)}` : 'Real-time watcher not running'}
          </span>
        </>}
      />
      <PageGuide page="protection" />

      {error ? <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200" role="alert">{error}</div> : null}
      {notice ? (
        <div className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-200 flex justify-between gap-3" role="status">
          <span>{notice}</span><button className="text-emerald-300" onClick={() => setNotice(null)} aria-label="Dismiss">×</button>
        </div>
      ) : null}

      <PausedPrograms />

      <section className="card p-4 mb-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <h2 className="font-semibold text-white">Response mode</h2>
            <p className="text-sm text-gray-400 mt-0.5">{MODE_INFO[mode].help}</p>
          </div>
          <div className="inline-flex rounded-lg border border-gray-600 overflow-hidden" role="radiogroup" aria-label="Response mode">
            {(Object.keys(MODE_INFO) as ProtectionMode[]).map(m => (
              <button key={m} role="radio" aria-checked={mode === m} onClick={() => { void changeMode(m) }}
                className={`px-4 py-2 text-sm font-medium ${mode === m ? 'bg-sky-600 text-white' : 'bg-gray-800 text-gray-300 hover:bg-gray-700'}`}>
                {MODE_INFO[m].label}
              </button>
            ))}
          </div>
        </div>
      </section>

      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 mb-5">
        <Counter label="Files checked" value={status?.files_scanned ?? 0} tone="text-white" />
        <Counter label="Quarantined" value={counts.quarantined ?? 0} tone="text-rose-300" />
        <Counter label="Waiting for you" value={counts.held ?? 0} tone="text-amber-300" />
        <Counter label="Monitoring" value={counts.monitoring ?? 0} tone="text-sky-300" />
        <Counter label="Released" value={counts.released ?? 0} tone="text-emerald-300" />
        <Counter label="Suspicious commands" value={status?.process_sampler.commands_flagged ?? 0} tone="text-violet-300" />
      </div>

      <AlwaysOnCard />
      <DecoyCard />

      <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
        <section>
          <div className="flex flex-wrap gap-2 mb-3">
            {FILTERS.map(f => (
              <button key={f.id} onClick={() => setFilter(f.id)}
                className={`px-3 py-1 rounded-full text-xs font-semibold border ${filter === f.id ? 'bg-sky-600 border-sky-500 text-white' : 'border-gray-600 text-gray-300 hover:bg-gray-700'}`}>
                {f.label}{f.id === 'open' ? ` (${threats.filter(t => OPEN_STATES.has(t.state)).length})` : ''}
              </button>
            ))}
          </div>
          <div className="space-y-3">
            {visible.length === 0 ? (
              <div className="card p-6 text-sm text-gray-400">
                No threats in this view. New suspicious files in the monitored folders appear here within a few seconds, together with the system's decision.
              </div>
            ) : visible.map(t => <ThreatCard key={t.id} threat={t} busy={busy === t.id} onAct={a => { void act(t, a) }} />)}
          </div>
        </section>

        <aside className="space-y-4">
          <section className="card p-4">
            <h2 className="font-semibold text-white mb-2">Watched folders</h2>
            <ul className="space-y-2 text-xs">
              {(status?.folders ?? []).map(f => (
                <li key={f.path} className="flex items-start gap-2">
                  <span className={`mt-1 w-2 h-2 rounded-full shrink-0 ${f.watching ? 'bg-emerald-400' : 'bg-rose-400'}`} />
                  <span className="min-w-0">
                    <span className="block text-gray-200 break-all">{f.path}</span>
                    <span className="text-gray-500">{f.error ?? f.kind}</span>
                  </span>
                </li>
              ))}
            </ul>
            <Link to="/settings" className="inline-block mt-3 text-xs text-sky-300 hover:underline">Change folders in Settings</Link>
          </section>
          <section className="card p-4">
            <h2 className="font-semibold text-white mb-1">Scan a folder now</h2>
            <p className="text-xs text-gray-400 mb-2">Checks every file already in the folder (not just new changes). Threats found go through the same automatic decisions.</p>
            <select className="input w-full text-sm" value={scanFolder} onChange={e => setScanFolder(e.target.value)} aria-label="Folder to scan">
              {(status?.folders ?? []).map(f => <option key={f.path} value={f.path}>{f.path}</option>)}
            </select>
            <button className="btn btn-primary w-full mt-2" onClick={() => { void scan() }}>Scan now</button>
            {scanResult ? <p className="text-xs text-gray-300 mt-2" role="status">{scanResult}</p> : null}
          </section>
          <section className="card p-4 text-xs text-gray-400 space-y-1.5">
            <h2 className="font-semibold text-white text-sm mb-1">How decisions are made</h2>
            <p><span className="text-rose-300 font-semibold">Risk 75-100:</span> quarantined at once (moved to a locked vault, hash recorded).</p>
            <p><span className="text-amber-300 font-semibold">Risk 50-74:</span> held for an administrator.</p>
            <p><span className="text-sky-300 font-semibold">Risk 25-49:</span> monitored and logged.</p>
            <p><span className="text-emerald-300 font-semibold">Benign:</span> released (for example a normal zip or photo).</p>
            <p><span className="text-rose-300 font-semibold">Decoy touched:</span> always risk 100, because nobody should change a decoy file.</p>
            <p><span className="text-rose-300 font-semibold">The program behind it:</span> when the evidence is strong and three or more files are damaged, it is paused and you decide. A plain guess is only shown. Nothing is closed automatically. System programs are never touched.</p>
            <p>Process watcher: {status?.process_sampler.running ? `${status.process_sampler.processes} processes, ${status.process_sampler.command_rules} command rules` : 'not running'}.</p>
          </section>
        </aside>
      </div>
    </div>
  )
}
