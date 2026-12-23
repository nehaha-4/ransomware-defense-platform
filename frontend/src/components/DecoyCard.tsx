import React, { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { getDecoys, placeDecoys, removeDecoys, timeAgo, type DecoyStatus } from '../lib/live'

/** Live Protection: place, watch and re-arm the decoy (canary) files. */
export default function DecoyCard() {
  const [status, setStatus] = useState<DecoyStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  const load = useCallback(async () => {
    try { setStatus(await getDecoys()) } catch { /* the page already shows when the service is unreachable */ }
  }, [])
  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { void load() }, 2000)
    return () => window.clearInterval(timer)
  }, [load])

  async function run(action: () => Promise<DecoyStatus>, done: string) {
    setBusy(true)
    try {
      const next = await action()
      setStatus(next)
      setMessage(next.skipped?.length ? { ok: false, text: next.skipped.join(' ') } : { ok: true, text: done })
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'The action failed.' })
    } finally {
      setBusy(false)
    }
  }

  const items = status?.items ?? []
  const tripped = items.filter(item => item.state === 'tripped')
  const armed = items.length - tripped.length
  const folders = Array.from(new Set(items.map(item => item.folder)))
  const tone = tripped.length ? 'border-rose-500/60' : items.length ? 'border-emerald-500/30' : 'border-transparent'

  return (
    <section className={`card p-4 mb-5 border ${tone}`} data-testid="decoy-card">
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${tripped.length ? 'bg-rose-500 animate-pulse' : items.length ? 'bg-emerald-400' : 'bg-gray-500'}`} />
            Decoy files
            {items.length ? <span className={`text-xs font-semibold ${tripped.length ? 'text-rose-300' : 'text-emerald-300'}`}>{tripped.length ? `${tripped.length} touched` : `${armed} armed`}</span> : null}
          </h2>
          <p className="text-sm text-gray-400 mt-0.5">
            {items.length
              ? 'Nobody should ever change these files, so any change, rename or deletion raises a critical alert within seconds. Opening one does nothing.'
              : `Place ${status?.per_folder ?? 3} harmless decoy documents in each watched folder. Ransomware works through a folder file by file, so it hits a decoy and gives itself away.`}
          </p>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          <button className={`btn ${items.length && !tripped.length ? '' : 'btn-primary'}`} disabled={busy || !status} onClick={() => { void run(placeDecoys, 'Decoy files are in place and armed.') }}>
            {items.length ? 'Re-arm decoys' : 'Place decoy files'}
          </button>
          {items.length ? <button className="btn" disabled={busy} onClick={() => { void run(removeDecoys, 'Decoy files removed.') }}>Remove</button> : null}
        </div>
      </div>
      {tripped.length ? (
        <ul className="mt-3 space-y-1 text-sm" role="alert">
          {tripped.map(item => (
            <li key={item.path} className="rounded bg-rose-500/10 px-3 py-1.5 text-rose-100 break-all">
              <span className="font-semibold">{item.name}</span> · {item.what} · {timeAgo(item.tripped_at)}
              <span className="block text-xs text-rose-200/70">{item.folder}</span>
            </li>
          ))}
          <li className="text-xs text-gray-400">See the alert and evidence on <Link className="text-sky-300 hover:underline" to="/detection">Threat Detection</Link>. Once the cause is clear, press "Re-arm decoys".</li>
        </ul>
      ) : null}
      {items.length ? (
        <details className="mt-3 text-xs text-gray-400">
          <summary className="cursor-pointer text-sky-300">Show the {items.length} decoys in {folders.length} folder{folders.length === 1 ? '' : 's'}</summary>
          <ul className="mt-2 space-y-1">
            {items.map(item => (
              <li key={item.path} className="break-all">
                <span className={item.state === 'tripped' ? 'text-rose-300' : item.available ? 'text-emerald-300' : 'text-amber-300'}>{item.state === 'tripped' ? 'touched' : item.available ? 'armed' : 'folder not found'}</span> · {item.path}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {message && !(message.ok && tripped.length) ? <p className={`mt-2 text-xs ${message.ok ? 'text-emerald-300' : 'text-amber-300'}`} role="status">{message.text}</p> : null}
    </section>
  )
}
