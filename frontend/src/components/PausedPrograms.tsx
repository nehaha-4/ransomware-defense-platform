import React, { useCallback, useEffect, useState } from 'react'
import { decidePaused, getPaused, timeAgo, type PausedProgram } from '../lib/live'

/** Live Protection: programs that were frozen because they behaved like ransomware, with Resume and Stop. */
export default function PausedPrograms() {
  const [items, setItems] = useState<PausedProgram[]>([])
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setItems(await getPaused()) } catch { /* the page already shows when the service is unreachable */ }
  }, [])
  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { void load() }, 2000)
    return () => window.clearInterval(timer)
  }, [load])

  async function decide(item: PausedProgram, action: 'resume' | 'stop') {
    if (action === 'stop' && !window.confirm(`Close "${item.name}"? Unsaved work in it is lost.`)) return
    setBusy(true)
    try {
      const result = await decidePaused(item.pid, action)
      setItems(result.items)
      setMessage(result.detail)
    } catch (exc) {
      setMessage(exc instanceof Error ? exc.message : 'The action failed.')
    } finally {
      setBusy(false)
    }
  }

  if (!items.length && !message) return null
  return (
    <section className={`card p-4 mb-5 border ${items.length ? 'border-rose-500/60' : 'border-transparent'}`} data-testid="paused-programs">
      {items.length ? (
        <>
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500 animate-pulse" />
            {items.length === 1 ? 'A program is paused' : `${items.length} programs are paused`}
          </h2>
          <p className="text-sm text-gray-400 mt-0.5">It behaved like ransomware, so it was frozen. It cannot change files until you decide.</p>
          <ul className="mt-3 space-y-2">
            {items.map(item => (
              <li key={item.pid} className="rounded bg-rose-500/10 px-3 py-2 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                <div className="min-w-0 text-sm text-rose-100">
                  <span className="font-semibold">{item.name}</span> (PID {item.pid}) · paused {timeAgo(item.paused_at)}
                  <span className="block text-xs text-rose-200/80 break-words">{item.reason} Found by {item.method}.</span>
                  {item.exe ? <span className="block text-xs text-gray-400 break-all">{item.exe}</span> : null}
                </div>
                <div className="flex gap-2 shrink-0">
                  <button className="btn btn-danger" disabled={busy} onClick={() => { void decide(item, 'stop') }}>Stop it</button>
                  <button className="btn" disabled={busy} onClick={() => { void decide(item, 'resume') }} title="It continues where it was and is not paused again until it is closed">I trust it, resume</button>
                </div>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {message ? <p className="mt-2 text-xs text-gray-300" role="status">{message}</p> : null}
    </section>
  )
}
