import React, { useEffect, useState } from 'react'
import { getAlwaysOn, setAutostart, type AlwaysOn } from '../lib/live'

/** Live Protection: runs without a window, starts with Windows, and the state of Windows' own folder shield. */
export default function AlwaysOnCard() {
  const [state, setState] = useState<AlwaysOn | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const load = () => getAlwaysOn().then(setState).catch(() => undefined)
    void load()
    const timer = window.setInterval(load, 15000)
    return () => window.clearInterval(timer)
  }, [])

  async function toggle() {
    if (!state) return
    setBusy(true)
    try {
      setState(await setAutostart(!state.autostart))
      setError(null)
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'The change did not work.')
    } finally {
      setBusy(false)
    }
  }

  if (!state) return null
  const shield = state.controlled_folder_access
  return (
    <section className="card p-4 mb-5 grid gap-4 lg:grid-cols-2" data-testid="always-on-card">
      <div>
        <h2 className="font-semibold text-white flex items-center gap-2">
          <span className={`w-2.5 h-2.5 rounded-full ${state.background ? 'bg-emerald-400' : 'bg-amber-400'}`} />
          Always on
        </h2>
        <p className="text-sm text-gray-400 mt-0.5">
          {state.background
            ? 'Protection runs in the background, without a window, and starts again by itself if it ever crashes. stop.bat turns it off.'
            : 'Protection is running in a window and stops when that window is closed. Close it and double-click start.bat to run it in the background.'}
        </p>
        {state.windows ? (
          <button className={`btn mt-3 ${state.autostart ? '' : 'btn-primary'}`} disabled={busy} onClick={() => { void toggle() }}>
            {state.autostart ? 'Starts with Windows: on (switch off)' : 'Start with Windows'}
          </button>
        ) : null}
        {error ? <p className="mt-2 text-xs text-amber-300" role="alert">{error}</p> : null}
      </div>
      <div>
        <h2 className="font-semibold text-white flex items-center gap-2">
          <span className={`w-2.5 h-2.5 rounded-full ${shield === 'on' ? 'bg-emerald-400' : shield === 'unknown' ? 'bg-gray-500' : 'bg-amber-400'}`} />
          Block changes before they happen
          {shield !== 'unknown' ? <span className="text-xs text-gray-400">Windows shield: {shield === 'audit' ? 'only logging' : shield}</span> : null}
        </h2>
        <p className="text-sm text-gray-400 mt-0.5">
          This platform reacts after a file is touched. Windows has its own shield that blocks unknown programs first. Use both.
        </p>
        <details className="mt-2 text-xs text-gray-400">
          <summary className="cursor-pointer text-sky-300">How to switch it on</summary>
          <ol className="list-decimal pl-5 mt-1 space-y-1">
            <li>Open Windows Security, then "Virus &amp; threat protection".</li>
            <li>Choose "Manage ransomware protection".</li>
            <li>Turn on "Controlled folder access".</li>
            <li>If Windows blocks a program you trust, allow it on the same page ("Allow an app").</li>
            <li>Allow the Python program in this platform's .venv folder too, or it cannot quarantine and restore files.</li>
          </ol>
        </details>
      </div>
    </section>
  )
}
