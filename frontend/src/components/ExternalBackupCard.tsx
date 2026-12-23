import React, { useCallback, useEffect, useState } from 'react'
import {
  checkExternal, chooseExternal, copyExternal, forgetExternal, formatBytes, getExternal, getExternalSuggestions, loadExternal,
  type ExternalStatus, type ExternalSuggestion,
} from '../lib/extras'
import { timeAgo } from '../lib/live'

const JOB: Record<string, string> = { copy: 'Copying', check: 'Checking', load: 'Loading' }

/** Backup & Recovery: a second copy of the clean backups on a USB drive or in a cloud-synced folder. */
export default function ExternalBackupCard() {
  const [status, setStatus] = useState<ExternalStatus | null>(null)
  const [places, setPlaces] = useState<ExternalSuggestion[]>([])
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const configured = status?.configured ?? false

  const load = useCallback(async () => {
    try { setStatus(await getExternal()) } catch { /* the page already reports an unreachable service */ }
  }, [])
  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { void load() }, 3000)
    return () => window.clearInterval(timer)
  }, [load])
  useEffect(() => {
    if (configured) return undefined
    const find = () => { getExternalSuggestions().then(setPlaces).catch(() => undefined) }
    find()
    const timer = window.setInterval(find, 6000)
    return () => window.clearInterval(timer)
  }, [configured])

  async function run(action: () => Promise<string>) {
    setBusy(true)
    try {
      setMessage({ ok: true, text: await action() })
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'The action failed.' })
    } finally {
      setBusy(false)
      void load()
    }
  }
  const choose = (path: string) => run(async () => { await chooseExternal(path); setDraft(''); return 'Saved. The first copy starts within a few seconds.' })
  const working = busy || !!status?.job

  return (
    <section className="card p-4 mb-5" data-testid="external-backup">
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-semibold text-white flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${!configured ? 'bg-gray-500' : status?.connected ? 'bg-emerald-400' : 'bg-amber-400'}`} />
            Second copy: USB drive or cloud folder
          </h2>
          {configured && status ? (
            <p className="text-sm text-gray-300 mt-0.5 break-all">
              {status.kind} · {status.folder}
              <span className="block text-xs text-gray-400">
                {!status.connected ? 'Not connected. New backups are copied when it is plugged in again.'
                  : status.job ? 'Working. Please leave the drive connected.'
                    : `${status.up_to_date ? 'Up to date' : 'New backups are waiting to be copied'}${status.free_bytes != null ? ` · ${formatBytes(status.free_bytes)} free` : ''}`}
                {' · last copy '}{timeAgo(status.last_copy_at)}
                {status.last_check ? ` · last check: ${status.last_check.good} good, ${status.last_check.damaged} damaged, ${status.last_check.missing} missing` : ''}
              </span>
            </p>
          ) : (
            <p className="text-sm text-gray-400 mt-0.5">The backups above are on this PC's own disk. Keep a second copy somewhere else, so one attack or a broken disk cannot take both. It needs about {formatBytes(status?.local_bytes ?? 0)}.</p>
          )}
        </div>
        {configured ? (
          <div className="flex flex-wrap gap-2 shrink-0">
            <button className="btn btn-primary" disabled={working || !status?.connected} onClick={() => { void run(async () => { const r = await copyExternal(); return r.copied ? `Copied ${r.copied} file version(s), ${formatBytes(r.bytes)}.` : 'Already up to date.' }) }}>Copy now</button>
            <button className="btn" disabled={working || !status?.connected} title="Reads every stored file back and compares its SHA-256 hash" onClick={() => { void run(async () => { const r = await checkExternal(); return `${r.good} good, ${r.damaged} damaged, ${r.missing} missing.${r.damaged || r.missing ? ' Press "Copy now" to replace them.' : ''}` }) }}>Check copy</button>
            <button className="btn" disabled={working || !status?.connected} title="For a new or repaired PC: brings back backups that exist only on this copy" onClick={() => { void run(async () => { const r = await loadExternal(); return r.files_added || r.copied ? `Loaded ${r.files_added} file(s) from the external copy.` : 'This PC already has everything on the external copy.' }) }}>Load list from this copy</button>
            <button className="btn" disabled={working} onClick={() => { void run(async () => { await forgetExternal(); return 'Stopped. The files already copied stay where they are.' }) }}>Stop using</button>
          </div>
        ) : null}
      </div>

      {status?.job ? (
        <div className="mt-3 text-xs text-gray-300">
          {JOB[status.job.name] ?? status.job.name} {status.job.done.toLocaleString()} of {status.job.total.toLocaleString()} file versions
          <div className="h-1.5 rounded bg-gray-700 mt-1 overflow-hidden"><div className="h-full bg-sky-500" style={{ width: `${status.job.total ? (status.job.done / status.job.total) * 100 : 100}%` }} /></div>
        </div>
      ) : null}

      {!configured ? (
        <div className="mt-3 space-y-2">
          {places.length ? (
            <div className="flex flex-wrap gap-2">
              {places.map(place => (
                <button key={place.path} className="btn text-xs" disabled={busy} onClick={() => { void choose(place.path) }}>
                  Use {place.kind}: {place.path}{place.free_bytes != null ? ` (${formatBytes(place.free_bytes)} free)` : ''}
                </button>
              ))}
            </div>
          ) : <p className="text-xs text-gray-500">No USB drive or cloud folder found yet. Plug a drive in and it appears here, or type a folder.</p>}
          <div className="flex gap-2 max-w-xl">
            <input className="input flex-1 text-sm" placeholder="E:\ or C:\Users\you\OneDrive" value={draft} onChange={e => setDraft(e.target.value)} aria-label="Folder for the second copy" />
            <button className="btn btn-primary" disabled={busy || !draft.trim()} onClick={() => { void choose(draft.trim()) }}>Use this folder</button>
          </div>
        </div>
      ) : null}

      {configured && status?.connected && !status.job ? (
        <p className="mt-3 text-xs text-gray-400">
          {status.cloud ? 'The cloud app uploads this folder by itself; check that your cloud account has enough space.'
            : status.same_disk ? 'This folder is on the same disk as the originals, so it does not protect against a broken disk. A USB drive or cloud folder is safer.'
              : 'Unplug the drive after copying: ransomware can also reach a drive that stays connected.'}
        </p>
      ) : null}
      {status?.error ? <p className="mt-2 text-xs text-amber-300">{status.error}</p> : null}
      {message ? <p className={`mt-2 text-xs ${message.ok ? 'text-emerald-300' : 'text-rose-300'}`} role="status">{message.text}</p> : null}
    </section>
  )
}
