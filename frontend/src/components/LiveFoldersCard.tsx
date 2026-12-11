import React, { useEffect, useState } from 'react'
import { getLiveStatus, saveLiveFolders, type LiveStatus } from '../lib/live'
import { useRole } from '../lib/role'

/** Settings card: which folders on this PC live protection watches in real time. */
export default function LiveFoldersCard() {
  const role = useRole()
  const [status, setStatus] = useState<LiveStatus | null>(null)
  const [folders, setFolders] = useState<string[]>([])
  const [draft, setDraft] = useState('')
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    getLiveStatus().then(s => {
      setStatus(s)
      setFolders(s.folders.filter(f => f.kind === 'real-time').map(f => f.path))
    }).catch(() => setMessage({ ok: false, text: 'Live protection is not reachable. Start the platform with start.bat.' }))
  }, [])

  const admin = role === 'admin'
  const suggestions = (status?.suggested_folders ?? []).filter(path => !folders.includes(path))

  async function save(next: string[]) {
    setSaving(true)
    try {
      const updated = await saveLiveFolders(next, true)
      setStatus(updated)
      setFolders(updated.folders.filter(f => f.kind === 'real-time').map(f => f.path))
      const problems = updated.folders.filter(f => f.error)
      setMessage(problems.length
        ? { ok: false, text: `Saved, but ${problems.length} folder(s) could not be watched: ${problems.map(p => p.error).join('; ')}` }
        : { ok: true, text: 'Saved. These folders are now watched in real time.' })
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'Could not save the folders.' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="card p-5 lg:col-span-2" data-testid="live-folders">
      <h2 className="text-sm font-semibold mb-1">Live protection: watched folders</h2>
      <p className="text-xs text-gray-400 mb-3">
        New and changed files in these folders are checked within seconds. Pick the folders where people keep their work: that is what ransomware encrypts first.
        The platform's own watch folder is always included. Whole drives and Windows system folders cannot be added.
      </p>
      <ul className="space-y-1.5 mb-3">
        {folders.length === 0 ? <li className="text-xs text-gray-500">No folders selected.</li> : null}
        {folders.map(path => {
          const info = status?.folders.find(f => f.path === path)
          return (
            <li key={path} className="flex items-center gap-2 text-sm">
              <span className={`w-2 h-2 rounded-full ${info?.watching ? 'bg-emerald-400' : 'bg-amber-400'}`} title={info?.watching ? 'Watching' : info?.error ?? 'Not watching yet'} />
              <span className="flex-1 break-all text-gray-200">{path}</span>
              {admin ? <button className="text-xs text-rose-300 hover:underline" disabled={saving} onClick={() => { void save(folders.filter(f => f !== path)) }}>Remove</button> : null}
            </li>
          )
        })}
      </ul>
      {admin ? (
        <>
          <div className="flex gap-2">
            <input className="input flex-1 text-sm" placeholder="Full folder path, e.g. C:\Users\you\Pictures" value={draft} onChange={e => setDraft(e.target.value)} aria-label="Folder to watch" />
            <button className="btn btn-primary" disabled={saving || !draft.trim()} onClick={() => { void save([...folders, draft.trim()]).then(() => setDraft('')) }}>Add</button>
          </div>
          {suggestions.length ? (
            <div className="mt-2 flex flex-wrap gap-2">
              {suggestions.map(path => (
                <button key={path} className="px-2 py-1 rounded border border-gray-600 text-xs text-gray-300 hover:bg-gray-700" disabled={saving} onClick={() => { void save([...folders, path]) }}>+ {path}</button>
              ))}
            </div>
          ) : null}
        </>
      ) : <p className="text-xs text-gray-500">Only an administrator can change the watched folders.</p>}
      {message ? <p className={`text-xs mt-3 ${message.ok ? 'text-emerald-300' : 'text-amber-300'}`} role="status">{message.text}</p> : null}
    </section>
  )
}
