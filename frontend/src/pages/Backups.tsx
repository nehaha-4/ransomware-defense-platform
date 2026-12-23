import React, { useCallback, useEffect, useState } from 'react'
import PageHeader from '../components/PageHeader'
import PageGuide from '../components/PageGuide'
import ExternalBackupCard from '../components/ExternalBackupCard'
import { backupNow, formatBytes, getBackupFiles, getBackupStatus, recoverAll, restoreBackup, type BackupFile, type BackupStatus } from '../lib/extras'
import { timeAgo } from '../lib/live'

export default function Backups() {
  const [status, setStatus] = useState<BackupStatus | null>(null)
  const [files, setFiles] = useState<BackupFile[]>([])
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  const load = useCallback(async () => {
    try {
      setStatus(await getBackupStatus())
      setFiles(await getBackupFiles(query))
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'Backup service unavailable.' })
    }
  }, [query])
  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { void load() }, 4000)
    return () => window.clearInterval(timer)
  }, [load])

  async function run(label: string, action: () => Promise<string>) {
    setBusy(label)
    try {
      setMessage({ ok: true, text: await action() })
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'The action failed.' })
    } finally {
      setBusy(null)
      void load()
    }
  }

  const used = status ? Math.min(100, (status.total_bytes / status.limit_bytes) * 100) : 0
  return (
    <div>
      <PageHeader title="Backup & Recovery" subtitle="Clean copies of the files in your watched folders, and one-click recovery after an attack."
        actions={<>
          <button className="btn" disabled={busy !== null || status?.running} onClick={() => run('backup', async () => {
            const snap = await backupNow()
            return `Backup finished: ${snap.file_count} files protected${snap.skipped_risky ? `, ${snap.skipped_risky} suspicious file(s) left out` : ''}.`
          })}>{busy === 'backup' || status?.running ? 'Backing up…' : 'Back up now'}</button>
          <button className="btn btn-primary" disabled={busy !== null} onClick={() => run('recover', async () => {
            const result = await recoverAll()
            const missing = result.results.filter(r => r.status !== 'succeeded').map(r => `${r.name}: ${r.detail}`)
            return result.summary + (missing.length ? ` ${missing.join(' ')}` : '')
          })}>{busy === 'recover' ? 'Recovering…' : 'Recover all affected files'}</button>
        </>} />
      <PageGuide page="backups" />
      {message ? (
        <div role="status" className={`mb-4 rounded-lg border px-4 py-2 text-sm flex justify-between gap-3 ${message.ok ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-rose-500/40 bg-rose-500/10 text-rose-200'}`}>
          <span>{message.text}</span><button onClick={() => setMessage(null)} aria-label="Dismiss">×</button>
        </div>
      ) : null}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-5">
        <div className="card p-4"><div className="text-xs uppercase tracking-wide text-gray-400">Files protected</div><div className="text-2xl font-bold mt-1 text-emerald-300">{status?.files_protected ?? 0}</div></div>
        <div className="card p-4"><div className="text-xs uppercase tracking-wide text-gray-400">Stored versions</div><div className="text-2xl font-bold mt-1 text-white">{status?.versions ?? 0}</div></div>
        <div className="card p-4"><div className="text-xs uppercase tracking-wide text-gray-400">Last backup</div><div className="text-lg font-bold mt-1 text-white">{timeAgo(status?.last_backup_at)}</div></div>
        <div className="card p-4">
          <div className="text-xs uppercase tracking-wide text-gray-400">Storage used</div>
          <div className="text-lg font-bold mt-1 text-white">{formatBytes(status?.total_bytes ?? 0)}</div>
          <div className="h-1.5 rounded bg-gray-700 mt-2 overflow-hidden"><div className="h-full bg-sky-500" style={{ width: `${used}%` }} /></div>
          <div className="text-[11px] text-gray-500 mt-1">of {formatBytes(status?.limit_bytes ?? 0)}</div>
        </div>
      </div>

      <ExternalBackupCard />

      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <section className="card p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h2 className="font-semibold text-white">Protected files</h2>
            <input className="input text-sm w-64" placeholder="Search by name or folder" value={query} onChange={e => setQuery(e.target.value)} aria-label="Search backed-up files" />
          </div>
          {files.length === 0 ? <p className="text-sm text-gray-400">No files backed up yet. Press "Back up now", or save a file in a watched folder: it is backed up within seconds.</p> : (
            <table className="w-full text-sm">
              <thead className="text-xs text-gray-400 text-left"><tr><th className="py-1">File</th><th>Versions</th><th>Latest copy</th><th>Size</th><th /></tr></thead>
              <tbody>
                {files.map(file => (
                  <React.Fragment key={file.path}>
                    <tr className="border-t border-gray-800 align-top">
                      <td className="py-2">
                        <div className="text-gray-100 break-all">{file.name}{!file.exists ? <span className="ml-2 text-[11px] text-amber-300">missing from folder</span> : null}</div>
                        <div className="text-[11px] text-gray-500 break-all">{file.path}</div>
                      </td>
                      <td className="py-2 tabular-nums">{file.versions}</td>
                      <td className="py-2 text-xs text-gray-300 whitespace-nowrap">{timeAgo(file.latest_at)}</td>
                      <td className="py-2 text-xs text-gray-300">{formatBytes(file.size)}</td>
                      <td className="py-2 text-right whitespace-nowrap">
                        <button className="btn text-xs" disabled={busy !== null} onClick={() => run(file.path, async () => (await restoreBackup(file.path)).detail)}>Restore latest</button>
                        <button className="ml-1 text-xs text-sky-300 hover:underline" onClick={() => setOpen(open === file.path ? null : file.path)}>{open === file.path ? 'Hide' : 'Versions'}</button>
                      </td>
                    </tr>
                    {open === file.path ? (
                      <tr><td colSpan={5} className="pb-3">
                        <ul className="ml-3 space-y-1">
                          {file.history.map(v => (
                            <li key={v.sha256} className="flex flex-wrap items-center gap-3 text-xs text-gray-300">
                              <span className="w-40">{new Date(v.at * 1000).toLocaleString()}</span>
                              <span className="w-16">{formatBytes(v.size)}</span>
                              <span className="font-mono text-gray-500">{v.sha256.slice(0, 16)}…</span>
                              <span className="text-gray-500">{v.reason}</span>
                              <button className="text-sky-300 hover:underline" disabled={busy !== null} onClick={() => run(v.sha256, async () => (await restoreBackup(file.path, v.sha256)).detail)}>Restore this version</button>
                            </li>
                          ))}
                        </ul>
                      </td></tr>
                    ) : null}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          )}
        </section>
        <aside className="space-y-4">
          <section className="card p-4">
            <h2 className="font-semibold text-white mb-2">Snapshots</h2>
            <p className="text-xs text-gray-400 mb-2">A full pass runs at start-up and every {status?.interval_hours ?? 6} hours. Between snapshots every changed file is backed up live.</p>
            <ul className="space-y-2 text-xs">
              {(status?.snapshots ?? []).map(s => (
                <li key={s.id} className="flex justify-between gap-2 border-t border-gray-800 pt-2">
                  <span className="text-gray-300">{new Date(s.created_at * 1000).toLocaleString()}<span className="block text-gray-500">{s.reason}</span></span>
                  <span className="text-right text-gray-300">{s.file_count} files<span className="block text-gray-500">{formatBytes(s.bytes)}{s.skipped_risky ? ` · ${s.skipped_risky} risky skipped` : ''}</span></span>
                </li>
              ))}
              {status && status.snapshots.length === 0 ? <li className="text-gray-500">No snapshots yet.</li> : null}
            </ul>
          </section>
          <section className="card p-4 text-xs text-gray-400 space-y-1.5">
            <h2 className="font-semibold text-white text-sm mb-1">How recovery works</h2>
            <p>Only clean files are copied (rule and ML risk below 50), so an encrypted file never replaces a good copy.</p>
            <p>Each content is stored once by its SHA-256 hash; up to 10 versions per file are kept.</p>
            <p>"Recover all affected files" maps each ransomware file back to its original name (report.pdf.locked → report.pdf), restores the newest clean version and checks the hash.</p>
            <p className="text-gray-500 break-all">Stored in {status?.location}</p>
            {status?.error ? <p className="text-amber-300">{status.error}</p> : null}
          </section>
        </aside>
      </div>
    </div>
  )
}
