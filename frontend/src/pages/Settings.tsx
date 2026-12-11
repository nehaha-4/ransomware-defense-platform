import React, { useEffect, useState } from 'react'
import { getDependencyHealth, getHealth, type DependencyHealth, type HealthPayload } from '../api'
import { useAlerts } from '../alerts/AlertContext'
import PageHeader from '../components/PageHeader'
import { DEFAULT_PREFERENCES, setPreferences, usePreferences } from '../lib/preferences'
import { changePassword, getSystemStatus, type SystemStatus } from '../api'
import { useSession } from '../lib/auth'
import { useRole } from '../lib/role'
import PageGuide from '../components/PageGuide'
import LiveFoldersCard from '../components/LiveFoldersCard'
import NotifyCard from '../components/NotifyCard'

function Toggle({ label, description, checked, onChange }: { label: string; description: string; checked: boolean; onChange: (value: boolean) => void }) {
  return (
    <label className="flex items-start justify-between gap-4 py-3 border-t border-gray-800 first:border-t-0 cursor-pointer">
      <span>
        <span className="block text-sm font-medium text-gray-100">{label}</span>
        <span className="block text-xs text-gray-400 mt-0.5">{description}</span>
      </span>
      <input type="checkbox" className="sr-only peer" checked={checked} onChange={event => onChange(event.target.checked)} />
      <span aria-hidden="true" className="relative mt-1 w-10 h-6 shrink-0 rounded-full bg-gray-700 peer-checked:bg-sky-600 peer-focus-visible:ring-2 peer-focus-visible:ring-sky-400 transition-colors after:content-[''] after:absolute after:top-1 after:left-1 after:w-4 after:h-4 after:rounded-full after:bg-white after:transition-transform peer-checked:after:translate-x-4" />
    </label>
  )
}

const DEP_STYLE: Record<string, string> = {
  reachable: 'text-emerald-300', configured: 'text-emerald-300', not_required: 'text-emerald-300', unreachable: 'text-red-300', not_configured: 'text-amber-300',
}

export default function Settings() {
  const prefs = usePreferences()
  const { raiseTestAlert, apiOnline } = useAlerts()
  const role = useRole()
  const session = useSession()
  const [system, setSystem] = useState<SystemStatus | null>(null)
  const [newPassword, setNewPassword] = useState('')
  const [passwordMessage, setPasswordMessage] = useState<string | null>(null)
  useEffect(() => { void getSystemStatus().then(setSystem) }, [prefs.demoMode])
  const [health, setHealth] = useState<HealthPayload | null>(null)
  const [deps, setDeps] = useState<DependencyHealth | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [permission, setPermission] = useState<string>(() => ('Notification' in window ? Notification.permission : 'unsupported'))

  useEffect(() => {
    let mounted = true
    setLoading(true)
    Promise.all([getHealth().catch(e => { throw e }), getDependencyHealth()])
      .then(([h, d]) => { if (mounted) { setHealth(h); setDeps(d); setError(null) } })
      .catch(e => { if (mounted) setError(e instanceof Error ? e.message : String(e)) })
      .finally(() => { if (mounted) setLoading(false) })
    return () => { mounted = false }
  }, [prefs.demoMode])

  const enableDesktop = async (value: boolean) => {
    if (value && 'Notification' in window && Notification.permission !== 'granted') {
      const result = await Notification.requestPermission()
      setPermission(result)
      if (result !== 'granted') return
    }
    setPreferences({ desktopNotifications: value })
  }

  return (
    <div className="max-w-5xl">
      <PageHeader title="Settings" subtitle="Alert rules, presentation mode and backend status. Preferences are saved in this browser." />
      <PageGuide page="settings" />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <LiveFoldersCard />
        <NotifyCard />
        <section className="card p-5">
          <h2 className="text-sm font-semibold mb-1">Alert rules</h2>
          <p className="text-xs text-gray-400 mb-4">Alerts notify the operator. They never trigger containment; that stays governed by the prevention policy.</p>
          <label className="block text-sm font-medium" htmlFor="threshold">Alert threshold: <span className="tabular-nums text-sky-300">{prefs.alertThreshold}</span> / 100</label>
          <input id="threshold" type="range" min={0} max={100} step={5} value={prefs.alertThreshold}
            onChange={event => setPreferences({ alertThreshold: Number(event.target.value) })} className="w-full mt-2 accent-sky-500" />
          <div className="flex justify-between text-[11px] text-gray-500"><span>0 all findings</span><span>25 MEDIUM</span><span>50 HIGH</span><span>75 CRITICAL</span><span>100</span></div>

          <label className="block text-sm font-medium mt-5" htmlFor="toast">Toast display time: <span className="tabular-nums text-sky-300">{prefs.toastSeconds}s</span></label>
          <input id="toast" type="range" min={3} max={30} value={prefs.toastSeconds}
            onChange={event => setPreferences({ toastSeconds: Number(event.target.value) })} className="w-full mt-2 accent-sky-500" />
          <p className="text-[11px] text-gray-500">Critical alerts stay on screen until dismissed.</p>

          <div className="mt-4">
            <Toggle label="Alert sound" description="Short tone for HIGH alerts, triple tone for CRITICAL." checked={prefs.soundEnabled} onChange={value => setPreferences({ soundEnabled: value })} />
            <Toggle label="Desktop notifications" description={`Browser notifications even when this tab is in the background. Permission: ${permission}.`} checked={prefs.desktopNotifications} onChange={value => { void enableDesktop(value) }} />
            <Toggle label="Connectivity alerts" description="Alert when the backend API goes offline or comes back." checked={prefs.connectivityAlerts} onChange={value => setPreferences({ connectivityAlerts: value })} />
          </div>
          <div className="flex gap-2 mt-4">
            <button className="btn" onClick={raiseTestAlert}>Send test alert</button>
            <button className="btn" onClick={() => setPreferences({ ...DEFAULT_PREFERENCES, demoMode: prefs.demoMode })}>Reset to defaults</button>
          </div>
        </section>

        <section className="card p-5">
          <h2 className="text-sm font-semibold mb-1">Your account</h2>
          <p className="text-xs text-gray-400 mb-3">Signed in as <b>{session?.user.username}</b> ({role === 'admin' ? 'Administrator' : 'User'}).</p>
          {session && !session.offline ? (
            <form className="flex gap-2" onSubmit={event => {
              event.preventDefault()
              changePassword(session.user.username, newPassword)
                .then(() => { setPasswordMessage('Password changed.'); setNewPassword('') })
                .catch(error => setPasswordMessage(error instanceof Error ? error.message : String(error)))
            }}>
              <input className="input flex-1" type="password" placeholder="New password (8+ characters)" minLength={8} value={newPassword} onChange={event => setNewPassword(event.target.value)} required />
              <button className="btn">Change</button>
            </form>
          ) : null}
          {passwordMessage ? <p className="text-xs text-sky-200 mt-2">{passwordMessage}</p> : null}

          {role === 'admin' ? (<>
          <h2 className="text-sm font-semibold mt-6 mb-1">Presentation</h2>
          <Toggle
            label="Demo mode"
            description="Show generated sample data so charts and alerts can be demonstrated without PostgreSQL, Redis or the monitors running. A DEMO DATA badge is shown on every page. New sample threats arrive about every 40 seconds."
            checked={prefs.demoMode}
            onChange={value => setPreferences({ demoMode: value })}
          />
          </>) : null}

          {system ? (
            <>
              <h2 className="text-sm font-semibold mt-6 mb-3">Platform</h2>
              <dl className="grid grid-cols-[9rem_1fr] gap-y-2 text-sm">
                <dt className="text-gray-400">Run mode</dt><dd>{system.mode === 'standalone' ? 'One-click (single process, built-in database)' : 'Distributed (PostgreSQL + Redis + workers)'}</dd>
                <dt className="text-gray-400">Database</dt><dd>{system.database === 'sqlite' ? 'SQLite (data/rdp.db)' : 'PostgreSQL'}</dd>
                {system.detector ? <>
                  <dt className="text-gray-400">Folder detector</dt><dd className={system.detector.running ? 'text-emerald-300' : 'text-red-300'}>{system.detector.running ? `running · every ${system.detector.interval_seconds}s` : 'stopped'}</dd>
                  <dt className="text-gray-400">Watch folder</dt><dd className="break-all">{system.detector.watch_folder}</dd>
                  <dt className="text-gray-400">Tracked / findings</dt><dd>{system.detector.files_tracked} files · {system.detector.findings_recorded} findings this session</dd>
                </> : null}
                <dt className="text-gray-400">Response policy</dt><dd>{system.prevention.dry_run ? 'Dry-run (safe: no host changes)' : 'Enforcement allowed'}</dd>
              </dl>
            </>
          ) : null}

          <h2 className="text-sm font-semibold mt-6 mb-3">Backend status</h2>
          {prefs.demoMode ? (
            <p className="text-xs text-amber-200 mb-3">
              Demo mode is on, so the values below are sample values. Real backend right now: <strong>{apiOnline == null ? 'checking…' : apiOnline ? 'online' : 'offline'}</strong>.
              Turn Demo mode off to see live data from your own computer.
            </p>
          ) : null}
          {loading ? <div className="text-sm text-gray-400">Checking…</div> : error ? (
            <div className="text-sm text-red-300" role="alert">API unreachable: {error}. Start it with <code>uvicorn services.api.app.main:app --port 8000</code>.</div>
          ) : (
            <dl className="grid grid-cols-[9rem_1fr] gap-y-2 text-sm">
              <dt className="text-gray-400">API</dt><dd className="text-emerald-300">{health?.status ?? 'unknown'} · {health?.service}</dd>
              <dt className="text-gray-400">Schema</dt><dd>{health?.schema_version ?? '—'} (expected {health?.expected_schema_version ?? '—'})</dd>
              <dt className="text-gray-400">Prevention</dt><dd>{health?.prevention_dry_run ? 'Dry-run (no host changes)' : 'Enforcement allowed by policy'}</dd>
              <dt className="text-gray-400">Config</dt><dd className="break-all">{health?.config_files_loaded?.length ?? 0} file(s) from {health?.config_dir ?? '—'}</dd>
              {deps ? (['database', 'redis', 'hmac'] as const).map(key => (
                <React.Fragment key={key}>
                  <dt className="text-gray-400">{key === 'database' ? 'PostgreSQL' : key === 'redis' ? 'Redis' : 'HMAC secret'}</dt>
                  <dd className={DEP_STYLE[deps[key].status] ?? ''}>{deps[key].status.replace('_', ' ')}{key !== 'hmac' ? ` · ${deps[key].latency_ms} ms` : ''}{deps[key].detail && deps[key].status !== 'reachable' && deps[key].status !== 'configured' ? <span className="block text-xs text-gray-500">{deps[key].detail}</span> : null}</dd>
                </React.Fragment>
              )) : <><dt className="text-gray-400">Dependencies</dt><dd className="text-gray-500">/health/dependencies not available</dd></>}
            </dl>
          )}
        </section>
      </div>
    </div>
  )
}
