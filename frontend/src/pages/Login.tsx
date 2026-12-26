import React, { useState } from 'react'
import Icon from '../components/Icon'
import { login, LoginError, offlineLogin, type Role } from '../lib/auth'

const ACCOUNTS: Array<{ role: Role; username: string; password: string; title: string; text: string }> = [
  { role: 'admin', username: 'admin', password: 'Admin@123', title: 'Administrator', text: 'Full console: response & prevention, audit logs, attack simulation, users and settings.' },
  { role: 'user', username: 'analyst', password: 'User@123', title: 'User / Analyst', text: 'Monitoring, alerts, file scanning and negotiation training. No response actions.' },
]

export default function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [offline, setOffline] = useState(false)
  const [busy, setBusy] = useState(false)

  const submit = async (event?: React.FormEvent, account?: { username: string; password: string }) => {
    event?.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(account?.username ?? username.trim(), account?.password ?? password)
    } catch (loginError) {
      setError(loginError instanceof Error ? loginError.message : String(loginError))
      setOffline(loginError instanceof LoginError && loginError.offline)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen app-bg text-gray-100 grid lg:grid-cols-2">
      <section className="hidden lg:flex flex-col justify-between p-12 border-r border-gray-800 bg-gradient-to-br from-sky-950/40 via-transparent to-indigo-950/40">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-sky-500 to-indigo-600 grid place-items-center"><Icon name="shield" className="w-6 h-6 text-white" /></div>
          <div className="text-lg font-semibold">Ransomware Defense Platform</div>
        </div>
        <div>
          <h1 className="text-4xl font-semibold leading-tight">Detect ransomware<br />before it spreads.</h1>
          <p className="text-gray-300 mt-4 max-w-md">Entropy analysis, behaviour rules, machine-learning evidence and a policy-gated response workflow in one security operations console.</p>
          <ul className="mt-8 space-y-3 text-sm text-gray-300">
            {['Real-time folder monitoring and file scanning', 'Explainable 0–100 risk scoring with alerts', 'Dry-run response with verified file recovery', 'Role-based access for administrators and analysts'].map(item => (
              <li key={item} className="flex gap-2"><Icon name="check" className="w-4 h-4 text-emerald-400 mt-0.5" />{item}</li>
            ))}
          </ul>
        </div>
        <div className="text-xs text-gray-500">Defensive use only · v2.8</div>
      </section>

      <section className="flex items-center justify-center p-6">
        <div className="w-full max-w-md">
          <h2 className="text-2xl font-semibold">Sign in</h2>
          <p className="text-sm text-gray-400 mt-1">Use your account, or pick a demo account below.</p>
          <form className="mt-6 space-y-4" onSubmit={event => { void submit(event) }}>
            <label className="block">
              <span className="text-sm text-gray-300">Username</span>
              <input className="input w-full mt-1" autoComplete="username" value={username} onChange={event => setUsername(event.target.value)} required />
            </label>
            <label className="block">
              <span className="text-sm text-gray-300">Password</span>
              <input className="input w-full mt-1" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required />
            </label>
            {error ? <div role="alert" className="text-sm text-red-300">{error}</div> : null}
            <button className="btn btn-primary w-full justify-center py-2.5" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
          </form>

          <div className="mt-8 text-xs uppercase tracking-widest text-gray-500">Demo accounts</div>
          <div className="mt-2 grid gap-3">
            {ACCOUNTS.map(account => (
              <button key={account.role} type="button" disabled={busy}
                onClick={() => { void submit(undefined, account) }}
                className="card p-4 text-left hover:border-sky-500/60 transition-colors">
                <div className="flex items-center justify-between">
                  <span className="font-semibold">{account.title}</span>
                  <span className="text-xs text-gray-400 font-mono">{account.username} / {account.password}</span>
                </div>
                <p className="text-xs text-gray-400 mt-1">{account.text}</p>
              </button>
            ))}
          </div>

          {offline ? (
            <div className="mt-6 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 text-sm">
              <div className="font-semibold text-amber-200">The server is not running</div>
              <p className="text-amber-100/90 mt-1">Start the project with <b>start.bat</b> for live detection. You can still present the interface with sample data:</p>
              <div className="flex gap-2 mt-3">
                <button className="btn" onClick={() => offlineLogin('admin')}>Open admin view (demo data)</button>
                <button className="btn" onClick={() => offlineLogin('user')}>Open user view (demo data)</button>
              </div>
            </div>
          ) : null}
        </div>
      </section>
    </div>
  )
}
