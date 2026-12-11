import React, { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useAlerts } from '../alerts/AlertContext'
import { setPreferences, usePreferences } from '../lib/preferences'
import { logout, useSession } from '../lib/auth'
import Icon from './Icon'
import { useRole } from '../lib/role'
import { ALERT_STYLE } from './AlertToasts'

function timeAgo(iso: string): string {
  const seconds = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`
  return `${Math.round(seconds / 86400)}d ago`
}

function Clock() {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  return <span className="tabular-nums">{now.toLocaleTimeString()}</span>
}

function AlertBell() {
  const { alerts, unreadCount, acknowledge, acknowledgeAll } = useAlerts()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const close = (event: MouseEvent) => { if (ref.current && !ref.current.contains(event.target as Node)) setOpen(false) }
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', escape)
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', escape) }
  }, [open])

  return (
    <div className="relative" ref={ref}>
      <button
        className="relative p-2 rounded-lg text-gray-300 hover:text-white hover:bg-white/5"
        aria-label={`Alerts, ${unreadCount} unacknowledged`}
        aria-expanded={open}
        onClick={() => setOpen(value => !value)}
      >
        <Icon name="bell" className="w-5 h-5" />
        {unreadCount > 0 ? (
          <span className="absolute -top-0.5 -right-0.5 min-w-[1.15rem] h-[1.15rem] px-1 rounded-full bg-red-600 text-[10px] font-bold text-white grid place-items-center pulse-ring">
            {unreadCount > 99 ? '99+' : unreadCount}
          </span>
        ) : null}
      </button>
      {open ? (
        <div className="absolute right-0 mt-2 w-[min(400px,calc(100vw-2rem))] rounded-xl border border-slate-700 bg-gray-900 shadow-2xl z-50 overflow-hidden">
          <div className="flex items-center justify-between px-4 py-3 border-b border-gray-700/70">
            <div className="font-semibold text-sm">Alerts</div>
            <button className="text-xs text-sky-300 hover:underline disabled:text-gray-500 disabled:no-underline" disabled={unreadCount === 0} onClick={acknowledgeAll}>Acknowledge all</button>
          </div>
          <ul className="max-h-96 overflow-auto divide-y divide-gray-800">
            {alerts.slice(0, 8).map(alert => {
              const style = ALERT_STYLE[alert.severity] ?? ALERT_STYLE.info
              return (
                <li key={alert.id} className={`px-4 py-3 text-sm ${alert.acknowledged ? 'opacity-60' : ''}`}>
                  <div className="flex items-center gap-2">
                    <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${style.chip}`}>{alert.severity.toUpperCase()}</span>
                    <span className="font-medium truncate flex-1">{alert.title}</span>
                    <span className="text-xs text-gray-500 shrink-0">{timeAgo(alert.createdAt)}</span>
                  </div>
                  <p className="text-xs text-gray-400 mt-1 line-clamp-2">{alert.message}</p>
                  {!alert.acknowledged ? <button className="text-xs text-gray-300 hover:text-white mt-1" onClick={() => acknowledge(alert.id)}>Acknowledge</button> : null}
                </li>
              )
            })}
            {alerts.length === 0 ? <li className="px-4 py-8 text-center text-sm text-gray-400">No alerts yet. New threats at or above your alert threshold appear here.</li> : null}
          </ul>
          <Link to="/alerts" onClick={() => setOpen(false)} className="block text-center text-sm text-sky-300 hover:bg-white/5 py-2.5 border-t border-gray-700/70">Open alert center</Link>
        </div>
      ) : null}
    </div>
  )
}

function UserMenu() {
  const session = useSession()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (event: MouseEvent) => { if (ref.current && !ref.current.contains(event.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open])
  if (!session) return null
  const { user } = session
  const initials = (user.display_name || user.username).split(/\s+/).map(part => part[0]).join('').slice(0, 2).toUpperCase()
  return (
    <div className="relative" ref={ref}>
      <button className="flex items-center gap-2 pl-1 pr-2 py-1 rounded-lg hover:bg-white/5" onClick={() => setOpen(value => !value)} aria-expanded={open} aria-label="Account menu">
        <span className={`w-8 h-8 rounded-full grid place-items-center text-xs font-bold ${user.role === 'admin' ? 'bg-amber-500 text-gray-950' : 'bg-violet-600'}`}>{initials}</span>
        <span className="hidden md:block text-left leading-tight">
          <span className="block text-xs text-gray-100">{user.username}</span>
          <span className={`block text-[10px] uppercase tracking-wider font-semibold ${user.role === 'admin' ? 'text-amber-300' : 'text-violet-300'}`}>{user.role === 'admin' ? 'Administrator' : 'User · read-only'}</span>
        </span>
      </button>
      {open ? (
        <div className="absolute right-0 mt-2 w-60 rounded-xl border border-slate-700 bg-gray-900 shadow-2xl z-50 py-2 text-sm">
          <div className="px-4 py-2 border-b border-gray-800">
            <div className="font-medium">{user.display_name}</div>
            <div className="text-xs text-gray-400">{user.role === 'admin' ? 'Administrator: full access' : 'User: monitoring and scanning'}{session.offline ? ' · offline demo' : ''}</div>
          </div>
          <Link to="/settings" onClick={() => setOpen(false)} className="flex items-center gap-2 px-4 py-2 hover:bg-white/5"><Icon name="settings" /> Settings</Link>
          {user.role === 'admin' ? <Link to="/users" onClick={() => setOpen(false)} className="flex items-center gap-2 px-4 py-2 hover:bg-white/5"><Icon name="user" /> Users & roles</Link> : null}
          <button onClick={() => { logout(); }} className="w-full flex items-center gap-2 px-4 py-2 hover:bg-white/5 text-red-300"><Icon name="logout" /> Sign out</button>
        </div>
      ) : null}
    </div>
  )
}

export default function Header() {
  const { apiOnline } = useAlerts()
  const role = useRole()
  const { demoMode } = usePreferences()
  const status = apiOnline == null
    ? { label: 'Connecting…', dot: 'bg-gray-400' }
    : apiOnline ? { label: 'Backend online', dot: 'bg-emerald-400' }
      : { label: demoMode ? 'Backend offline (demo data shown)' : 'Backend offline', dot: demoMode ? 'bg-amber-400' : 'bg-red-500' }

  return (
    <header className="sticky top-0 z-30 h-16 border-b border-gray-800 bg-gray-950/85 backdrop-blur">
      <div className={`absolute inset-x-0 top-0 h-0.5 ${role === 'admin' ? 'bg-gradient-to-r from-amber-500 via-amber-400 to-transparent' : 'bg-gradient-to-r from-violet-500 via-violet-400 to-transparent'}`} />
      <div className="h-full px-4 md:px-6 flex items-center justify-between gap-4">
        <Link to="/" className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-sky-500 to-indigo-600 grid place-items-center shadow-lg shadow-sky-900/40">
            <Icon name="shield" className="w-5 h-5 text-white" />
          </div>
          <div className="min-w-0">
            <div className="text-base font-semibold leading-tight truncate">Ransomware Defense Platform</div>
            <div className="text-[11px] text-gray-400 leading-tight hidden sm:block">AI-assisted Security Operations Center</div>
          </div>
        </Link>
        <div className="flex items-center gap-2 md:gap-4 text-xs text-gray-300">
          {demoMode ? (
            <span className="inline-flex items-center rounded-md border border-amber-400/40 bg-amber-400/15 text-amber-300 font-semibold tracking-wide whitespace-nowrap overflow-hidden">
              <span className="px-2 py-1" title="Sample data generated in the browser, not your PC's real activity.">DEMO DATA</span>
              <button
                type="button"
                className="px-2 py-1 border-l border-amber-400/40 bg-amber-400/10 hover:bg-amber-400/25 text-amber-100 font-medium"
                title="Turn Demo mode off and show real live data from this PC"
                onClick={() => setPreferences({ demoMode: false })}
              >
                Switch to live
              </button>
            </span>
          ) : null}
          <span className="hidden md:inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-white/5 border border-gray-700">
            <span className={`w-2 h-2 rounded-full ${status.dot}`} />
            {status.label}
          </span>
          <span className="hidden lg:inline text-gray-400"><Clock /></span>
          <AlertBell />
          <UserMenu />
        </div>
      </div>
    </header>
  )
}
