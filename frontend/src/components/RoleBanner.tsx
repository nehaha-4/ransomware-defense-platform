import React, { useState } from 'react'
import { useRole } from '../lib/role'
import Icon from './Icon'

const KEY = 'rdp-role-banner-collapsed'

/**
 * Makes the difference between the two portals obvious on every page:
 * the Administrator console has full control, the User view is read-only monitoring.
 */
export default function RoleBanner() {
  const role = useRole()
  const [collapsed, setCollapsed] = useState(() => {
    try { return window.localStorage.getItem(`${KEY}-${role}`) !== '0' } catch { return true }
  })
  const toggle = () => {
    const next = !collapsed
    setCollapsed(next)
    try { window.localStorage.setItem(`${KEY}-${role}`, next ? '1' : '0') } catch { /* ignore */ }
  }
  const admin = role === 'admin'
  const tone = admin
    ? 'border-amber-500/40 bg-gradient-to-r from-amber-500/15 via-amber-500/5 to-transparent'
    : 'border-violet-500/40 bg-gradient-to-r from-violet-500/15 via-violet-500/5 to-transparent'
  return (
    <div className={`mb-5 rounded-lg border ${tone} px-4 py-2.5 text-sm`}>
      <div className="flex items-center gap-3">
        <span className={`shrink-0 text-[10px] font-bold tracking-widest px-2 py-0.5 rounded ${admin ? 'bg-amber-500 text-gray-950' : 'bg-violet-500 text-white'}`}>
          {admin ? 'ADMINISTRATOR CONSOLE' : 'USER VIEW · READ-ONLY'}
        </span>
        <span className="text-gray-200 truncate">
          {admin
            ? 'Full control: you can stop threats, quarantine and restore files, recover backups, review audit logs and manage users.'
            : 'Monitoring only: you can watch threats, scan files and read reports. Actions that change the PC need an administrator.'}
        </span>
        <button type="button" onClick={toggle} className="ml-auto shrink-0 text-xs text-gray-400 hover:text-white">{collapsed ? 'What can I do here?' : 'Hide'}</button>
      </div>
      {!collapsed ? (
        <div className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2 text-xs">
          <div>
            <div className="text-gray-400 mb-0.5">{admin ? 'Only administrators can' : 'You can'}</div>
            <ul className="space-y-0.5 text-gray-300">
              {(admin
                ? ['Stop a suspicious program and quarantine files (Live Protection)', 'Approve or block responses (Response & Prevention)', 'Recover files from clean backups (Backup & Recovery)', 'Read the tamper-evident Audit Logs and manage Users & Roles', 'Change alert channels, watched folders and Demo mode']
                : ['See live threats, risk scores and the "Why?" evidence', 'Scan or test a file in the Live Scanner', 'View File Entropy, Host (processes) and Network pages', 'Acknowledge alerts and download PDF reports']
              ).map(item => <li key={item} className="flex gap-1.5"><Icon name="check" className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${admin ? 'text-amber-300' : 'text-violet-300'}`} />{item}</li>)}
            </ul>
          </div>
          <div>
            <div className="text-gray-400 mb-0.5">{admin ? 'Users (analysts) see' : 'Locked in this view (administrator only)'}</div>
            <ul className="space-y-0.5 text-gray-400">
              {(admin
                ? ['A read-only monitoring portal with 9 pages instead of 14', 'No Stop / Quarantine / Recover / Delete buttons', 'No Audit Logs, Users or alert-channel settings']
                : ['Live Protection, Response & Prevention', 'Backup & Recovery, Audit Logs', 'Users & Roles, alert channels, Demo mode']
              ).map(item => <li key={item} className="flex gap-1.5"><Icon name={admin ? 'user' : 'lock'} className="w-3.5 h-3.5 mt-0.5 shrink-0 text-gray-500" />{item}</li>)}
            </ul>
          </div>
        </div>
      ) : null}
    </div>
  )
}
