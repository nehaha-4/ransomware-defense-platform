import React from 'react'
import { NavLink } from 'react-router-dom'
import { useAlerts } from '../alerts/AlertContext'
import Icon from './Icon'
import { useRole } from '../lib/role'

type Item = [label: string, to: string, icon: string, adminOnly?: boolean]
const ALL_SECTIONS: Array<{ heading: string; items: Item[] }> = [
  { heading: 'Overview', items: [['Dashboard', '/', 'dashboard'], ['Alert Center', '/alerts', 'bell']] },
  { heading: 'Detection', items: [['Live Scanner', '/scanner', 'activity'], ['Threat Detection', '/detection', 'shield'], ['File Entropy', '/file-monitoring', 'file'], ['Host Monitoring', '/host-monitoring', 'chip'], ['Network Monitoring', '/network', 'network']] },
  { heading: 'Response', items: [['Live Protection', '/protection', 'shield', true], ['Response & Prevention', '/response', 'response', true], ['Backup & Recovery', '/backups', 'archive', true], ['Audit Logs', '/audit', 'audit', true], ['Negotiation Simulator', '/negotiation', 'chat']] },
  { heading: 'System', items: [['Users & Roles', '/users', 'user', true], ['Settings', '/settings', 'settings']] },
]

function sectionsFor(role: string) {
  return ALL_SECTIONS
    .map(section => ({ ...section, items: section.items.filter(item => role === 'admin' || !item[3]) }))
    .filter(section => section.items.length > 0)
}

/** In the User view, administrator pages are listed but locked, so the difference is visible. */
function sectionsWithLocks(role: string) {
  return ALL_SECTIONS.map(section => ({ ...section, items: section.items.map(item => ({ item, locked: role !== 'admin' && Boolean(item[3]) })) }))
}

export default function Sidebar() {
  const { unreadCount } = useAlerts()
  const role = useRole()
  return (
    <aside className="hidden md:block w-60 shrink-0 border-r border-gray-800 bg-gray-950/60 sticky top-16 h-[calc(100vh-4rem)] overflow-y-auto">
      <nav className="p-3 space-y-5" aria-label="Main">
        {sectionsWithLocks(role).map(section => (
          <div key={section.heading}>
            <div className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-gray-500">{section.heading}</div>
            <div className="flex flex-col gap-0.5">
              {section.items.map(({ item: [label, to, icon], locked }) => locked ? (
                <div key={to} title="Administrator only. Sign in as admin to use this page."
                  className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-gray-600 cursor-not-allowed select-none">
                  <Icon name={icon} className="w-4 h-4 shrink-0" />
                  <span className="flex-1">{label}</span>
                  <Icon name="lock" className="w-3.5 h-3.5 shrink-0" />
                </div>
              ) : (
                <NavLink key={to} to={to} end={to === '/'}
                  className={({ isActive }) => `flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${isActive ? (role === 'admin' ? 'bg-amber-500/15 text-amber-100 font-medium' : 'bg-violet-500/15 text-violet-100 font-medium') : 'text-gray-300 hover:bg-white/5 hover:text-white'}`}>
                  <Icon name={icon} className="w-4 h-4 shrink-0" />
                  <span className="flex-1">{label}</span>
                  {to === '/alerts' && unreadCount > 0 ? <span className="text-[10px] font-bold bg-red-600 text-white rounded-full px-1.5 py-0.5">{unreadCount > 99 ? '99+' : unreadCount}</span> : null}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>
      <div className="px-6 py-4 text-[11px] text-gray-500 border-t border-gray-800">
        <span className={role === 'admin' ? 'text-amber-300 font-semibold' : 'text-violet-300 font-semibold'}>{role === 'admin' ? 'Administrator console' : 'User view (read-only)'}</span>
        <span> · v2.8 · Defensive use only</span>
      </div>
    </aside>
  )
}

/** Compact horizontal navigation for small screens. */
export function MobileNav() {
  const SECTIONS = sectionsFor(useRole())
  return (
    <nav className="md:hidden flex gap-1 overflow-x-auto px-3 py-2 border-b border-gray-800 bg-gray-950/60" aria-label="Main">
      {SECTIONS.flatMap(section => section.items).map(([label, to]) => (
        <NavLink key={to} to={to} end={to === '/'}
          className={({ isActive }) => `whitespace-nowrap px-3 py-1.5 rounded-lg text-xs ${isActive ? 'bg-sky-500/15 text-sky-200' : 'text-gray-300'}`}>
          {label}
        </NavLink>
      ))}
    </nav>
  )
}
