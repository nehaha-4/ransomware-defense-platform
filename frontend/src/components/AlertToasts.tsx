import React, { useEffect } from 'react'
import { Link } from 'react-router-dom'
import { useAlerts, type OperatorAlert } from '../alerts/AlertContext'
import { usePreferences } from '../lib/preferences'
import Icon from './Icon'

export const ALERT_STYLE: Record<string, { ring: string; chip: string; icon: string }> = {
  critical: { ring: 'border-red-500/70', chip: 'bg-red-600 text-white', icon: 'text-red-400' },
  high: { ring: 'border-orange-400/70', chip: 'bg-orange-500 text-white', icon: 'text-orange-300' },
  medium: { ring: 'border-amber-400/60', chip: 'bg-amber-400 text-gray-900', icon: 'text-amber-300' },
  low: { ring: 'border-sky-500/60', chip: 'bg-sky-600 text-white', icon: 'text-sky-300' },
  info: { ring: 'border-slate-500/60', chip: 'bg-slate-600 text-white', icon: 'text-slate-300' },
}

function Toast({ alert }: { alert: OperatorAlert }) {
  const { acknowledge, dismissToast } = useAlerts()
  const { toastSeconds } = usePreferences()
  const style = ALERT_STYLE[alert.severity] ?? ALERT_STYLE.info

  useEffect(() => {
    // Every toast hides itself; critical ones stay a little longer. Nothing is lost:
    // the alert stays in the bell menu and the Alert Center until acknowledged.
    const seconds = alert.severity === 'critical' ? Math.max(toastSeconds, 12) : toastSeconds
    const timer = window.setTimeout(() => dismissToast(alert.id), seconds * 1000)
    return () => window.clearTimeout(timer)
  }, [alert.id, alert.severity, toastSeconds, dismissToast])

  return (
    <div role={alert.severity === 'critical' || alert.severity === 'high' ? 'alert' : 'status'}
      className={`toast-enter pointer-events-auto w-full rounded-lg border-l-4 border ${style.ring} bg-gray-900/95 backdrop-blur shadow-xl px-3 py-2`}>
      <div className="flex items-center gap-2">
        <Icon name={alert.kind === 'connectivity' ? 'network' : 'alert'} className={`w-4 h-4 shrink-0 ${style.icon}`} />
        <span className={`text-[9px] font-bold tracking-wider px-1.5 py-0.5 rounded ${style.chip}`}>{alert.severity.toUpperCase()}</span>
        <span className="font-semibold text-xs text-gray-100 truncate flex-1" title={alert.message}>{alert.title}</span>
        <button aria-label="Dismiss" className="text-gray-500 hover:text-gray-200 shrink-0" onClick={() => dismissToast(alert.id)}>
          <Icon name="close" className="w-3.5 h-3.5" />
        </button>
      </div>
      <p className="text-[11px] text-gray-400 mt-0.5 truncate" title={alert.message}>{alert.message}</p>
      <div className="flex items-center gap-3 mt-1 text-[11px]">
        {alert.riskEventId && !alert.demo ? <Link className="text-sky-300 hover:underline" to={`/detection/${alert.riskEventId}`} onClick={() => dismissToast(alert.id)}>Investigate</Link> : null}
        <Link className="text-sky-300 hover:underline" to="/alerts" onClick={() => dismissToast(alert.id)}>Alert center</Link>
        {!alert.acknowledged ? <button className="text-gray-300 hover:text-white" onClick={() => { acknowledge(alert.id); dismissToast(alert.id) }}>Acknowledge</button> : null}
      </div>
    </div>
  )
}

export default function AlertToasts() {
  const { toasts } = useAlerts()
  if (toasts.length === 0) return null
  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col-reverse gap-2 w-[min(320px,calc(100vw-2rem))] pointer-events-none" aria-live="assertive">
      {toasts.map(alert => <Toast key={alert.id} alert={alert} />)}
    </div>
  )
}
