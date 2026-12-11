import { useEffect, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { acknowledgeThreatAlert, getThreatCases, restoreThreatFile, threatCaseStream } from '../api'
import type { ThreatResponseCase } from '../types'
import { isDemoMode } from '../lib/preferences'
import ThreatResponseCenter from './ThreatResponseCenter'

const DISMISS_KEY = 'rdp-dismissed-threat-cases'
export const HIGH_RISK_THRESHOLD = 80

export function crossesHighRiskThreshold(previousRisk: number | undefined, nextRisk: number): boolean {
  return nextRisk >= HIGH_RISK_THRESHOLD && (previousRisk === undefined || previousRisk < HIGH_RISK_THRESHOLD)
}

function readDismissed(): Set<string> {
  try {
    const raw = window.localStorage.getItem(DISMISS_KEY)
    const parsed = raw ? JSON.parse(raw) : []
    return new Set(Array.isArray(parsed) ? parsed.filter((item) => typeof item === 'string') : [])
  } catch {
    return new Set()
  }
}

function rememberDismissed(id: string) {
  const dismissed = readDismissed()
  dismissed.add(id)
  window.localStorage.setItem(DISMISS_KEY, JSON.stringify([...dismissed]))
}

function newestVisible(items: ThreatResponseCase[], dismissed: Set<string>): ThreatResponseCase | null {
  return items.find((item) => item.popup_eligible && !dismissed.has(item.incident_id)) ?? null
}

export default function ThreatResponsePopup({ operatorToken }: { operatorToken: string }) {
  const [current, setCurrent] = useState<ThreatResponseCase | null>(null)
  const navigate = useNavigate()
  const location = useLocation()
  const [expanded, setExpanded] = useState(false)

  useEffect(() => {
    let mounted = true
    let primed = false
    let requestInFlight = false
    let source: EventSource | null = null
    const dismissed = readDismissed()
    const seenIds = new Set<string>()
    const routedIds = new Set<string>()
    const latestById = new Map<string, ThreatResponseCase>()
    const apply = (item: ThreatResponseCase, allowNavigation: boolean) => {
      if (!mounted || !item.popup_eligible || dismissed.has(item.incident_id)) return
      const previous = latestById.get(item.incident_id)
      const previousTime = Date.parse(previous?.updated_at || previous?.detected_at || '')
      const nextTime = Date.parse(item.updated_at || item.detected_at || '')
      if (previous && Number.isFinite(previousTime) && Number.isFinite(nextTime) && nextTime < previousTime) return
      const newlyHighRisk = !seenIds.has(item.incident_id)
        ? crossesHighRiskThreshold(undefined, item.risk_score)
        : crossesHighRiskThreshold(previous?.risk_score, item.risk_score)
      seenIds.add(item.incident_id)
      latestById.set(item.incident_id, item)
      setCurrent((previous) => {
        if (!previous || previous.incident_id === item.incident_id) return item
        const currentTime = Date.parse(previous.updated_at || previous.detected_at || '')
        return Number.isFinite(nextTime) && nextTime >= currentTime ? item : previous
      })
      const watchingLive = /^\/(protection|detection)/.test(window.location.pathname)
      if (allowNavigation && !watchingLive && newlyHighRisk && !routedIds.has(item.incident_id)) {
        routedIds.add(item.incident_id)
        navigate(`/response?case=${encodeURIComponent(item.incident_id)}`)
      }
    }
    const load = async () => {
      if (!mounted || requestInFlight) return
      requestInFlight = true
      try {
        const response = await getThreatCases(true)
        if (!mounted || !response.available) return
        if (!primed) {
          response.items.forEach((item) => {
            seenIds.add(item.incident_id)
            latestById.set(item.incident_id, item)
          })
          const match = newestVisible(response.items, dismissed)
          if (match) setCurrent(match)
          primed = true
          return
        }
        response.items.forEach((item) => apply(item, true))
      } finally {
        requestInFlight = false
      }
    }
    void load().then(() => {
      if (!mounted || isDemoMode()) return
      try {
        source = threatCaseStream()
        source.addEventListener('case', (event) => {
          try {
            apply(JSON.parse((event as MessageEvent).data) as ThreatResponseCase, true)
          } catch (error) {
            console.error('Failed to parse threat response event', error)
          }
        })
      } catch (error) {
        console.error('Threat response stream unavailable', error)
      }
    }).catch((error) => console.error('Failed to initialize threat response alerts', error))
    const poll = window.setInterval(() => { void load().catch((error) => {
      console.error('Failed to refresh threat response alerts', error)
    }) }, 2000)

    return () => {
      mounted = false
      source?.close()
      window.clearInterval(poll)
    }
  }, [navigate])

  // The Response & Prevention page already shows the full case, so the floating copy would only duplicate it.
  if (!current || location.pathname.startsWith('/response')) return null

  const dismiss = () => {
    rememberDismissed(current.incident_id)
    setCurrent(null)
    setExpanded(false)
  }

  if (!expanded) {
    const critical = current.risk_score >= 80
    return (
      <div role="alertdialog" aria-label="High-risk threat" className={`fixed bottom-4 right-4 z-40 w-[min(420px,calc(100vw-2rem))] rounded-xl border shadow-2xl backdrop-blur bg-slate-950/95 ${critical ? 'border-red-500/70' : 'border-amber-500/60'}`}>
        <div className="p-4 space-y-2">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className={`text-[11px] font-semibold tracking-wider uppercase ${critical ? 'text-red-300' : 'text-amber-300'}`}>
                {critical ? 'High-risk threat · operator attention required' : 'Threat response case'}
              </div>
              <div className="mt-1 text-white font-semibold">{current.threat_classification} · risk {current.risk_score}/100</div>
            </div>
            <span className="shrink-0 rounded px-2 py-0.5 text-[11px] font-semibold bg-red-600/90 text-white">{current.severity.toUpperCase()}</span>
          </div>
          <div className="text-xs text-slate-300">Host {current.host_id} · {current.mode_label}</div>
          {current.signals.length > 0 ? (
            <div className="flex flex-wrap gap-1">
              {current.signals.slice(0, 5).map((signal) => (
                <span key={signal} className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">{signal.replace(/_/g, ' ')}</span>
              ))}
            </div>
          ) : null}
          <div className="flex flex-wrap gap-2 pt-1">
            <Link className="btn btn-primary" to={`/response?case=${encodeURIComponent(current.incident_id)}`}>Open Response &amp; Prevention</Link>
            <button className="btn" onClick={() => setExpanded(true)}>Show details</button>
            <button className="btn" onClick={dismiss}>Dismiss</button>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="fixed bottom-4 right-4 z-40 w-[min(720px,calc(100vw-2rem))] max-h-[70vh] overflow-y-auto rounded-xl shadow-2xl pointer-events-auto">
      <div className="flex justify-end p-1"><button className="btn text-xs" onClick={() => setExpanded(false)}>Collapse</button></div>
      <ThreatResponseCenter
        item={current}
        onDismiss={dismiss}
        onAcknowledge={() => {
          void acknowledgeThreatAlert(current.incident_id).then(setCurrent).catch((error) => {
            console.error('Failed to acknowledge alert', error)
          })
        }}
        onRestore={(path) => {
          if (!operatorToken) {
            navigate(`/response?case=${encodeURIComponent(current.incident_id)}`)
            return
          }
          const confirmed = window.confirm(`Restore ${path} from the verified recovery copy? An existing file is left unchanged.`)
          if (!confirmed) return
          void restoreThreatFile(current.incident_id, path, false, operatorToken).then(setCurrent).catch((error) => {
            console.error('Failed to restore file', error)
          })
        }}
      />
    </div>
  )
}
