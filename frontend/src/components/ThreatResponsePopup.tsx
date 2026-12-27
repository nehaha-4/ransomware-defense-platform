import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { acknowledgeThreatAlert, getThreatCases, restoreThreatFile, threatCaseStream } from '../api'
import type { ThreatResponseCase } from '../types'
import { isDemoMode } from '../lib/preferences'
import { isRecent } from './TableBits'
import ThreatResponseCenter from './ThreatResponseCenter'

const DISMISS_KEY = 'rdp-dismissed-threat-cases'
/** The window shrinks to a small button after this time, so it does not keep covering the page. */
const SHRINK_MS = 12_000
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

function rememberDismissed(ids: string[]) {
  const all = [...new Set([...readDismissed(), ...ids])].slice(-500)
  try { window.localStorage.setItem(DISMISS_KEY, JSON.stringify(all)) } catch { /* storage unavailable */ }
}

/** Only a current case may pop up; older ones stay on the Response & Prevention page. */
function isCurrent(item: ThreatResponseCase): boolean {
  return isRecent(item.detected_at || item.updated_at)
}

function newestVisible(items: ThreatResponseCase[], dismissed: Set<string>): ThreatResponseCase | null {
  return items.find((item) => item.popup_eligible && isCurrent(item) && !dismissed.has(item.incident_id)) ?? null
}

export default function ThreatResponsePopup({ operatorToken }: { operatorToken: string }) {
  const [current, setCurrent] = useState<ThreatResponseCase | null>(null)
  const navigate = useNavigate()
  const location = useLocation()
  const [expanded, setExpanded] = useState(false)
  const [small, setSmall] = useState(false)
  const dismissedRef = useRef(readDismissed())
  const knownRef = useRef(new Map<string, ThreatResponseCase>())

  useEffect(() => {
    let mounted = true
    let primed = false
    let requestInFlight = false
    let source: EventSource | null = null
    const dismissed = dismissedRef.current
    const seenIds = new Set<string>()
    const routedIds = new Set<string>()
    const latestById = knownRef.current
    const apply = (item: ThreatResponseCase, allowNavigation: boolean) => {
      if (!mounted || !item.popup_eligible || !isCurrent(item) || dismissed.has(item.incident_id)) return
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
      const watchingLive = /^\/(alerts|scanner|negotiation|network|protection|detection)/.test(window.location.pathname)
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

  const currentId = current?.incident_id
  useEffect(() => {
    setSmall(false)
    if (!currentId) return
    const timer = window.setTimeout(() => setSmall(true), SHRINK_MS)
    return () => window.clearTimeout(timer)
  }, [currentId])

  // The Response & Prevention page already shows the full case, so the floating copy would only duplicate it.
  if (!current || location.pathname.startsWith('/response')) return null

  const dismiss = () => {
    // Dismissing also covers the other cases known so far, otherwise the next older one would pop up at once.
    const ids = [...new Set([current.incident_id, ...knownRef.current.keys()])]
    ids.forEach(id => dismissedRef.current.add(id))
    rememberDismissed(ids)
    setCurrent(null)
    setExpanded(false)
  }

  if (!expanded && small) {
    return (
      <button type="button" onClick={() => setSmall(false)} aria-label="Show the threat response case"
        className={`fixed bottom-4 right-4 z-40 rounded-full border px-4 py-2 text-xs font-semibold shadow-xl bg-slate-950/95 ${current.risk_score >= 80 ? 'border-red-500/70 text-red-200' : 'border-amber-500/60 text-amber-200'}`}>
        Threat case · risk {current.risk_score}/100
      </button>
    )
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
          <div className="flex gap-2 pt-1 text-xs">
            <Link className="btn btn-primary whitespace-nowrap !px-3" to={`/response?case=${encodeURIComponent(current.incident_id)}`}>Open Response &amp; Prevention</Link>
            <button className="btn whitespace-nowrap !px-3" onClick={() => setExpanded(true)}>Details</button>
            <button className="btn !px-3" onClick={dismiss}>Dismiss</button>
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
