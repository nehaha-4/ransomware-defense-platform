import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { getRiskEvents, pingBackend } from '../api'
import { getPreferences, severityForRisk, usePreferences } from '../lib/preferences'
import type { RiskEvent } from '../types'
import { getWatchReport, type ScanResult } from '../lib/scanner'

/**
 * Operator alerting.
 *
 * Polls persisted risk events and the API health endpoint, raises an alert for
 * each NEW risk event at or above the configured threshold, and for API
 * connectivity changes. Alerts are shown as toasts, optionally as desktop
 * notifications with a tone, and kept in an alert history (per browser).
 *
 * Alerts are notifications only; they never trigger a response action.
 */
export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type AlertKind = 'risk' | 'connectivity' | 'system'

export type OperatorAlert = {
  id: string
  kind: AlertKind
  severity: AlertSeverity
  title: string
  message: string
  createdAt: string
  sourceTime?: string | null
  riskEventId?: string
  risk?: number
  hostId?: string
  acknowledged: boolean
  acknowledgedAt?: string | null
  demo?: boolean
}

type AlertContextValue = {
  alerts: OperatorAlert[]
  toasts: OperatorAlert[]
  unreadCount: number
  apiOnline: boolean | null
  lastCheck: string | null
  acknowledge: (id: string) => void
  acknowledgeAll: () => void
  clearHistory: () => void
  dismissToast: (id: string) => void
  raiseTestAlert: () => void
  notifyScan: (result: ScanResult) => void
}

const HISTORY_KEY = 'rdp-alert-history-v1'
const SEEN_KEY = 'rdp-alert-seen-v1'
const CATCH_UP_KEY = 'rdp-alert-catch-up-v283'
const CATCH_UP_MS = 24 * 3_600_000
const MAX_HISTORY = 300
const POLL_MS = 10_000

const AlertContext = createContext<AlertContextValue | null>(null)

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key)
    return raw ? JSON.parse(raw) as T : fallback
  } catch {
    return fallback
  }
}

function writeJson(key: string, value: unknown) {
  try { window.localStorage.setItem(key, JSON.stringify(value)) } catch { /* storage unavailable */ }
}

export function alertFromRiskEvent(event: RiskEvent): OperatorAlert {
  const severity = severityForRisk(event.risk)
  const planes = Array.from(new Set(event.signal_details.map(signal => signal.source)))
  const title = event.contributing_signals.includes('decoy_file_touched') ? 'Decoy file touched: possible ransomware' : planes.includes('filesystem') && planes.length > 1
    ? 'Possible ransomware behaviour'
    : planes.includes('filesystem') ? 'Suspicious file activity'
      : planes.includes('network') ? 'Unusual network activity'
        : planes.includes('host') ? 'Unusual process activity' : 'Elevated risk detected'
  return {
    id: `risk-${event.id}`,
    kind: 'risk',
    severity,
    title,
    message: `Risk ${event.risk}/100 on ${event.host_id}. Signals: ${event.contributing_signals.slice(0, 3).join(', ').replace(/_/g, ' ') || 'none recorded'}${event.contributing_signals.length > 3 ? ', …' : ''}`,
    // When it happened, not when this browser heard about it.
    createdAt: event.timestamp && Number.isFinite(Date.parse(event.timestamp)) ? new Date(event.timestamp).toISOString() : new Date().toISOString(),
    sourceTime: event.timestamp,
    riskEventId: event.id,
    risk: event.risk,
    hostId: event.host_id,
    acknowledged: false,
    demo: event.demo === true,
  }
}

export function alertFromScan(result: ScanResult): OperatorAlert {
  const top = [...result.indicators].sort((a, b) => b.points - a.points).slice(0, 2).map(item => item.title.toLowerCase())
  return {
    id: `scan-${result.id}`,
    kind: 'risk',
    severity: result.severity,
    title: result.source === 'folder' ? 'Suspicious file in watch folder' : 'Suspicious file scanned',
    message: `${result.relative_path ?? result.name}: risk ${result.risk}/100 (${top.join(', ') || result.verdict}).`,
    createdAt: new Date().toISOString(),
    risk: result.risk,
    hostId: 'this computer',
    acknowledged: false,
  }
}

/** Pure selection logic (exported for tests): which events are new and alert-worthy. */
export function selectNewAlertEvents(events: RiskEvent[], seen: Set<string>, threshold: number): RiskEvent[] {
  return events.filter(event => event.risk >= threshold && !seen.has(event.id))
}

/**
 * Events from the last 24 hours that this browser has not turned into an alert yet, for example because they
 * happened while the page was closed. `seen` is null on the first run of this version: older versions marked
 * such events as seen without ever showing them, so only the alert history counts then.
 */
export function selectMissedEvents(events: RiskEvent[], seen: Set<string> | null, historyIds: Set<string>, threshold: number, now = Date.now()): RiskEvent[] {
  return events.filter(event => {
    const time = Date.parse(event.timestamp ?? '')
    return event.risk >= threshold && !event.demo && Number.isFinite(time) && now - time < CATCH_UP_MS
      && !historyIds.has(`risk-${event.id}`) && !seen?.has(event.id)
  })
}

/**
 * The events to add when the page opens. `lastThreshold` is the alert level at the previous opening (null: first run).
 * After the level was lowered, events between the new and the old level were seen but never listed, so they are added.
 */
export function selectCatchUp(events: RiskEvent[], seen: Set<string>, historyIds: Set<string>, threshold: number, lastThreshold: number | null, now = Date.now()): RiskEvent[] {
  const unseen = new Set(selectMissedEvents(events, lastThreshold == null ? null : seen, historyIds, threshold, now))
  return selectMissedEvents(events, null, historyIds, threshold, now)
    .filter(event => unseen.has(event) || (lastThreshold != null && event.risk < lastThreshold))
}

export function mergeAlerts(incoming: OperatorAlert[], current: OperatorAlert[]): OperatorAlert[] {
  const known = new Set(current.map(item => item.id))
  return [...incoming.filter(item => !known.has(item.id)), ...current]
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, MAX_HISTORY)
}

let audioContext: AudioContext | null = null
function playTone(severity: AlertSeverity) {
  try {
    const Ctor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
    if (!Ctor) return
    audioContext = audioContext ?? new Ctor()
    const ctx = audioContext
    const beeps = severity === 'critical' ? 3 : 1
    for (let i = 0; i < beeps; i++) {
      const oscillator = ctx.createOscillator()
      const gain = ctx.createGain()
      oscillator.type = 'sine'
      oscillator.frequency.value = severity === 'critical' ? 880 : 660
      const start = ctx.currentTime + i * 0.22
      gain.gain.setValueAtTime(0.0001, start)
      gain.gain.exponentialRampToValueAtTime(0.18, start + 0.02)
      gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.18)
      oscillator.connect(gain).connect(ctx.destination)
      oscillator.start(start)
      oscillator.stop(start + 0.2)
    }
  } catch {
    /* audio blocked until the user interacts with the page */
  }
}

function desktopNotify(alert: OperatorAlert) {
  try {
    if (!('Notification' in window) || Notification.permission !== 'granted') return
    const notification = new Notification(`[${alert.severity.toUpperCase()}] ${alert.title}`, {
      body: alert.message,
      tag: alert.id,
      requireInteraction: alert.severity === 'critical',
    })
    notification.onclick = () => { window.focus(); notification.close() }
  } catch {
    /* notifications unsupported */
  }
}

export function AlertProvider({ children }: { children: React.ReactNode }) {
  const preferences = usePreferences()
  const [alerts, setAlerts] = useState<OperatorAlert[]>(() => readJson<OperatorAlert[]>(HISTORY_KEY, []))
  const alertsRef = useRef(alerts)
  alertsRef.current = alerts
  const [toasts, setToasts] = useState<OperatorAlert[]>([])
  const [apiOnline, setApiOnline] = useState<boolean | null>(null)
  const [lastCheck, setLastCheck] = useState<string | null>(null)
  const seenRef = useRef<Set<string>>(new Set(readJson<string[]>(SEEN_KEY, [])))
  const primedRef = useRef(false)
  const onlineRef = useRef<boolean | null>(null)
  const seenFilesRef = useRef<Set<string>>(new Set())
  const watchPrimedRef = useRef(false)

  useEffect(() => { writeJson(HISTORY_KEY, alerts.slice(0, MAX_HISTORY)) }, [alerts])

  const push = useCallback((incoming: OperatorAlert[]) => {
    if (incoming.length === 0) return
    setAlerts(current => mergeAlerts(incoming, current))
    // Show at most one new toast per poll and two on screen; the rest stay in the alert history (bell + Alert Center).
    setToasts(current => [...incoming.slice(0, 1), ...current].slice(0, 2))
    const prefs = getPreferences()
    const loudest = incoming.find(item => item.severity === 'critical') ?? incoming.find(item => item.severity === 'high')
    if (prefs.soundEnabled && loudest) playTone(loudest.severity)
    if (prefs.desktopNotifications) incoming.slice(0, 3).forEach(desktopNotify)
  }, [])

  // Re-prime when the data source changes (demo <-> live) so a mode switch
  // does not flood the operator with historical events.
  useEffect(() => { primedRef.current = false }, [preferences.demoMode])

  useEffect(() => {
    let mounted = true
    let inFlight = false
    const check = async () => {
      if (inFlight) return
      inFlight = true
      try {
        const prefs = getPreferences()
        const online = await pingBackend()
        if (!mounted) return
        const previous = onlineRef.current
        onlineRef.current = online
        setApiOnline(online)
        if (prefs.connectivityAlerts && previous !== null && previous !== online) {
          push([{
            id: `conn-${Date.now()}`,
            kind: 'connectivity',
            severity: online ? 'info' : 'high',
            title: online ? 'Backend API reconnected' : 'Backend API unreachable',
            message: online ? 'Live data refresh has resumed.' : 'The dashboard cannot reach the API. Detection results shown may be stale.',
            createdAt: new Date().toISOString(),
            acknowledged: online,
          }])
        }

        if (online || prefs.demoMode) {
          const risks = await getRiskEvents()
          if (!mounted) return
          if (risks.available) {
            const seen = seenRef.current
            if (!primedRef.current) {
              // First load: threats from while the page was closed go quietly into the alert list (no sound, no pop-up).
              if (!prefs.demoMode) {
                const saved = readJson<boolean | number>(CATCH_UP_KEY, false) // `true` was written while the level was 50
                const missed = selectCatchUp(risks.items, seen, new Set(alertsRef.current.map(item => item.id)), prefs.alertThreshold, saved === false ? null : saved === true ? 50 : saved)
                if (missed.length) setAlerts(current => mergeAlerts(missed.map(alertFromRiskEvent), current))
                writeJson(CATCH_UP_KEY, prefs.alertThreshold)
              }
              risks.items.forEach(item => seen.add(item.id))
              primedRef.current = true
            } else {
              const fresh = selectNewAlertEvents(risks.items, seen, prefs.alertThreshold)
              risks.items.forEach(item => seen.add(item.id))
              push(fresh.map(alertFromRiskEvent))
            }
            writeJson(SEEN_KEY, [...seen].slice(-2000))
          }
        }

        // Watch-folder scanner (works with only the API running, no database needed).
        if (online && !prefs.demoMode) {
          const report = await getWatchReport()
          if (mounted && report?.available) {
            const seenFiles = seenFilesRef.current
            const fresh = report.files.filter(file => !seenFiles.has(file.id))
            report.files.forEach(file => seenFiles.add(file.id))
            if (watchPrimedRef.current) {
              const flagged = fresh.filter(file => file.risk >= prefs.alertThreshold)
              // One summary alert for a burst instead of one per file.
              if (flagged.length > 3) {
                const worst = flagged.reduce((a, b) => (b.risk > a.risk ? b : a))
                push([{
                  ...alertFromScan({ ...worst, source: 'folder' }),
                  id: `scan-burst-${Date.now()}`,
                  title: report.summary.burst_detected ? 'Mass encryption burst in watch folder' : 'Multiple suspicious files in watch folder',
                  message: `${flagged.length} new suspicious files (highest risk ${worst.risk}/100), e.g. ${worst.relative_path ?? worst.name}.`,
                }])
              } else {
                push(flagged.map(file => alertFromScan({ ...file, source: 'folder' })))
              }
            }
            watchPrimedRef.current = true
          }
        }
        setLastCheck(new Date().toISOString())
      } finally {
        inFlight = false
      }
    }
    void check()
    const timer = window.setInterval(() => { void check() }, POLL_MS / 2)
    return () => { mounted = false; window.clearInterval(timer) }
  }, [push, preferences.demoMode])

  const acknowledge = useCallback((id: string) => {
    const now = new Date().toISOString()
    setAlerts(current => current.map(item => item.id === id ? { ...item, acknowledged: true, acknowledgedAt: now } : item))
    setToasts(current => current.filter(item => item.id !== id))
  }, [])

  const acknowledgeAll = useCallback(() => {
    const now = new Date().toISOString()
    setAlerts(current => current.map(item => item.acknowledged ? item : { ...item, acknowledged: true, acknowledgedAt: now }))
    setToasts([])
  }, [])

  const clearHistory = useCallback(() => { setAlerts([]); setToasts([]) }, [])
  const dismissToast = useCallback((id: string) => setToasts(current => current.filter(item => item.id !== id)), [])

  const raiseTestAlert = useCallback(() => {
    push([{
      id: `test-${Date.now()}`,
      kind: 'system',
      severity: 'critical',
      title: 'Test alert',
      message: 'This is a test of the operator alert channel (toast, sound and desktop notification).',
      createdAt: new Date().toISOString(),
      acknowledged: false,
    }])
  }, [push])

  const notifyScan = useCallback((result: ScanResult) => {
    if (result.risk >= getPreferences().alertThreshold) push([alertFromScan(result)])
  }, [push])

  const value = useMemo<AlertContextValue>(() => ({
    alerts,
    toasts,
    unreadCount: alerts.filter(item => !item.acknowledged).length,
    apiOnline,
    lastCheck,
    acknowledge,
    acknowledgeAll,
    clearHistory,
    dismissToast,
    raiseTestAlert,
    notifyScan,
  }), [alerts, toasts, apiOnline, lastCheck, acknowledge, acknowledgeAll, clearHistory, dismissToast, raiseTestAlert, notifyScan])

  return <AlertContext.Provider value={value}>{children}</AlertContext.Provider>
}

export function useAlerts(): AlertContextValue {
  const value = useContext(AlertContext)
  if (!value) throw new Error('useAlerts must be used inside <AlertProvider>')
  return value
}
