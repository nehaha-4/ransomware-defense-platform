import { useSyncExternalStore } from 'react'

/**
 * Operator preferences for the dashboard. Stored per browser in localStorage
 * (they are UI conveniences, not security policy; the backend policy in
 * config/prevention.yaml is unaffected).
 */
export type Preferences = {
  /** Show generated sample data instead of calling the backend. Clearly labelled in the UI. */
  demoMode: boolean
  /** Minimum risk index (0-100) that raises an operator alert. */
  alertThreshold: number
  /** Play a short tone when a HIGH/CRITICAL alert arrives. */
  soundEnabled: boolean
  /** Use the browser Notification API in addition to in-app toasts. */
  desktopNotifications: boolean
  /** Seconds before a toast hides itself (critical ones stay at least 12 s). Alerts remain in the Alert Center. */
  toastSeconds: number
  /** Raise an alert when the backend API becomes unreachable or recovers. */
  connectivityAlerts: boolean
}

export const DEFAULT_PREFERENCES: Preferences = {
  demoMode: false,
  alertThreshold: 25,
  soundEnabled: true,
  desktopNotifications: false,
  toastSeconds: 8,
  connectivityAlerts: true,
}

const KEY = 'rdp-preferences-v1'
const listeners = new Set<() => void>()
let cache: Preferences | null = null

function clamp(value: unknown, min: number, max: number, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? Math.min(max, Math.max(min, value)) : fallback
}

function sanitize(raw: unknown): Preferences {
  const value = raw && typeof raw === 'object' ? raw as Partial<Preferences> : {}
  return {
    demoMode: value.demoMode === true,
    alertThreshold: clamp(value.alertThreshold, 0, 100, DEFAULT_PREFERENCES.alertThreshold),
    soundEnabled: value.soundEnabled !== false,
    desktopNotifications: value.desktopNotifications === true,
    toastSeconds: clamp(value.toastSeconds, 3, 60, DEFAULT_PREFERENCES.toastSeconds),
    connectivityAlerts: value.connectivityAlerts !== false,
  }
}

export function getPreferences(): Preferences {
  if (cache) return cache
  try {
    const stored = typeof window !== 'undefined' ? window.localStorage.getItem(KEY) : null
    cache = sanitize(stored ? JSON.parse(stored) : {})
    // v2.6: live data is the default. Turn an old Demo-mode setting off once; it can be switched back on in Settings.
    if (typeof window !== 'undefined' && window.localStorage.getItem('rdp-live-default-v26') !== '1') {
      window.localStorage.setItem('rdp-live-default-v26', '1')
      if (cache.demoMode) {
        cache = { ...cache, demoMode: false }
        window.localStorage.setItem(KEY, JSON.stringify(cache))
      }
    }
    // v2.8.3: MEDIUM findings raise alerts too. Lower the old default of 50 once; it can be raised again in Settings.
    if (typeof window !== 'undefined' && window.localStorage.getItem('rdp-medium-alerts-v283') !== '1') {
      window.localStorage.setItem('rdp-medium-alerts-v283', '1')
      if (cache.alertThreshold === 50) {
        cache = { ...cache, alertThreshold: DEFAULT_PREFERENCES.alertThreshold }
        window.localStorage.setItem(KEY, JSON.stringify(cache))
      }
    }
  } catch {
    cache = { ...DEFAULT_PREFERENCES }
  }
  return cache
}

export function setPreferences(update: Partial<Preferences>) {
  cache = sanitize({ ...getPreferences(), ...update })
  try {
    window.localStorage.setItem(KEY, JSON.stringify(cache))
  } catch {
    /* storage unavailable (private window): keep in memory only */
  }
  listeners.forEach(listener => listener())
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

export function usePreferences(): Preferences {
  return useSyncExternalStore(subscribe, getPreferences, getPreferences)
}

export function isDemoMode(): boolean {
  return getPreferences().demoMode
}

/** Severity bands used across the platform (matches config/detection.yaml response thresholds). */
export function severityForRisk(risk: number): 'critical' | 'high' | 'medium' | 'low' {
  return risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low'
}
