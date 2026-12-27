/** Pure aggregation helpers for the charts (unit-tested in tests/metrics.test.mjs). */
import type { RiskEvent } from '../types'
import { severityForRisk } from './preferences'

const HOUR = 3_600_000
const DAY = 24 * HOUR

export type HourBucket = { key: string; label: string; maxRisk: number | null; avgRisk: number | null; count: number }

/** Max/avg risk per hour for the last `hours` hours (local time labels). */
export function buildHourlyRisk(events: RiskEvent[], now = new Date(), hours = 24): HourBucket[] {
  const end = new Date(now).setMinutes(0, 0, 0) // whole hours on this PC's clock (India is half an hour off UTC hours)
  const buckets = Array.from({ length: hours }, (_, index) => {
    const start = end - (hours - 1 - index) * HOUR
    const date = new Date(start)
    return { start, key: date.toISOString(), label: `${String(date.getHours()).padStart(2, '0')}:00`, sum: 0, max: -1, count: 0 }
  })
  const first = buckets[0].start
  for (const event of events) {
    const ts = Date.parse(event.timestamp)
    if (!Number.isFinite(ts) || ts < first || ts >= end + HOUR) continue
    const bucket = buckets[Math.floor((ts - first) / HOUR)]
    bucket.count += 1
    bucket.sum += event.risk
    bucket.max = Math.max(bucket.max, event.risk)
  }
  return buckets.map(bucket => ({
    key: bucket.key,
    label: bucket.label,
    count: bucket.count,
    maxRisk: bucket.count ? bucket.max : null,
    avgRisk: bucket.count ? Math.round(bucket.sum / bucket.count) : null,
  }))
}

export type DaySeverity = { key: string; label: string; critical: number; high: number; medium: number; low: number; total: number }

/** Findings per UTC day for the last 7 days, split by severity band. */
export function buildDailySeverity(events: RiskEvent[], now = new Date()): DaySeverity[] {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
  const days: DaySeverity[] = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(today - (6 - index) * DAY)
    return {
      key: date.toISOString().slice(0, 10),
      label: date.toLocaleDateString('en', { weekday: 'short', day: 'numeric', timeZone: 'UTC' }),
      critical: 0, high: 0, medium: 0, low: 0, total: 0,
    }
  })
  const byKey = new Map(days.map(day => [day.key, day]))
  for (const event of events) {
    const ts = Date.parse(event.timestamp)
    if (!Number.isFinite(ts)) continue
    const day = byKey.get(new Date(ts).toISOString().slice(0, 10))
    if (!day) continue
    day[severityForRisk(event.risk)] += 1
    day.total += 1
  }
  return days
}

export type SignalCount = { signal: string; label: string; count: number; source: string }

/** How often each detection signal contributed to a finding. */
export function buildSignalFrequency(events: RiskEvent[], limit = 6): SignalCount[] {
  const counts = new Map<string, SignalCount>()
  for (const event of events) {
    for (const signal of event.contributing_signals) {
      const source = event.signal_details.find(detail => detail.signal === signal)?.source ?? 'unknown'
      const entry = counts.get(signal) ?? { signal, label: humanize(signal), count: 0, source }
      entry.count += 1
      counts.set(signal, entry)
    }
  }
  return [...counts.values()].sort((a, b) => b.count - a.count).slice(0, limit)
}

export function humanize(value: string): string {
  const text = value.replace(/_/g, ' ').trim()
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export type EntropyBin = { label: string; from: number; to: number; count: number; high: boolean }

/** Histogram of entropy values (bits/byte) in 0.5-wide bins from 0 to 8. */
export function buildEntropyHistogram(values: Array<number | null>, highThreshold = 7.5): EntropyBin[] {
  const bins: EntropyBin[] = Array.from({ length: 16 }, (_, index) => ({
    label: (index * 0.5).toFixed(1),
    from: index * 0.5,
    to: index * 0.5 + 0.5,
    count: 0,
    high: index * 0.5 >= highThreshold,
  }))
  for (const value of values) {
    if (value == null || !Number.isFinite(value)) continue
    const index = Math.min(15, Math.max(0, Math.floor(value / 0.5)))
    bins[index].count += 1
  }
  return bins
}

const MINUTE = 60_000
const TIME_STEPS = [
  1000, 5000, 15_000, 30_000, MINUTE, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE,
  HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 30 * DAY, 90 * DAY, 365 * DAY,
]

export type TimeAxis = { domain: [number, number]; ticks: number[]; format: (value: number) => string }

/** A time axis with a few round, evenly spaced local times (never one label per data point). */
export function buildTimeAxis(times: number[], maxTicks = 5): TimeAxis {
  const valid = times.filter(Number.isFinite)
  let from = valid.reduce((a, b) => Math.min(a, b), Infinity)
  let to = valid.reduce((a, b) => Math.max(a, b), -Infinity)
  if (valid.length === 0) from = to = 0
  // A small margin keeps the first and last dots off the chart edge.
  const margin = Math.max((to - from) * 0.02, 1000)
  from -= margin
  to += margin

  // Day labels ("25 Dec") are short, so a few more of them fit than full date-and-time labels.
  const step = TIME_STEPS.find(size => (to - from) / size <= (size >= DAY ? maxTicks + 2 : maxTicks)) ?? Math.ceil((to - from) / maxTicks / DAY) * DAY
  const start = new Date(from)
  start.setHours(0, 0, 0, 0)
  const ticks: number[] = []
  if (step >= DAY) {
    for (const day = start; day.getTime() <= to; day.setDate(day.getDate() + step / DAY)) {
      if (day.getTime() >= from) ticks.push(day.getTime())
    }
  } else {
    for (let t = start.getTime() + Math.ceil((from - start.getTime()) / step) * step; t <= to; t += step) ticks.push(t)
  }

  const severalDays = new Date(from).toDateString() !== new Date(to).toDateString()
  const format = (value: number) => {
    const date = new Date(value)
    const day = date.toLocaleDateString([], { day: 'numeric', month: 'short' })
    if (step >= DAY) return day
    const time = date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', ...(step < MINUTE ? { second: '2-digit' } : {}) })
    return severalDays ? `${day}, ${time}` : time
  }
  return { domain: [from, to], ticks, format }
}
