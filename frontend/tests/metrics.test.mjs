import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'
import path from 'node:path'

let vite
let metrics
let alerts
let demo

before(async () => {
  vite = await createServer({ configFile: path.resolve('vite.config.ts'), server: { middlewareMode: true }, appType: 'custom' })
  metrics = await vite.ssrLoadModule('/src/lib/metrics.ts')
  alerts = await vite.ssrLoadModule('/src/alerts/AlertContext.tsx')
  demo = await vite.ssrLoadModule('/src/lib/demo.ts')
})

after(async () => { await vite?.close() })

const now = new Date('2026-12-02T12:30:00.000Z')
const ev = (id, timestamp, risk, signals = []) => ({
  id, timestamp, risk, host_id: 'h', confidence: 0.5, contributing_signals: signals,
  signal_details: signals.map(signal => ({ signal, source: 'filesystem', evidence: '', weight: 1 })),
  explanation: null, recommended_actions: [],
})

test('hourly risk keeps max and average per hour and ignores old events', () => {
  const buckets = metrics.buildHourlyRisk([
    ev('a', '2026-12-02T12:05:00Z', 80), ev('b', '2026-12-02T12:10:00Z', 40),
    ev('c', '2026-11-30T12:10:00Z', 99), ev('d', 'bad', 99),
  ], now)
  assert.equal(buckets.length, 24)
  const last = buckets[23]
  assert.equal(last.count, 2)
  assert.equal(last.maxRisk, 80)
  assert.equal(last.avgRisk, 60)
  assert.equal(buckets.reduce((sum, b) => sum + b.count, 0), 2)
})

test('daily severity splits findings into bands', () => {
  const days = metrics.buildDailySeverity([ev('a', '2026-12-02T01:00:00Z', 90), ev('b', '2026-12-02T02:00:00Z', 10), ev('c', '2026-12-01T02:00:00Z', 55)], now)
  assert.equal(days[6].critical, 1)
  assert.equal(days[6].low, 1)
  assert.equal(days[5].high, 1)
})

test('signal frequency counts contributing signals', () => {
  const top = metrics.buildSignalFrequency([ev('a', '', 1, ['x_y', 'z']), ev('b', '', 1, ['x_y'])])
  assert.deepEqual(top.map(s => [s.signal, s.count]), [['x_y', 2], ['z', 1]])
  assert.equal(top[0].label, 'X y')
})

test('entropy histogram bins values and flags the high band', () => {
  const bins = metrics.buildEntropyHistogram([0, 4.2, 7.9, 8, null], 7.5)
  assert.equal(bins.length, 16)
  assert.equal(bins[0].count, 1)
  assert.equal(bins[8].count, 1)
  assert.equal(bins[15].count, 2)
  assert.equal(bins[15].high, true)
})

test('time axis shows a few sorted, evenly spaced labels for any range', () => {
  const start = new Date(2026, 11, 25, 0, 25).getTime()
  for (const span of [0, 40_000, 5 * 60_000, 3_600_000, 11 * 3_600_000, 35 * 3_600_000, 5 * 86_400_000, 9 * 86_400_000, 800 * 86_400_000]) {
    // Unsorted input with many points, like normal and high-entropy events together.
    const times = Array.from({ length: 200 }, (_, i) => start + span * ((i * 37) % 200) / 199)
    const axis = metrics.buildTimeAxis(times)
    assert.ok(axis.ticks.length >= 1 && axis.ticks.length <= 8, `${span}: ${axis.ticks.length} ticks`)
    assert.deepEqual(axis.ticks, [...axis.ticks].sort((a, b) => a - b))
    assert.equal(new Set(axis.ticks.map(axis.format)).size, axis.ticks.length)
    assert.ok(axis.ticks.every(t => t >= axis.domain[0] && t <= axis.domain[1]))
  }
  assert.deepEqual(metrics.buildTimeAxis([]).ticks.filter(t => !Number.isFinite(t)), [])
})

test('time axis names the day only when the data covers more than one', () => {
  const at = (day, hour) => new Date(2026, 11, day, hour).getTime()
  const oneDay = metrics.buildTimeAxis([at(25, 9), at(25, 17)])
  const twoDays = metrics.buildTimeAxis([at(25, 9), at(26, 17)])
  assert.ok(!oneDay.format(oneDay.ticks[0]).includes('25'))
  assert.ok(twoDays.format(twoDays.ticks[0]).includes('25'))
})

test('alert selection only returns new events at or above the threshold', () => {
  const seen = new Set(['old'])
  const fresh = alerts.selectNewAlertEvents([ev('old', '', 95), ev('new-high', '', 60), ev('new-low', '', 20)], seen, 50)
  assert.deepEqual(fresh.map(e => e.id), ['new-high'])
  const alert = alerts.alertFromRiskEvent(ev('x', '', 88, ['high_entropy_file_activity']))
  assert.equal(alert.severity, 'critical')
  assert.equal(alert.title, 'Suspicious file activity')
})

test('demo data is deterministic, labelled, and adds new events over time', () => {
  const t = Date.parse('2026-12-02T12:00:00Z')
  const a = demo.demoRiskEvents(t)
  const b = demo.demoRiskEvents(t)
  assert.deepEqual(a.map(e => e.id), b.map(e => e.id))
  assert.ok(a.every(e => e.demo === true))
  const later = demo.demoRiskEvents(t + demo.DEMO_TICK_MS * 3)
  assert.ok(later.some(e => !a.find(x => x.id === e.id)), 'new events should appear')
})
