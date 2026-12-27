import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'
import path from 'node:path'

let vite, engine, ctx, page, metrics
before(async () => {
  vite = await createServer({ configFile: path.resolve('vite.config.ts'), server: { middlewareMode: true }, appType: 'custom' })
  engine = await vite.ssrLoadModule('/src/lib/offlineNegotiation.ts')
  ctx = await vite.ssrLoadModule('/src/alerts/AlertContext.tsx')
  page = await vite.ssrLoadModule('/src/pages/Alerts.tsx')
  metrics = await vite.ssrLoadModule('/src/lib/metrics.ts')
})
after(async () => { await vite?.close() })

const NOW = Date.parse('2026-12-27T16:10:00Z')
const event = (id, at, risk = 60) => ({ id, risk, timestamp: at, host_id: 'PC', contributing_signals: ['ransom_note_detected'], signal_details: [], recommended_actions: [], confidence: 0.5 })

test('threats from while the page was closed become alerts with the time they happened', () => {
  const events = [event('a', '2026-12-27T15:58:46Z'), event('b', '2026-12-27T15:58:31Z', 40), event('c', '2026-12-25T10:00:00Z'), event('d', '2026-12-27T14:00:00Z')]
  assert.deepEqual(ctx.selectMissedEvents(events, new Set(['d']), new Set(), 50, NOW).map(e => e.id), ['a'])
  assert.deepEqual(ctx.selectMissedEvents(events, null, new Set(['risk-d']), 50, NOW).map(e => e.id), ['a'], 'first run ignores the old seen list, not the history')
  const alert = ctx.alertFromRiskEvent(events[0])
  assert.equal(alert.createdAt, '2026-12-27T15:58:46.000Z')
  assert.equal(ctx.mergeAlerts([alert], [alert]).length, 1)
  const timeline = page.buildAlertTimeline([alert], NOW)
  assert.equal(timeline.reduce((sum, bucket) => sum + bucket.high, 0), 1)
  assert.equal(new Date(timeline.at(-1).start).getMinutes(), 0, 'hours start on the hour of this PC')
})

test('time to acknowledge is readable and ignores old alerts', () => {
  const alert = (createdAt, acknowledgedAt) => ({ createdAt, acknowledgedAt, acknowledged: true })
  assert.equal(page.meanAcknowledgeMs([alert('2026-12-02T10:00:00Z', '2026-12-27T10:00:00Z')], NOW), null)
  assert.equal(page.meanAcknowledgeMs([alert('2026-12-27T10:00:00Z', '2026-12-27T10:30:00Z')], NOW), 30 * 60000)
  assert.equal(page.formatDuration(12186 * 60000), '8 d 11 h')
  assert.equal(page.formatDuration(95 * 60000), '1 h 35 min')
})

test('risk chart hours start on the hour of this PC', () => {
  assert.equal(new Date(metrics.buildHourlyRisk([], new Date(NOW))[0].key).getMinutes(), 0)
})

test('analyser: a delivered test file is not answered with another first proof request', () => {
  const result = engine.analyzeOffline('Your test file is decrypted and uploaded to the chat portal. Proof is done. Now we talk about money.')
  assert.match(result.attacker_tactic, /proof delivered/i)
  assert.match(result.recommended_response, /two more files/i)
})

test('analyser: every line the attacker can say is recognised', () => {
  const vars = { price: '$250,000', offer: '$40,000', hours: 48, org: 'City Clinic', group: 'BlackNova', file: 'a.docx', files: 'a.docx and b.xlsx', stakeholders: 'patients', data: 'the data we copied' }
  const missed = []
  for (const [key, bank] of Object.entries(engine.B)) for (const line of Object.values(bank).flat()) {
    const text = line.replace(/\{(\w+)\}/g, (_, name) => String(vars[name] ?? ''))
    if (/No typical/.test(engine.analyzeOffline(text).explanation)) missed.push(`${key}: ${text}`)
  }
  assert.deepEqual(missed, [])
})

test('analyser: different typed statements give different advice', () => {
  const texts = ['Send 2 lakh rupees by tomorrow', 'We will call all your customers', 'We are going to leak everything', 'Call the police and the price doubles', 'hello are you there', 'Special discount if you act now', 'We guarantee we delete the data', ...engine.SAMPLE_STATEMENTS.map(item => item.text)]
  const replies = new Set(texts.map(text => engine.analyzeOffline(text).recommended_response))
  assert.ok(replies.size >= 7, `only ${replies.size} different replies`)
  assert.match(engine.analyzeOffline('xyz').recommended_response, /explain/)
})

test('after the alert level is lowered, medium findings of the last day are added once', () => {
  const events = [event('high', '2026-12-27T15:00:00Z', 60), event('medium', '2026-12-27T15:10:00Z', 30), event('low', '2026-12-27T15:20:00Z', 10), event('old', '2026-12-25T15:00:00Z', 30)]
  const seen = new Set(events.map(e => e.id))
  const ids = (...args) => ctx.selectCatchUp(events, ...args, NOW).map(e => e.id)
  assert.deepEqual(ids(seen, new Set(), 25, 50), ['medium'], 'a high alert that was cleared does not come back')
  assert.deepEqual(ids(seen, new Set(['risk-medium']), 25, 50), [])
  assert.deepEqual(ids(seen, new Set(), 25, 25), [])
  assert.deepEqual(ids(seen, new Set(), 25, null), ['high', 'medium'])
})

test('low-risk files are listed for information, once per file', () => {
  const check = (id, path, risk, minutesAgo) => ({ id, path, name: path, risk, at: NOW / 1000 - minutesAgo * 60, indicators: ['High entropy'], verdict: '' })
  const notes = page.lowRiskNotes([check('1', 'a.jpg', 5, 30), check('2', 'a.jpg', 5, 10), check('3', 'clean.txt', 0, 1), check('4', 'medium.locked', 35, 1), check('5', 'old.jpg', 5, 2000)], NOW)
  assert.deepEqual(notes.map(n => n.id), ['low-2'])
  assert.equal(notes[0].severity, 'low')
  assert.match(notes[0].message, /a\.jpg: risk 5\/100 \(high entropy\)/)
  assert.equal(page.lowRiskNotes(Array.from({ length: 90 }, (_, i) => check(`x${i}`, `f${i}`, 5, 1)), NOW).length, 30)
})
