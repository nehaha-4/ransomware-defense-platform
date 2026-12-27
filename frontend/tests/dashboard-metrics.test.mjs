import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'
import path from 'node:path'

let vite
let buildActivityDays
let buildSeverityCounts
let buildResponseCounts
let buildProtectionCounts

before(async () => {
  vite = await createServer({
    configFile: path.resolve('vite.config.ts'),
    server: { middlewareMode: true },
    appType: 'custom',
  })
  const dashboardModule = await vite.ssrLoadModule('/src/pages/Dashboard.tsx')
  buildActivityDays = dashboardModule.buildActivityDays
  buildSeverityCounts = dashboardModule.buildSeverityCounts
  buildResponseCounts = dashboardModule.buildResponseCounts
  buildProtectionCounts = dashboardModule.buildProtectionCounts
})

after(async () => {
  await vite?.close()
})

const fixedNow = new Date('2026-10-27T14:00:00.000Z')

test('dashboard activity chart buckets actual findings by UTC day', () => {
  const days = buildActivityDays([
    { timestamp: '2026-10-27T03:00:00.000Z' },
    { timestamp: '2026-10-27T22:00:00.000Z' },
    { timestamp: '2026-10-26T23:59:00.000Z' },
    { timestamp: 'not-a-date' },
    { timestamp: '2026-10-19T23:59:00.000Z' },
  ], fixedNow)

  assert.equal(days.length, 7)
  assert.equal(days[5].key, '2026-10-26')
  assert.equal(days[5].count, 1)
  assert.equal(days[6].key, '2026-10-27')
  assert.equal(days[6].count, 2)
  assert.equal(days.reduce((sum, day) => sum + day.count, 0), 3)
})

test('dashboard severity chart counts only findings inside its stated date range', () => {
  const counts = buildSeverityCounts([
    { timestamp: '2026-10-27T02:00:00.000Z', risk: 82 },
    { timestamp: '2026-10-25T02:00:00.000Z', risk: 60 },
    { timestamp: '2026-10-21T02:00:00.000Z', risk: 30 },
    { timestamp: '2026-10-19T23:59:00.000Z', risk: 99 },
    { timestamp: 'bad-date', risk: 99 },
  ], fixedNow)

  assert.deepEqual(counts, [
    { severity: 'critical', count: 1 },
    { severity: 'high', count: 1 },
    { severity: 'medium', count: 1 },
    { severity: 'low', count: 0 },
  ])
})

test('dashboard response chart keeps dry-run and blocked actions distinct', () => {
  const counts = buildResponseCounts([
    { execution_status: 'dry-run only; not executed', policy_result: 'policy allowed action (dry-run)', safeguard_result: '' },
    { execution_status: 'executed successfully', policy_result: '', safeguard_result: '' },
    { execution_status: 'execution failed', policy_result: '', safeguard_result: '' },
    { execution_status: 'not executed', policy_result: 'policy refused action', safeguard_result: '' },
    { execution_status: 'not requested', policy_result: '', safeguard_result: '' },
  ])

  assert.deepEqual(counts, [
    { status: 'Proposed', count: 1 },
    { status: 'Dry-run', count: 1 },
    { status: 'Pending approval', count: 0 },
    { status: 'Succeeded', count: 1 },
    { status: 'Failed', count: 1 },
    { status: 'Blocked', count: 1 },
  ])
})

test('response status shows what Live Protection did with each file', () => {
  const counts = Object.fromEntries(buildProtectionCounts({ quarantined: 5, held: 2, would_quarantine: 1, released: 27 }).map(row => [row.status, row.count]))
  assert.deepEqual(counts, { Quarantined: 5, 'Held for review': 3, Monitoring: 0, 'Released (safe)': 27, Removed: 0 })
})
