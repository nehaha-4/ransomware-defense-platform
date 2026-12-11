import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'
import path from 'node:path'

let vite
let engine
let scenarios

before(async () => {
  vite = await createServer({ configFile: path.resolve('vite.config.ts'), server: { middlewareMode: true }, appType: 'custom' })
  engine = await vite.ssrLoadModule('/src/lib/offlineNegotiation.ts')
  scenarios = await vite.ssrLoadModule('/src/lib/negotiation/scenarios.ts')
})

after(async () => { await vite?.close() })

async function turn(id, content) {
  return engine.streamOffline(`/api/negotiation/sessions/${id}/messages/stream`, { content }, () => {})
}

test('library has varied scenarios and random scenarios differ between runs', () => {
  const library = scenarios.libraryOptions()
  assert.ok(library.length >= 10)
  assert.ok(new Set(library.map(option => option.scenario.persona)).size >= 4)
  const titles = new Set(Array.from({ length: 12 }, () => scenarios.randomScenario().title))
  assert.ok(titles.size >= 4, 'random scenarios should vary')
})

test('custom scenario is built from a free-text idea', () => {
  const scenario = scenarios.buildCustomScenario({ idea: 'A hospital where aggressive attackers stole patient data, want $2 million and give 36 hours' })
  assert.equal(scenario.sector, 'Healthcare')
  assert.equal(scenario.persona, 'aggressive')
  assert.equal(scenario.suspected_exfiltration, true)
  assert.equal(scenario.demand_usd, 2_000_000)
  assert.equal(scenario.deadline_hours, 36)
  assert.equal(scenario.source, 'custom')
})

test('fast engine negotiates: proof, offers, disclosures and scoring', async () => {
  const seed = scenarios.LIBRARY.find(item => item.id === 'factory-line-stop')
  const start = engine.startOfflineSession(scenarios.scenarioFromSeed(seed, 'library', seed.id))
  const id = start.session_id
  assert.equal(start.initial_demand_usd, 800_000)
  let session = await engine.streamOffline(`/api/negotiation/sessions/${id}/opening/stream`, {}, () => {})
  assert.equal(session.messages.length, 1)

  session = await turn(id, 'Before anything else, prove you can decrypt a test file.')
  assert.equal(session.proof_requested, true)
  assert.ok(session.good_moves.includes('Asked the attacker to prove they can decrypt'))

  session = await turn(id, "We can't pay $800,000. The most we could consider is $120,000.")
  assert.ok(session.current_demand_usd < 800_000, 'counter-offer lowers the demand')
  assert.ok(session.current_demand_usd >= 800_000 * 0.45, 'never below the persona floor')
  assert.ok(session.good_moves.includes('Anchored with a low first offer'))

  const before = engine.liveScore(session)
  session = await turn(id, 'Our cyber insurance should cover this.')
  assert.ok(session.risky_disclosures.some(item => item.includes('insurance')))
  assert.ok(engine.liveScore(session) < before, 'risky disclosure lowers the live score')

  const ended = engine.endOffline(id)
  assert.equal(ended.status, 'ended')
  assert.ok(ended.report.grade)
  assert.ok(ended.report.score_breakdown.length >= 3)
  assert.ok(ended.report.recommended_next_steps.length >= 3)
  for (const message of ended.messages) {
    assert.doesNotMatch(message.content, /\b(bc1|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/, 'never produces wallet addresses')
  }
})

test('suggestions and coach tips adapt to the session', async () => {
  const start = engine.startOfflineSession(scenarios.randomScenario())
  await engine.streamOffline(`/api/negotiation/sessions/${start.session_id}/opening/stream`, {}, () => {})
  let session = await turn(start.session_id, 'hello')
  const labels = engine.suggestMoves(session).map(item => item.label)
  assert.ok(labels.includes('Ask for proof of decryption'))
  assert.match(engine.coachTip(session), /proof/i)
  session = await turn(start.session_id, 'Please decrypt one sample file as proof.')
  assert.ok(!engine.suggestMoves(session).map(item => item.label).includes('Ask for proof of decryption'))
})

test('the clock fires an attacker message when the deadline expires', async () => {
  const start = engine.startOfflineSession(scenarios.randomScenario())
  await engine.streamOffline(`/api/negotiation/sessions/${start.session_id}/opening/stream`, {}, () => {})
  // 1 ms per simulated hour: the deadline is already over.
  await new Promise(resolve => setTimeout(resolve, 200))
  const result = engine.offlineTick(start.session_id, 1)
  assert.ok(result)
  assert.match(result.text, /time is up/i)
  assert.equal(result.session.deadline_hours, 24)
  assert.ok(result.session.current_demand_usd > start.current_demand_usd)
})

test('statement analyser recognises extortion tactics', () => {
  const analysis = engine.analyzeOffline('Pay within 24 hours or we email all your customers and publish the data.')
  assert.equal(analysis.severity, 'critical')
  assert.match(analysis.attacker_tactic, /third-party|extortion/i)
})

test('"approve" is not read as a proof request, and an extension is not contradicted', async () => {
  const seed = scenarios.LIBRARY.find(item => item.id === 'hospital-radiology')
  const start = engine.startOfflineSession(scenarios.scenarioFromSeed(seed, 'library', seed.id))
  await engine.streamOffline(`/api/negotiation/sessions/${start.session_id}/opening/stream`, {}, () => {})
  for (let i = 0; i < 6; i++) {
    const session = await turn(start.session_id, 'We need more time, management has to approve.')
    assert.equal(session.proof_requested, false)
    const reply = session.messages[session.messages.length - 1].content
    if (/last extension|hours in total|Take \d+ hours/i.test(reply)) assert.doesNotMatch(reply, /deadline is now/i)
  }
})
