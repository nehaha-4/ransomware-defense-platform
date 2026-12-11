import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { createServer } from 'vite'
import path from 'node:path'

let vite
let App
let FileEntropyView
let getFileEntropy
let getRiskEvents
let crossesHighRiskThreshold

before(async () => {
  vite = await createServer({
    configFile: path.resolve('vite.config.ts'),
    server: { middlewareMode: true },
    appType: 'custom',
  })
  const appModule = await vite.ssrLoadModule('/src/App.tsx')
  const pageModule = await vite.ssrLoadModule('/src/pages/FileMonitoring.tsx')
  const apiModule = await vite.ssrLoadModule('/src/api.ts')
  const alertModule = await vite.ssrLoadModule('/src/components/ThreatResponsePopup.tsx')
  getRiskEvents = apiModule.getRiskEvents
  crossesHighRiskThreshold = alertModule.crossesHighRiskThreshold
  App = (props) => React.createElement(appModule.AppShell, { role: 'admin', ...props })
  FileEntropyView = pageModule.FileEntropyView
  getFileEntropy = apiModule.getFileEntropy
})

after(async () => {
  await vite?.close()
})

const viewProps = overrides => ({
  items: [], loading: false, error: null, notice: null, detail: null,
  openId: null, onToggle() {}, onRetry() {}, ...overrides,
})

test('File Entropy sidebar route renders the existing page', () => {
  const markup = renderToStaticMarkup(React.createElement(
    MemoryRouter,
    { initialEntries: ['/file-monitoring'] },
    React.createElement(App),
  ))
  assert.match(markup, /File Entropy Monitoring/)
  assert.match(markup, /Loading file entropy history/)
  assert.match(markup, /href="\/file-monitoring"[\s\S]*?File Entropy/)
})

test('Threat Detection route still renders', () => {
  const markup = renderToStaticMarkup(React.createElement(
    MemoryRouter,
    { initialEntries: ['/detection'] },
    React.createElement(App),
  ))
  assert.match(markup, /Threat Detection/)
  assert.match(markup, /Loading persisted risk events/)
})

test('high-risk alert triggers at 80 and only on a new case or threshold crossing', () => {
  assert.equal(crossesHighRiskThreshold(undefined, 79), false)
  assert.equal(crossesHighRiskThreshold(undefined, 80), true)
  assert.equal(crossesHighRiskThreshold(undefined, 81), true)
  assert.equal(crossesHighRiskThreshold(79, 80), true)
  assert.equal(crossesHighRiskThreshold(80, 81), false)
})

test('Threat Detection risk API normalizes enrichment from its single endpoint', async () => {
  const originalFetch = globalThis.fetch
  let requested = ''
  globalThis.fetch = async input => {
    requested = String(input)
    return new Response(JSON.stringify({
      available: true,
      items: [{
        id: 'risk-1',
        timestamp: '2026-01-01T00:00:00Z',
        host_id: 'host-1',
        risk: 76,
        confidence: 0.8,
        contributing_signals: ['high_entropy_file_activity'],
        signal_details: [],
        explanation: null,
        recommended_actions: ['review_file_activity'],
        classification: 'ransomware-like',
        status: 'investigating',
        ml_prediction: 'suspicious',
      }],
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const result = await getRiskEvents()
    assert.equal(requested, '/api/risk/events?limit=200')
    assert.equal(result.items.length, 1)
    assert.equal(result.items[0].classification, 'ransomware-like')
    assert.equal(result.items[0].status, 'investigating')
    assert.equal(result.items[0].ml_prediction, 'suspicious')
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('Threat Detection accepts an empty real-event response', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({ available: false, items: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
  try {
    const result = await getRiskEvents()
    assert.equal(result.available, false)
    assert.deepEqual(result.items, [])
    assert.equal(result.error, undefined)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('Threat Detection reports API errors and aborts requests on cleanup', async () => {
  const originalFetch = globalThis.fetch
  try {
    globalThis.fetch = async () => new Response('unavailable', { status: 503 })
    const failed = await getRiskEvents()
    assert.equal(failed.available, false)
    assert.equal(failed.error, 'HTTP 503')

    const controller = new AbortController()
    let requestSignal
    globalThis.fetch = async (_input, init) => new Promise((_resolve, reject) => {
      requestSignal = init.signal
      requestSignal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
    })
    const pending = getRiskEvents(controller.signal)
    controller.abort()
    const aborted = await pending
    assert.equal(requestSignal.aborted, true)
    assert.equal(aborted.available, false)
    assert.equal(aborted.error, undefined)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('File Entropy view renders loading and empty states', () => {
  const loading = renderToStaticMarkup(React.createElement(FileEntropyView, viewProps({ loading: true })))
  assert.match(loading, /role="status"/)
  assert.match(loading, /Loading file entropy history/)
  const empty = renderToStaticMarkup(React.createElement(FileEntropyView, viewProps({ detail: 'No file events found.' })))
  assert.match(empty, /No file events found/)
})

test('File Entropy error state exposes a working retry callback', () => {
  let retries = 0
  const props = viewProps({ error: 'API unavailable', onRetry: () => { retries += 1 } })
  const markup = renderToStaticMarkup(React.createElement(FileEntropyView, props))
  assert.match(markup, /role="alert"/)
  assert.match(markup, /API unavailable/)
  assert.match(markup, />Retry</)
  function findRetry(element) {
    if (!element || typeof element !== 'object') return null
    if (element.type === 'button' && element.props.children === 'Retry') return element
    const children = element.props?.children
    for (const child of Array.isArray(children) ? children : [children]) {
      const found = findRetry(child)
      if (found) return found
    }
    return null
  }
  findRetry(FileEntropyView(props)).props.onClick()
  assert.equal(retries, 1)
})

test('File Entropy API calls the expected endpoint and validates response items', async () => {
  const originalFetch = globalThis.fetch
  let requested = ''
  globalThis.fetch = async input => {
    requested = String(input)
    return new Response(JSON.stringify({
      available: true,
      items: [
        {
          id: 'event-1', timestamp: '2026-01-01T00:00:00Z', event: 'write', path: 'C:/simulation/a.txt',
          previous_path: null, extension: 'txt', size_before: null, size_after: 10,
          entropy_before: null, entropy_after: 7.2, entropy_delta: null, measurement_mode: 'exact',
          measurement_error: null, bytes_measured: 10, sample_layout: null, content_sha256: null,
          sensor: 'simulation', host_id: 'simulation:run-1', entropy_scale: '0-8 bits per byte', risk_score: null,
        },
        {
          id: 'event-1', timestamp: '2026-01-01T00:00:00Z', event: 'write', path: 'C:/simulation/a.txt',
          previous_path: null, extension: 'txt', size_before: null, size_after: 10,
          entropy_before: null, entropy_after: 7.2, entropy_delta: null, measurement_mode: 'exact',
          measurement_error: null, bytes_measured: 10, sample_layout: null, content_sha256: null,
          sensor: 'simulation', host_id: 'simulation:run-1', entropy_scale: '0-8 bits per byte', risk_score: null,
        },
        { id: 'malformed', path: 42 },
      ],
      detail: null, notice: null, state: 'ok',
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const result = await getFileEntropy({ pathPrefix: 'C:/simulation' })
    assert.match(requested, /^\/api\/file-entropy\?/)
    assert.match(requested, /path_prefix=C%3A%2Fsimulation/)
    assert.equal(result.available, true)
    assert.equal(result.items.length, 1)
    assert.equal(result.items[0].entropy_after, 7.2)
    assert.match(result.notice, /Ignored 1 malformed file event/)
    assert.match(result.notice, /Ignored 1 duplicate file event/)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('File Entropy API reports HTTP and malformed-response errors safely', async () => {
  const originalFetch = globalThis.fetch
  try {
    globalThis.fetch = async () => new Response('unavailable', { status: 503 })
    const failed = await getFileEntropy()
    assert.equal(failed.available, false)
    assert.match(failed.detail, /HTTP 503/)
    globalThis.fetch = async () => new Response(JSON.stringify({ available: true, items: {} }), { status: 200 })
    const malformed = await getFileEntropy()
    assert.equal(malformed.available, false)
    assert.match(malformed.detail, /invalid response/i)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('user view hides administrator pages', () => {
  const markup = renderToStaticMarkup(React.createElement(
    MemoryRouter,
    { initialEntries: ['/'] },
    React.createElement(App, { role: 'user' }),
  ))
  assert.doesNotMatch(markup, /href="\/response"/)
  assert.doesNotMatch(markup, /href="\/audit"/)
  assert.doesNotMatch(markup, /href="\/users"/)
  assert.match(markup, /href="\/scanner"/)
  assert.match(markup, /User view/)
})

test('admin view shows administrator pages', () => {
  const markup = renderToStaticMarkup(React.createElement(
    MemoryRouter,
    { initialEntries: ['/'] },
    React.createElement(App, { role: 'admin' }),
  ))
  assert.match(markup, /href="\/response"/)
  assert.match(markup, /href="\/users"/)
})
