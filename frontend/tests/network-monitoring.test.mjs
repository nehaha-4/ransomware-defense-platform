import test, { after, before } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'
import path from 'node:path'

let vite
let NetworkMonitoring
let getPacketCaptureStatus
let getPacketCaptureInterfaces
let getCapturedPackets
let getNetworkOverview
let startPacketCapture
let stopPacketCapture

before(async () => {
  vite = await createServer({
    configFile: path.resolve('vite.config.ts'),
    server: { middlewareMode: true },
    appType: 'custom',
  })
  const pageModule = await vite.ssrLoadModule('/src/pages/NetworkMonitoring.tsx')
  const apiModule = await vite.ssrLoadModule('/src/api.ts')
  NetworkMonitoring = pageModule.default
  getPacketCaptureStatus = apiModule.getPacketCaptureStatus
  getPacketCaptureInterfaces = apiModule.getPacketCaptureInterfaces
  getCapturedPackets = apiModule.getCapturedPackets
  getNetworkOverview = apiModule.getNetworkOverview
  startPacketCapture = apiModule.startPacketCapture
  stopPacketCapture = apiModule.stopPacketCapture
})

after(async () => {
  await vite?.close()
})

test('Network Monitoring renders capture and existing socket sections', () => {
  const markup = renderToStaticMarkup(React.createElement(NetworkMonitoring))
  assert.match(markup, /Packet capture status/)
  assert.match(markup, /Start Capture/)
  assert.match(markup, /Stop Capture/)
  assert.match(markup, /Captured packet metadata/)
  assert.match(markup, /Connection monitoring \(psutil\)/)
  assert.match(markup, /Payload capture: disabled/)
  assert.match(markup, /Process attribution/)
  assert.match(markup, /DNS query/)
})

test('packet and socket API clients keep actual packets separate from socket observations', async () => {
  const originalFetch = globalThis.fetch
  const calls = []
  const packet = {
    id: 'real-capture-id',
    timestamp: '2026-10-27T08:00:00+00:00',
    interface: 'fixture0',
    source_ip: '192.0.2.10',
    destination_ip: '198.51.100.20',
    source_port: 45000,
    destination_port: 443,
    protocol: 'TCP',
    network_protocol: 'IPv4',
    transport_protocol: 'TCP',
    packet_length: 60,
    tcp_flags: 'SYN',
    packet_summary: 'TCP 192.0.2.10:45000 -> 198.51.100.20:443',
    dns_query: null,
    dns_query_type: null,
    tls_record_version: null,
    direction: null,
    pid: null,
    process_name: null,
    process_attribution: 'unknown',
  }
  const socket = { id: 'socket-row-id', src_ip: '192.0.2.10', dst_ip: '198.51.100.20', protocol: 'tcp' }
  globalThis.fetch = async (input, init = {}) => {
    calls.push({ path: String(input), method: init.method ?? 'GET', body: init.body })
    const body = String(input).endsWith('/interfaces')
      ? { available: true, readiness: 'Permission required', reason: 'Start the API elevated.', items: ['fixture0'], labels: { fixture0: 'Fixture interface' }, default_interface: 'fixture0', capture_enabled: true }
      : String(input).endsWith('/packets?limit=100')
        ? { available: true, state: 'running', last_update: packet.timestamp, total_packets_received: 1, items: [packet] }
        : String(input).includes('/api/network/overview')
          ? { available: true, state: 'live', items: [socket] }
          : { interface: null, status: 'Stopped', state: 'stopped', readiness: 'Ready', reason: null, packets_received: 0, session_packets_received: 0, parse_errors: 0, capture_errors: 0, started_at: null, packet_rate: 0, payload_capture: false, capture_enabled: true, retained_packet_count: 0, retention_limit: 500, stream_publish_enabled: false, stream_publish_errors: 0, last_packet_at: null }
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const status = await getPacketCaptureStatus()
    const interfaces = await getPacketCaptureInterfaces()
    const packets = await getCapturedPackets(100)
    const overview = await getNetworkOverview()
    await startPacketCapture('interface-1')
    await stopPacketCapture()
    assert.equal(status.status, 'Stopped')
    assert.equal(interfaces.readiness, 'Permission required')
    assert.equal(interfaces.default_interface, 'fixture0')
    assert.deepEqual(packets.items, [packet])
    assert.equal(packets.available, true)
    assert.deepEqual(overview.body.items, [socket])
    assert.notEqual(packets.items[0].id, overview.body.items[0].id)
    assert.deepEqual(calls.map(call => call.method), ['GET', 'GET', 'GET', 'GET', 'POST', 'POST'])
    assert.match(calls[4].path, /\/start$/)
    assert.deepEqual(JSON.parse(calls[4].body), { interface: 'interface-1' })
    assert.match(calls[5].path, /\/stop$/)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('capture controls surface backend permission and driver errors', async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => new Response(JSON.stringify({
    detail: { status: 'Permission required', message: 'Npcap capture needs elevated permission.' },
  }), { status: 503, headers: { 'Content-Type': 'application/json' } })
  try {
    await assert.rejects(startPacketCapture('interface-1'), /elevated permission/)
  } finally {
    globalThis.fetch = originalFetch
  }
})
