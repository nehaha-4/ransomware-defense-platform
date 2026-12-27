import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import PageGuide from '../components/PageGuide'
import {
  CapturedPacket,
  CapturedPacketsResponse,
  getCapturedPackets,
  getNetworkOverview,
  getPacketCaptureInterfaces,
  getPacketCaptureStatus,
  getPacketFindings,
  PacketCaptureInterfaces,
  PacketCaptureStatus,
  PacketFinding,
  startPacketCapture,
  stopPacketCapture,
} from '../api'

type SocketRow = {
  id: string
  timestamp: string
  src_ip: string
  src_port: number
  dst_ip: string | null
  dst_port: number | null
  protocol: string
  status: string | null
  pid: number | null
  process_name: string | null
  bytes_sent: number | null
  bytes_recv: number | null
  direction_note: string
}

type SocketFinding = { rule_id: string; summary: string; evidence: string; confidence_note: string }
type Count = { label: string; count: number }

function countBy(items: string[]): Count[] {
  const counts = new Map<string, number>()
  for (const item of items) counts.set(item, (counts.get(item) ?? 0) + 1)
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((left, right) => right.count - left.count)
    .slice(0, 8)
}

function rejectionMessage(reason: unknown, fallback: string): string {
  return reason instanceof Error ? reason.message : fallback
}

function packetRateSeries(packets: CapturedPacket[], now = Date.now()): Count[] {
  const start = Math.floor(now / 1000) - 9
  const values = Array.from({ length: 10 }, (_, index) => ({
    label: new Date((start + index) * 1000).toLocaleTimeString(),
    count: 0,
  }))
  const buckets = new Map<number, Count>(values.map((item, index) => [start + index, item]))
  for (const packet of packets) {
    const timestamp = Date.parse(packet.timestamp)
    if (!Number.isFinite(timestamp)) continue
    const bucket = buckets.get(Math.floor(timestamp / 1000))
    if (bucket) bucket.count += 1
  }
  return values
}

function CountBars({ title, values, emptyText }: { title: string; values: Count[]; emptyText: string }) {
  const max = Math.max(1, ...values.map(item => item.count))
  return (
    <section className="bg-gray-800 border border-gray-700 p-4 rounded-lg min-w-0">
      <h3 className="text-sm font-semibold text-gray-100 mb-3">{title}</h3>
      {values.length === 0 ? <p className="text-sm text-gray-500">{emptyText}</p> : (
        <div className="space-y-2">
          {values.map(item => (
            <div key={item.label} className="grid grid-cols-[minmax(5rem,8rem)_1fr_2rem] items-center gap-2 text-xs">
              <span className="text-gray-300 truncate" title={item.label}>{item.label}</span>
              <div className="h-2 bg-gray-900 rounded overflow-hidden" aria-hidden="true">
                <div className="h-full bg-sky-500" style={{ width: `${item.count / max * 100}%` }} />
              </div>
              <span className="text-right tabular-nums text-gray-200">{item.count}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

function PacketRateChart({ values }: { values: Count[] }) {
  if (!values.some(item => item.count > 0)) {
    return <p className="text-sm text-gray-500">No packet observations in the last 10 seconds.</p>
  }
  const max = Math.max(1, ...values.map(item => item.count))
  return (
    <div className="flex h-24 items-end gap-1" role="img" aria-label="Captured packet count per second over the last ten seconds">
      {values.map(item => (
        <div key={item.label} className="flex min-w-0 flex-1 flex-col items-center justify-end h-full gap-1" title={`${item.label}: ${item.count} packets`}>
          <div className="w-full rounded-t bg-cyan-500" style={{ height: `${Math.max(item.count ? 4 : 0, item.count / max * 76)}%` }} />
          <span className="text-[9px] text-gray-500">{item.label.slice(-2)}</span>
        </div>
      ))}
    </div>
  )
}

const INITIAL_CAPTURE: PacketCaptureStatus = {
  interface: null,
  status: 'Loading',
  state: 'unavailable',
  readiness: 'Unknown',
  reason: null,
  packets_received: 0,
  session_packets_received: 0,
  parse_errors: 0,
  capture_errors: 0,
  started_at: null,
  packet_rate: 0,
  payload_capture: false,
  capture_enabled: false,
  retained_packet_count: 0,
  retention_limit: 500,
  stream_publish_enabled: false,
  stream_publish_errors: 0,
  last_packet_at: null,
}

export default function NetworkMonitoring() {
  const [socketRows, setSocketRows] = useState<SocketRow[]>([])
  const [socketFindings, setSocketFindings] = useState<SocketFinding[]>([])
  const [endpoints, setEndpoints] = useState<Array<{ endpoint: string; count: number }>>([])
  const [socketProtocols, setSocketProtocols] = useState<Record<string, number>>({})
  const [socketCollection, setSocketCollection] = useState<Record<string, unknown> | null>(null)
  const [socketAvailable, setSocketAvailable] = useState<boolean | null>(null)
  const [socketDetail, setSocketDetail] = useState<string | null>(null)
  const [socketNotice, setSocketNotice] = useState<string | null>(null)
  const [socketLastUpdated, setSocketLastUpdated] = useState<string | null>(null)
  const [socketProtocol, setSocketProtocol] = useState('all')

  const [capture, setCapture] = useState<PacketCaptureStatus>(INITIAL_CAPTURE)
  const [interfaces, setInterfaces] = useState<PacketCaptureInterfaces | null>(null)
  const [selectedInterface, setSelectedInterface] = useState('')
  const [packets, setPackets] = useState<CapturedPacket[]>([])
  const [packetCaptureAvailable, setPacketCaptureAvailable] = useState(false)
  const [packetLastUpdated, setPacketLastUpdated] = useState<string | null>(null)
  const [packetFindings, setPacketFindings] = useState<PacketFinding[]>([])
  const [captureError, setCaptureError] = useState<string | null>(null)
  const [captureApiError, setCaptureApiError] = useState<string | null>(null)
  const [captureBusy, setCaptureBusy] = useState(false)
  const [protocolFilter, setProtocolFilter] = useState('all')
  const [addressFilter, setAddressFilter] = useState('')
  const [portFilter, setPortFilter] = useState('')
  const [processFilter, setProcessFilter] = useState('')
  const [suspiciousFilter, setSuspiciousFilter] = useState('all')
  const socketPollInFlight = useRef(false)
  const capturePollInFlight = useRef(false)

  const refreshSockets = useCallback(async () => {
    if (socketPollInFlight.current) return
    socketPollInFlight.current = true
    try {
      const { available, body, detail } = await getNetworkOverview()
      setSocketAvailable(available)
      setSocketDetail(detail)
      setSocketNotice(detail && !available ? detail : null)
      if (body && typeof body === 'object') {
        const items = Array.isArray(body.items) ? body.items as SocketRow[] : []
        setSocketDetail(typeof body.detail === 'string' ? body.detail : detail)
        setSocketNotice(typeof body.notice === 'string' ? body.notice : (available ? null : detail))
        setSocketRows(items)
        setSocketFindings(Array.isArray(body.anomalies) ? body.anomalies as SocketFinding[] : [])
        setEndpoints(Array.isArray(body.top_endpoints) ? body.top_endpoints as Array<{ endpoint: string; count: number }> : [])
        setSocketProtocols(body.protocols && typeof body.protocols === 'object' ? body.protocols as Record<string, number> : {})
        setSocketCollection(body.collection && typeof body.collection === 'object' ? body.collection as Record<string, unknown> : null)
        setSocketLastUpdated(typeof body.last_refresh === 'string' ? body.last_refresh : new Date().toISOString())
      } else {
        setSocketRows([])
        setSocketFindings([])
        setEndpoints([])
        setSocketProtocols({})
        setSocketCollection(null)
        setSocketLastUpdated(null)
      }
    } catch (error) {
      setSocketAvailable(false)
      setSocketDetail(error instanceof Error ? error.message : 'Network monitoring API could not be reached.')
      setSocketNotice(error instanceof Error ? error.message : 'Network monitoring API could not be reached.')
      setSocketRows([])
      setSocketFindings([])
      setEndpoints([])
      setSocketProtocols({})
      setSocketCollection(null)
      setSocketLastUpdated(null)
    } finally {
      socketPollInFlight.current = false
    }
  }, [])

  const refreshCapture = useCallback(async () => {
    if (capturePollInFlight.current) return
    capturePollInFlight.current = true
    try {
      const [statusResult, interfacesResult, packetResult, findingResult] = await Promise.allSettled([
        getPacketCaptureStatus(),
        getPacketCaptureInterfaces(),
        getCapturedPackets(100),
        getPacketFindings(100),
      ])
      const apiErrors: string[] = []
      if (statusResult.status === 'fulfilled') setCapture(statusResult.value)
      else apiErrors.push(rejectionMessage(statusResult.reason, 'Could not load packet-capture status from the API.'))
      if (interfacesResult.status === 'fulfilled') {
        setInterfaces(interfacesResult.value)
        setSelectedInterface(current => current || interfacesResult.value.default_interface || interfacesResult.value.items[0] || '')
      } else {
        setInterfaces(null)
        apiErrors.push(rejectionMessage(interfacesResult.reason, 'Could not load capture interface status from the API.'))
      }
      if (packetResult.status === 'fulfilled') {
        const result: CapturedPacketsResponse = packetResult.value
        setPackets(Array.isArray(result.items) ? result.items : [])
        setPacketCaptureAvailable(result.available)
        setPacketLastUpdated(result.last_update)
      } else {
        setPackets([])
        setPacketCaptureAvailable(false)
        setPacketLastUpdated(null)
        apiErrors.push(rejectionMessage(packetResult.reason, 'Could not load captured packet metadata from the API.'))
      }
      if (findingResult.status === 'fulfilled') setPacketFindings(findingResult.value)
      else {
        setPacketFindings([])
        apiErrors.push(rejectionMessage(findingResult.reason, 'Could not load packet findings from the API.'))
      }
      setCaptureApiError(apiErrors.length ? apiErrors.join(' ') : null)
    } finally {
      capturePollInFlight.current = false
    }
  }, [])

  const refresh = useCallback(() => {
    void refreshSockets()
    void refreshCapture()
  }, [refreshSockets, refreshCapture])

  useEffect(() => {
    let mounted = true
    const load = () => {
      if (mounted) refresh()
    }
    void load()
    const timer = window.setInterval(load, 3000)
    return () => { mounted = false; window.clearInterval(timer) }
  }, [refresh])

  const findingPacketIds = useMemo(
    () => new Set(packetFindings.flatMap(item => item.related_packet_ids)),
    [packetFindings],
  )
  const visiblePackets = useMemo(() => packets.filter(packet => {
    if (protocolFilter !== 'all' && packet.protocol.toLowerCase() !== protocolFilter.toLowerCase()) return false
    const address = addressFilter.trim().toLowerCase()
    if (address && !`${packet.source_ip ?? ''} ${packet.destination_ip ?? ''}`.toLowerCase().includes(address)) return false
    if (portFilter.trim()) {
      const port = Number(portFilter)
      if (!Number.isFinite(port) || packet.source_port !== port && packet.destination_port !== port) return false
    }
    const process = (packet.process_name ?? 'Process unknown').toLowerCase()
    if (processFilter.trim() && !process.includes(processFilter.trim().toLowerCase())) return false
    if (suspiciousFilter === 'yes' && !findingPacketIds.has(packet.id)) return false
    if (suspiciousFilter === 'no' && findingPacketIds.has(packet.id)) return false
    return true
  }), [packets, protocolFilter, addressFilter, portFilter, processFilter, suspiciousFilter, findingPacketIds])

  const packetRate = useMemo(() => packetRateSeries(packets), [packets])
  const packetProtocols = useMemo(() => countBy(packets.map(item => item.protocol)), [packets])
  const destinationPorts = useMemo(
    () => countBy(packets.flatMap(item => item.destination_port == null ? [] : [String(item.destination_port)])),
    [packets],
  )
  const packetEndpoints = useMemo(
    () => countBy(packets.flatMap(item => item.destination_ip ? [`${item.destination_ip}${item.destination_port == null ? '' : `:${item.destination_port}`}`] : [])),
    [packets],
  )
  const findingTimeline = useMemo(
    () => countBy(packetFindings.map(item => new Date(item.timestamp).toLocaleTimeString())),
    [packetFindings],
  )
  const visibleSocketRows = socketRows.filter(row => socketProtocol === 'all' || row.protocol === socketProtocol)
  const socketMaxProtocol = Math.max(1, ...Object.values(socketProtocols))

  const start = async () => {
    setCaptureBusy(true)
    setCaptureError(null)
    try {
      const state = await startPacketCapture(selectedInterface)
      setCapture(state)
      await refreshCapture()
    } catch (error) {
      setCaptureError(error instanceof Error ? error.message : 'Packet capture could not be started.')
      await refreshCapture()
    } finally {
      setCaptureBusy(false)
    }
  }

  const stop = async () => {
    setCaptureBusy(true)
    setCaptureError(null)
    try {
      setCapture(await stopPacketCapture())
      await refreshCapture()
    } catch (error) {
      setCaptureError(error instanceof Error ? error.message : 'Packet capture could not be stopped.')
    } finally {
      setCaptureBusy(false)
    }
  }

  const captureIsRunning = capture.status === 'Running' || capture.status === 'Starting'
  const readiness = interfaces?.readiness ?? capture.readiness
  const captureStatusLabel = capture.state === 'unavailable'
    ? capture.capture_enabled ? capture.readiness : 'Unavailable'
    : capture.status

  return (
    <div className="space-y-5">
      <header>
        <h1 className="page-title">Network Monitoring</h1>
        <p className="text-sm text-gray-400">
          Socket observations use psutil. Packet capture is opt-in, metadata-only, and requires a supported driver and permissions.
        </p>
      </header>
      <PageGuide page="network" />

      <section className="bg-gray-800 border border-gray-700 p-4 rounded-lg space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="font-semibold">Packet capture status</h3>
            <p className="text-sm text-gray-400 mt-1">
              {captureIsRunning && capture.session_packets_received === 0
                ? 'Capture listener is running; no packets have been observed yet.'
                : capture.status === 'Running'
                  ? 'Capture listener is running and has observed packet metadata.'
                  : capture.reason ?? 'Packet capture has not been started.'}
            </p>
          </div>
          <span className={`px-2 py-1 rounded text-xs font-semibold ${captureIsRunning ? 'bg-green-900 text-green-200' : 'bg-gray-700 text-gray-200'}`}>
            {captureStatusLabel}
          </span>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-sm">
          <div><span className="text-gray-500">Interface</span><div className="text-gray-100 break-all">{capture.interface ?? 'Not selected'}</div></div>
          <div><span className="text-gray-500">Total packets captured</span><div className="text-gray-100 tabular-nums">{capture.packets_received}</div></div>
          <div><span className="text-gray-500">Packets this session</span><div className="text-gray-100 tabular-nums">{capture.session_packets_received}</div></div>
          <div><span className="text-gray-500">Packet rate</span><div className="text-gray-100 tabular-nums">{capture.packet_rate} / sec</div></div>
          <div><span className="text-gray-500">Started</span><div className="text-gray-100">{capture.started_at ? new Date(capture.started_at).toLocaleTimeString() : '—'}</div></div>
        </div>
        <div className="text-xs text-gray-400">
          Readiness: {readiness} ·           Retained metadata: {capture.retained_packet_count}/{capture.retention_limit} · Parse errors: {capture.parse_errors} · Capture errors: {capture.capture_errors} · Signed stream: {capture.stream_publish_enabled ? `configured (${capture.stream_publish_errors} publish errors)` : 'unavailable; metadata stays local'} · Payload capture: disabled
        </div>
        {!capture.capture_enabled ? (
          <p className="text-sm text-amber-200">Packet capture is disabled in configuration. Enable <code>monitoring.network.packet_capture_enabled</code> to allow an operator to start it.</p>
        ) : null}
        {capture.capture_enabled && !capture.stream_publish_enabled ? (
          <p className="text-sm text-amber-200">Signed event streaming is not configured. Capture remains available locally; packet metadata stays in the bounded in-memory buffer.</p>
        ) : null}
        {interfaces?.reason ? <p className="text-sm text-amber-200">{interfaces.reason}</p> : null}
        {captureError ? <p role="alert" className="text-sm text-red-300">{captureError}</p> : null}
        {captureApiError ? <p role="alert" className="text-sm text-red-300">{captureApiError}</p> : null}
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-sm text-gray-300" htmlFor="capture-interface">Interface</label>
          <select
            id="capture-interface"
            className="max-w-full bg-gray-900 border border-gray-600 rounded px-2 py-1 text-sm disabled:opacity-50"
            value={selectedInterface}
            onChange={event => setSelectedInterface(event.target.value)}
            disabled={!interfaces?.available || captureIsRunning || captureBusy}
          >
            <option value="">Select an interface</option>
            {(interfaces?.items ?? []).map(name => (
              <option key={name} value={name}>
                {interfaces?.labels[name] ?? name}{interfaces?.default_interface === name ? ' (default route)' : ''}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="px-3 py-1 rounded bg-sky-700 hover:bg-sky-600 text-sm disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
            onClick={() => void start()}
            disabled={!capture.capture_enabled || !selectedInterface || captureIsRunning || captureBusy || readiness !== 'Ready'}
          >
            Start Capture
          </button>
          <button
            type="button"
            className="px-3 py-1 rounded bg-gray-700 hover:bg-gray-600 text-sm disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
            onClick={() => void stop()}
            disabled={!captureIsRunning || captureBusy}
          >
            Stop Capture
          </button>
        </div>
        <p className="text-xs text-gray-500">
          Live capture is an explicit local operator action. The service does not self-elevate, change firewall settings, or retain packet payloads.
        </p>
      </section>

      <section aria-label="Packet traffic analytics" className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="bg-gray-800 border border-gray-700 p-4 rounded-lg">
          <h3 className="text-sm font-semibold mb-3">Packet rate · last 10 seconds</h3>
          <PacketRateChart values={packetRate} />
        </div>
        <CountBars title="Protocol distribution · retained packet sample" values={packetProtocols} emptyText="No captured packet metadata." />
        <CountBars title="Top destination ports · retained packet sample" values={destinationPorts} emptyText="No captured packets with destination ports." />
        <CountBars title="Top destination endpoints · retained packet sample" values={packetEndpoints} emptyText="No captured packets with destination addresses." />
        <CountBars title="Suspicious findings over time" values={findingTimeline} emptyText="No packet findings in the retained window." />
      </section>

      <section className="bg-gray-800 border border-gray-700 p-4 rounded-lg">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <h3 className="font-semibold">Suspicious traffic findings</h3>
          <span className="text-xs text-gray-500">Rule indicators only; recommendations do not execute actions.</span>
        </div>
        {packetFindings.length === 0 ? (
          <p className="text-sm text-gray-500">{capture.packets_received === 0 ? 'No findings because no captured packets are available.' : 'No configured packet pattern threshold has been met.'}</p>
        ) : (
          <div className="space-y-3">
            {packetFindings.map(item => (
              <article key={item.id} className="border-t border-gray-700 pt-3 text-sm">
                <div className="flex flex-wrap gap-2 items-center">
                  <span className="px-2 py-0.5 rounded bg-amber-900 text-amber-100 text-xs font-semibold">{item.severity.toUpperCase()}</span>
                  <strong>{item.rule_id}</strong>
                  <time className="text-gray-500">{new Date(item.timestamp).toLocaleString()}</time>
                </div>
                <p className="text-gray-200 mt-1">{item.explanation}</p>
                <p className="text-gray-400 mt-1">{item.evidence}</p>
                <p className="text-gray-400 mt-1">
                  {item.source_ip ?? 'Source unknown'} → {item.destination_ip ?? 'Destination unknown'}
                  {item.destination_port == null ? '' : `:${item.destination_port}`} · {item.protocol} · {item.observed_count} observations / {item.window_seconds}s
                </p>
                <p className="text-gray-300 mt-1">Risk evidence index: {item.risk_score} · Recommended: {item.recommended_response}</p>
                <p className="text-gray-500 mt-1">Response: {item.response_status}</p>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="bg-gray-800 border border-gray-700 p-4 rounded-lg">
        <div className="flex flex-wrap justify-between items-baseline gap-2">
          <h3 className="font-semibold">Captured packet metadata</h3>
          <span className="text-xs text-gray-500">
            Latest {packets.length} of at most {capture.retention_limit} retained frames · Last update: {packetLastUpdated ? new Date(packetLastUpdated).toLocaleTimeString() : 'Never'} · payloads are not stored
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2 mt-3">
          <label className="text-xs text-gray-400">Protocol
            <select className="block w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 mt-1" value={protocolFilter} onChange={event => setProtocolFilter(event.target.value)}>
              <option value="all">All protocols</option>
              {Array.from(new Set(packets.map(item => item.protocol))).sort().map(item => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          <label className="text-xs text-gray-400">Source/destination IP
            <input className="block w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 mt-1" value={addressFilter} onChange={event => setAddressFilter(event.target.value)} />
          </label>
          <label className="text-xs text-gray-400">Port
            <input inputMode="numeric" className="block w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 mt-1" value={portFilter} onChange={event => setPortFilter(event.target.value)} />
          </label>
          <label className="text-xs text-gray-400">Process
            <input className="block w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 mt-1" value={processFilter} onChange={event => setProcessFilter(event.target.value)} placeholder="Process unknown" />
          </label>
          <label className="text-xs text-gray-400">Suspicious
            <select className="block w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 mt-1" value={suspiciousFilter} onChange={event => setSuspiciousFilter(event.target.value)}>
              <option value="all">All packets</option><option value="yes">Related to finding</option><option value="no">No related finding</option>
            </select>
          </label>
        </div>
        <div className="overflow-x-auto mt-3">
          <table className="w-full min-w-[1250px] text-sm">
            <thead className="text-left text-gray-400"><tr>
              <th className="py-2">Timestamp</th><th>Interface</th><th>Source</th><th>Destination</th><th>Protocol</th>
              <th>Summary</th><th>Length</th><th>TCP flags</th><th>DNS query</th><th>Process attribution</th><th>Finding</th>
            </tr></thead>
            <tbody>
              {visiblePackets.map(packet => (
                <tr key={packet.id} className="border-t border-gray-700">
                  <td className="py-2 whitespace-nowrap text-gray-300">{new Date(packet.timestamp).toLocaleTimeString()}</td>
                  <td className="max-w-40 break-all" title={packet.interface}>{packet.interface}</td>
                  <td className="break-all">{packet.source_ip ?? '—'}{packet.source_port == null ? '' : `:${packet.source_port}`}</td>
                  <td className="break-all">{packet.destination_ip ?? '—'}{packet.destination_port == null ? '' : `:${packet.destination_port}`}</td>
                  <td title={`${packet.network_protocol}${packet.transport_protocol ? ` / ${packet.transport_protocol}` : ''}`}>
                    {packet.transport_protocol ?? packet.network_protocol}
                  </td>
                  <td className="max-w-72 break-words">{packet.packet_summary}</td><td>{packet.packet_length} B</td><td>{packet.tcp_flags ?? '—'}</td>
                  <td>{packet.dns_query ? `${packet.dns_query} (${packet.dns_query_type ?? 'type unknown'})` : '—'}</td>
                  <td>
                    {packet.process_name ?? (packet.pid != null ? `pid ${packet.pid}` : packet.process_attribution === 'uncertain' ? 'Uncertain match' : 'Unknown')}
                    {packet.process_attribution === 'matched' ? ' (matched)' : ''}
                  </td>
                  <td>{findingPacketIds.has(packet.id) ? 'Yes' : 'No'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {visiblePackets.length === 0 ? (
          <p className="text-sm text-gray-500 mt-3">
            {packets.length
              ? 'No packets match the selected filters.'
              : !packetCaptureAvailable && capture.state === 'unavailable'
                ? capture.reason ?? 'Packet capture is unavailable. Check the driver, permissions, and interface.'
                : capture.status === 'Running'
                  ? 'Capture is running; waiting for actual packet metadata.'
                  : 'No packet metadata is retained. Start capture to observe traffic.'}
          </p>
        ) : null}
      </section>

      <section className="bg-gray-800 border border-gray-700 p-4 rounded-lg space-y-3">
        <div>
          <h3 className="font-semibold">Connection monitoring (psutil)</h3>
          <p className="text-sm text-gray-400">Socket state snapshots are distinct from captured packets. Per-flow byte counts are not inferred.</p>
        </div>
        <div className="text-sm text-gray-300 flex flex-wrap items-center gap-2">
          <span>Last successful refresh: {socketLastUpdated ? new Date(socketLastUpdated).toLocaleTimeString() : 'Never'}</span>
          <span>·</span>
          <span>Source: {String(socketCollection?.live_or_historical ?? 'not loaded')}</span>
          <span>·</span>
          <span>Sensor enabled: {socketCollection?.sensor_enabled == null ? 'unknown' : socketCollection.sensor_enabled ? 'yes' : 'no'}</span>
          <span>·</span>
          <span>Live sockets: {socketCollection?.live_socket_count != null ? String(socketCollection.live_socket_count) : 'unavailable'}</span>
        </div>
        {socketDetail && socketAvailable === false ? <p className="text-sm text-red-300">{socketDetail}</p> : null}
        {socketNotice ? <p className="text-sm text-amber-200">{socketNotice}</p> : null}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-gray-900/50 p-3 rounded">
            <h4 className="text-sm text-gray-300 mb-2">Socket protocol observations</h4>
            {Object.entries(socketProtocols).map(([name, count]) => (
              <div key={name} className="mb-2">
                <div className="text-xs text-gray-300">{name}: {count}</div>
                <div className="h-2 bg-gray-700 rounded"><div className="h-2 bg-sky-500 rounded" style={{ width: `${count / socketMaxProtocol * 100}%` }} /></div>
              </div>
            ))}
            {Object.keys(socketProtocols).length === 0 ? <p className="text-sm text-gray-500">No stored socket samples.</p> : null}
          </div>
          <div className="bg-gray-900/50 p-3 rounded text-sm">
            <h4 className="text-gray-300 mb-2">Top remote endpoints</h4>
            {endpoints.map(item => <div key={item.endpoint} className="text-gray-200">{item.endpoint} · {item.count}</div>)}
            {endpoints.length === 0 ? <p className="text-gray-500">No remote endpoints stored.</p> : null}
          </div>
        </div>
        <div className="bg-gray-900/50 p-3 rounded">
          <h4 className="text-sm text-gray-300 mb-2">Socket anomaly evidence</h4>
          {socketFindings.slice(0, 12).map((item, index) => (
            <div key={`${item.rule_id}-${item.summary}-${index}`} className="border-t border-gray-700 py-2 text-sm">
              <div className="text-gray-100">{item.rule_id}: {item.summary}</div>
              <div className="text-gray-400">{item.evidence}</div>
              <div className="text-gray-500">{item.confidence_note}</div>
            </div>
          ))}
          {socketFindings.length === 0 ? <p className="text-sm text-gray-500">No socket anomaly indicators reported.</p> : null}
        </div>
        <div className="overflow-x-auto">
          <div className="mb-2">
            <label htmlFor="socket-protocol" className="text-sm text-gray-400 mr-2">Socket protocol</label>
            <select id="socket-protocol" className="bg-gray-900 border border-gray-700 rounded px-2 py-1 text-sm" value={socketProtocol} onChange={event => setSocketProtocol(event.target.value)}>
              <option value="all">All protocols</option><option value="tcp">tcp</option><option value="udp">udp</option>
            </select>
          </div>
          <table className="w-full min-w-[700px] text-sm">
            <thead className="text-left text-gray-400"><tr><th>Time</th><th>Local</th><th>Remote</th><th>Protocol</th><th>State</th><th>Process</th></tr></thead>
            <tbody>
              {visibleSocketRows.map(row => (
                <tr key={row.id} className="border-t border-gray-700">
                  <td className="py-2 text-gray-300 whitespace-nowrap">{new Date(row.timestamp).toLocaleString()}</td><td>{row.src_ip}:{row.src_port}</td>
                  <td>{row.dst_ip ? `${row.dst_ip}:${row.dst_port ?? ''}` : 'none'}</td><td>{row.protocol}</td>
                  <td>{row.status ?? 'unavailable'}</td><td>{row.process_name ?? (row.pid != null ? `pid ${row.pid}` : 'unavailable')}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {visibleSocketRows.length === 0 ? <p className="text-sm text-gray-500 mt-2">No socket rows available for this filter.</p> : null}
        </div>
      </section>
    </div>
  )
}
