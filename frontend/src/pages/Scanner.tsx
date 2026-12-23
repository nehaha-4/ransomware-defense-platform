import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Bar, BarChart, CartesianGrid, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useAlerts } from '../alerts/AlertContext'
import ChartCard, { ChartEmpty } from '../components/charts/ChartCard'
import { axisProps, CHART, SEVERITY_COLOR, tooltipProps } from '../components/charts/theme'
import Icon from '../components/Icon'
import PageHeader from '../components/PageHeader'
import StatusCard from '../components/StatusCard'
import { formatProbability, PROBABILITY_HELP } from '../components/TableBits'
import { usePreferences } from '../lib/preferences'
import { useRole } from '../lib/role'
import { Link } from 'react-router-dom'
import { cleanupSimulation, downloadFile, getWatchReport, HIGH_ENTROPY, makeSample, runSimulation, SAMPLES, scanFile, type ScanResult, type WatchReport } from '../lib/scanner'
import PageGuide from '../components/PageGuide'

const SEV_CHIP: Record<string, string> = {
  critical: 'bg-red-600 text-white', high: 'bg-orange-500 text-white', medium: 'bg-amber-400 text-gray-900', low: 'bg-emerald-600 text-white',
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  return `${(size / 1024 / 1024).toFixed(1)} MB`
}

function RiskMeter({ risk, severity }: { risk: number; severity: string }) {
  const color = SEVERITY_COLOR[severity as keyof typeof SEVERITY_COLOR] ?? SEVERITY_COLOR.low
  const radius = 34
  const circumference = 2 * Math.PI * radius
  return (
    <div className="relative w-24 h-24 shrink-0" role="img" aria-label={`Risk ${risk} of 100, ${severity}`}>
      <svg viewBox="0 0 80 80" className="w-full h-full -rotate-90">
        <circle cx="40" cy="40" r={radius} fill="none" stroke="#1f2937" strokeWidth="8" />
        <circle cx="40" cy="40" r={radius} fill="none" stroke={severity === 'low' ? '#0aac23' : color} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={`${(risk / 100) * circumference} ${circumference}`} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div><div className="text-xl font-bold tabular-nums">{risk}</div><div className="text-[10px] text-gray-400">/ 100</div></div>
      </div>
    </div>
  )
}

function EntropyBar({ entropy }: { entropy: number | null }) {
  if (entropy == null) return <span className="text-xs text-gray-500">entropy unavailable</span>
  const high = entropy >= HIGH_ENTROPY
  return (
    <div>
      <div className="flex justify-between text-xs text-gray-400 mb-1"><span>Entropy</span><span className={high ? 'text-red-300 font-semibold' : 'text-gray-200'}>{entropy.toFixed(2)} / 8 bits per byte</span></div>
      <div className="relative h-2 rounded-full bg-gray-800 overflow-hidden">
        <div className="h-full rounded-full" style={{ width: `${entropy / 8 * 100}%`, background: high ? SEVERITY_COLOR.critical : '#338ced' }} />
        <div className="absolute top-0 bottom-0 w-0.5 bg-white/70" style={{ left: `${HIGH_ENTROPY / 8 * 100}%` }} title={`Encryption threshold ${HIGH_ENTROPY}`} />
      </div>
      <div className="flex justify-between text-[10px] text-gray-500 mt-0.5"><span>0 empty / repetitive</span><span>~4.5 text</span><span>8 encrypted</span></div>
    </div>
  )
}

function ResultCard({ result }: { result: ScanResult }) {
  return (
    <article className="card p-4">
      <div className="flex gap-4 items-start">
        <RiskMeter risk={result.risk} severity={result.severity} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${SEV_CHIP[result.severity]}`}>{result.severity.toUpperCase()}</span>
            <span className="font-semibold break-all">{result.name}</span>
          </div>
          <div className="text-sm mt-1 text-gray-200">{result.verdict}</div>
          <div className="text-xs text-gray-500 mt-0.5">{formatBytes(result.size)} · {result.source === 'browser' ? 'analysed in your browser (backend offline or demo mode)' : 'analysed by the backend scanner'}</div>
          {result.recorded && result.risk_event_id ? (
            <div className="mt-2 text-xs rounded-md border border-red-500/40 bg-red-500/10 text-red-100 px-2 py-1.5">
              Recorded as a live detection. See it on the <Link className="underline" to="/">Dashboard</Link>, <Link className="underline" to="/detection">Threat Detection</Link> and <Link className="underline" to="/alerts">Alert Center</Link>, or <Link className="underline" to="/negotiation">negotiate against it</Link>.
            </div>
          ) : result.recorded ? <div className="mt-2 text-xs text-gray-400">Logged on the File Entropy page. Not suspicious enough to raise a detection.</div> : null}
          {result.probability != null ? (
            <div className="mt-2 text-xs text-gray-300" title={PROBABILITY_HELP} data-testid="probability">
              Estimated probability of ransomware: <span className="font-semibold text-white">{formatProbability(result.probability)}</span>
              <span className="text-gray-500"> (from the risk score, measured on generated test files)</span>
            </div>
          ) : null}
          <div className="mt-3"><EntropyBar entropy={result.entropy} /></div>
          {result.ml ? (
            <div className="mt-2 text-xs" data-testid="ml-opinion">
              <div className="flex items-center gap-2">
                <span className="text-gray-400 w-24">ML model</span>
                <div className="flex-1 h-2 rounded bg-gray-700 overflow-hidden"><div className={`h-full ${result.ml.probability >= 0.5 ? 'bg-rose-500' : 'bg-emerald-500'}`} style={{ width: `${Math.max(2, result.ml.probability * 100)}%` }} /></div>
                <span className={`tabular-nums font-semibold ${result.ml.probability >= 0.5 ? 'text-rose-300' : 'text-emerald-300'}`}>{Math.round(result.ml.probability * 100)}% ransomware</span>
              </div>
              {result.ml.reasons.length ? <div className="text-gray-500 mt-0.5 ml-[6.5rem]">{result.ml.reasons.join('; ')}</div> : null}
            </div>
          ) : null}
        </div>
      </div>
      <div className="mt-3">
        <div className="text-xs uppercase tracking-wide text-gray-400 mb-1">Why?</div>
        {result.indicators.length === 0 ? <div className="text-sm text-emerald-300">No ransomware indicators found.</div> : (
          <ul className="space-y-1.5">
            {result.indicators.map(item => (
              <li key={item.id} className="text-sm flex gap-2">
                <span className="tabular-nums text-xs font-semibold text-gray-300 bg-white/5 rounded px-1.5 py-0.5 h-fit">+{item.points}</span>
                <span><span className="text-gray-100">{item.title}.</span> <span className="text-gray-400">{item.evidence}</span></span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </article>
  )
}

function DropZone({ onFiles, busy }: { onFiles: (files: File[]) => void; busy: boolean }) {
  const [over, setOver] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  return (
    <div
      onDragOver={event => { event.preventDefault(); setOver(true) }}
      onDragLeave={() => setOver(false)}
      onDrop={event => { event.preventDefault(); setOver(false); onFiles(Array.from(event.dataTransfer.files)) }}
      onClick={() => input.current?.click()}
      onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') input.current?.click() }}
      role="button" tabIndex={0}
      className={`cursor-pointer rounded-2xl border-2 border-dashed p-8 text-center transition-colors ${over ? 'border-sky-400 bg-sky-500/10' : 'border-gray-600 hover:border-sky-500/60 hover:bg-white/5'}`}
    >
      <Icon name="file" className="w-10 h-10 mx-auto text-sky-300" />
      <div className="mt-3 font-semibold">{busy ? 'Scanning…' : 'Drop files here or click to choose'}</div>
      <div className="text-xs text-gray-400 mt-1">Any file up to 50 MB. Files are only read and analysed, never changed or stored.</div>
      <input ref={input} type="file" multiple className="hidden" onChange={event => { onFiles(Array.from(event.target.files ?? [])); event.target.value = '' }} />
    </div>
  )
}

export default function Scanner() {
  const { notifyScan, apiOnline } = useAlerts()
  const { demoMode } = usePreferences()
  const role = useRole()
  const [results, setResults] = useState<ScanResult[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [report, setReport] = useState<WatchReport | null>(null)
  const [simMessage, setSimMessage] = useState<string | null>(null)

  const onFiles = useCallback(async (files: File[]) => {
    if (!files.length) return
    setBusy(true)
    setError(null)
    try {
      for (const file of files) {
        try {
          const result = await scanFile(file)
          setResults(current => [result, ...current].slice(0, 20))
          notifyScan(result)
        } catch (scanError) {
          setError(scanError instanceof Error ? scanError.message : String(scanError))
        }
      }
    } finally {
      setBusy(false)
    }
  }, [notifyScan])

  const refresh = useCallback(async () => { setReport(await getWatchReport()) }, [])
  useEffect(() => {
    void refresh()
    const timer = window.setInterval(() => { void refresh() }, 3000)
    return () => window.clearInterval(timer)
  }, [refresh, demoMode])

  const simulate = async (cleanup: boolean) => {
    setSimMessage(null)
    try {
      if (cleanup) {
        const out = await cleanupSimulation()
        setSimMessage(out.removed.length ? `Removed ${out.removed.length} simulation folder(s).` : 'No simulation folders to remove.')
      } else {
        const out = await runSimulation(8)
        setSimMessage(`Created ${out.files_created.length} harmless files in ${out.folder}. Watch them get flagged below.`)
      }
      void refresh()
    } catch (simError) {
      setSimMessage(simError instanceof Error ? simError.message : String(simError))
    }
  }

  const files = report?.files ?? []
  const chartData = files.slice(0, 24).map(file => ({ name: file.relative_path ?? file.name, entropy: file.entropy ?? 0, severity: file.severity, risk: file.risk })).reverse()
  const summary = report?.summary ?? {}
  const backendReady = !demoMode && apiOnline === true

  return (
    <div>
      <PageHeader
        title="Live Scanner"
        subtitle="Check any file for ransomware indicators, and watch a folder for encryption activity in real time. Works with only the API running; no database needed."
      />
      <PageGuide page="scanner" />

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
        <section className="xl:col-span-2 space-y-4">
          <div className="card p-4">
            <h2 className="text-sm font-semibold">Test it yourself in three steps</h2>
            <ol className="mt-2 text-xs text-gray-300 space-y-1 list-decimal pl-4">
              <li>Upload any file from your computer: drag it onto the box below, or click the box to choose it.</li>
              <li>No suspicious file at hand? Click a test file below. It is generated on the spot and is completely harmless.</li>
              <li>Suspicious uploads become live detections: they raise an alert and appear on the Dashboard, Threat Detection and Alert Center within seconds.</li>
            </ol>
            <div className="mt-3 flex flex-wrap gap-2">
              {SAMPLES.map(sample => (
                <span key={sample.kind} className="inline-flex rounded-lg border border-slate-600 overflow-hidden">
                  <button className="px-2.5 py-1.5 text-xs hover:bg-white/5 disabled:opacity-50" disabled={busy} title={`Generate and scan a ${sample.label.toLowerCase()} (expected: ${sample.expect})`}
                    onClick={() => { void onFiles([makeSample(sample.kind)]) }}>Scan: {sample.label}</button>
                  <button className="px-2 py-1.5 text-xs border-l border-slate-600 text-slate-400 hover:text-white hover:bg-white/5" title="Download this test file to upload it yourself" aria-label={`Download ${sample.label} test file`}
                    onClick={() => downloadFile(makeSample(sample.kind))}><Icon name="download" className="w-3.5 h-3.5" /></button>
                </span>
              ))}
            </div>
          </div>
          <DropZone onFiles={files => { void onFiles(files) }} busy={busy} />
          {error ? <div role="alert" className="text-sm text-red-300">{error}</div> : null}
          <div className="text-xs text-gray-400">
            Real files work too: a normal .docx or .pdf (clean), a .zip or .jpg (high entropy but normal), any file renamed to end in <code>.locked</code>, or a text file named <code>HOW_TO_DECRYPT.txt</code> that mentions bitcoin.
          </div>
          {results.map(result => <ResultCard key={result.id} result={result} />)}
        </section>

        <section className="xl:col-span-3 space-y-4">
          <div className="card p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold">Watch folder</h2>
                <p className="text-xs text-gray-400 mt-0.5 break-all">{report?.root ?? 'data/watch (inside the project folder)'}</p>
              </div>
              {role === 'admin' ? (
                <div className="flex gap-2">
                  <button className="btn btn-primary" disabled={!backendReady} onClick={() => { void simulate(false) }}>Run safe attack simulation</button>
                  <button className="btn" disabled={!backendReady} onClick={() => { void simulate(true) }}>Clean up</button>
                </div>
              ) : <span className="text-xs text-gray-500">Attack simulation: administrators only</span>}
            </div>
            {simMessage ? <p className="text-xs text-sky-200 mt-2">{simMessage}</p> : null}
            {!backendReady ? (
              <div className="mt-3 text-sm text-amber-200 bg-amber-500/10 border border-amber-500/30 rounded-lg p-3">
                {demoMode
                  ? 'Demo mode is on. Turn it off in Settings to watch the real folder on this computer.'
                  : 'The backend API is not running, so the folder cannot be watched. Start it (see the README "Windows step by step"), then this panel updates every 3 seconds.'}
                {' '}Dropping a file on the left still works: it is analysed in your browser.
              </div>
            ) : (
              <p className="text-xs text-gray-400 mt-3">Copy or save any file into this folder (or press the simulation button) and it is scanned within a few seconds. Files flagged at or above your alert threshold raise an alert.</p>
            )}
          </div>

          {report?.available ? (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <StatusCard title="Files watched">{summary.file_count ?? 0}</StatusCard>
                <StatusCard title="Flagged" accent={summary.flagged_count ? SEVERITY_COLOR.high : undefined}>{summary.flagged_count ?? 0}</StatusCard>
                <StatusCard title="High entropy">{summary.high_entropy_count ?? 0}</StatusCard>
                <StatusCard title="Encryption burst" accent={summary.burst_detected ? SEVERITY_COLOR.critical : undefined}>
                  {summary.burst_detected ? <span className="text-red-300">DETECTED</span> : <span className="text-emerald-300">none</span>}
                </StatusCard>
              </div>
              <ChartCard title="Entropy of newest files" subtitle={`Bits per byte; bars past the line (${HIGH_ENTROPY}) look encrypted`}>
                {chartData.length === 0 ? <ChartEmpty>The folder is empty. Add a file or run the safe simulation.</ChartEmpty> : (
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={chartData} margin={{ top: 8, right: 12, bottom: 0, left: -18 }}>
                        <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
                        <XAxis dataKey="name" {...axisProps} tick={false} />
                        <YAxis domain={[0, 8]} ticks={[0, 2, 4, 6, 8]} {...axisProps} />
                        <ReferenceLine y={HIGH_ENTROPY} stroke={SEVERITY_COLOR.critical} strokeDasharray="4 4" />
                        <Tooltip {...tooltipProps} cursor={{ fill: 'rgb(255 255 255 / 0.04)' }}
                          formatter={(value, _name, item) => [`${Number(value).toFixed(2)} (risk ${(item?.payload as { risk?: number })?.risk ?? 0})`, 'Entropy']} />
                        <Bar dataKey="entropy" radius={[4, 4, 0, 0]}>
                          {chartData.map(item => <Cell key={item.name} fill={item.severity === 'low' ? '#338ced' : SEVERITY_COLOR[item.severity]} />)}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </ChartCard>
              <div className="card p-4 overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="text-gray-400 text-left"><tr><th className="py-2 pr-3">File</th><th className="py-2 pr-3">Size</th><th className="py-2 pr-3">Entropy</th><th className="py-2 pr-3">Risk</th><th className="py-2">Reasons</th></tr></thead>
                  <tbody>
                    {files.slice(0, 50).map(file => (
                      <tr key={file.id} className="border-t border-gray-800 align-top">
                        <td className="py-2 pr-3 break-all text-gray-200">{file.relative_path ?? file.name}</td>
                        <td className="py-2 pr-3 whitespace-nowrap text-gray-400">{formatBytes(file.size)}</td>
                        <td className={`py-2 pr-3 tabular-nums ${file.entropy != null && file.entropy >= HIGH_ENTROPY ? 'text-red-300 font-semibold' : ''}`}>{file.entropy?.toFixed(2) ?? '—'}</td>
                        <td className="py-2 pr-3"><span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${SEV_CHIP[file.severity]}`}>{file.risk}</span></td>
                        <td className="py-2 text-xs text-gray-400">{file.indicators.map(item => item.title).join(' · ') || 'clean'}</td>
                      </tr>
                    ))}
                    {files.length === 0 ? <tr><td colSpan={5} className="py-6 text-center text-gray-400">No files yet.</td></tr> : null}
                  </tbody>
                </table>
              </div>
            </>
          ) : report && !report.available ? <div className="text-sm text-amber-200">{report.detail}</div> : null}
        </section>
      </div>
    </div>
  )
}
