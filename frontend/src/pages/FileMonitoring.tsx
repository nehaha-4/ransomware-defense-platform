import React, { Fragment, useEffect, useState } from 'react'
import { getFileEntropy, type FileEntropyRecord } from '../api'
import EntropyCharts, { HIGH_ENTROPY } from '../components/charts/EntropyCharts'
import PageGuide from '../components/PageGuide'
import { TimeCell } from '../components/TableBits'

function showEntropy(value: number | null): string {
  return value == null ? 'unavailable' : value.toFixed(2)
}

type FileEntropyViewProps = {
  items: FileEntropyRecord[]
  loading: boolean
  error: string | null
  notice: string | null
  detail: string | null
  openId: string | null
  onToggle: (id: string) => void
  onRetry: () => void
  toolbar?: React.ReactNode
}

export function FileEntropyView({ items, loading, error, notice, detail, openId, onToggle, onRetry, toolbar }: FileEntropyViewProps) {
  return (
    <div aria-busy={loading}>
      <h1 className="page-title">File Entropy Monitoring</h1>
      <p className="page-subtitle mb-5">Every stored filesystem event. Entropy is bits per byte, not the incident risk score.</p>
      <PageGuide page="entropy" />
      {toolbar}
      {loading && items.length === 0 ? <div className="text-sm text-gray-300 mb-3" role="status">Loading file entropy history…</div> : null}
      {loading && items.length > 0 ? <div className="text-xs text-gray-400 mb-2" role="status">Refreshing file entropy history…</div> : null}
      {error ? (
        <div className="flex items-center gap-3 text-sm text-red-300 mb-3" role="alert">
          <span>{error}</span>
          <button className="rounded border border-red-400 px-3 py-1 text-red-200 hover:bg-gray-800" onClick={onRetry}>Retry</button>
        </div>
      ) : null}
      {notice ? <div className="text-sm text-amber-200 mb-3">{notice}</div> : null}
      {!loading && !error && items.length === 0 ? (
        <div className="text-sm text-gray-400" role="status">{detail ?? 'No file events stored yet. Events appear when the filesystem watcher records them.'}</div>
      ) : null}
      <EntropyCharts items={items} />
      {items.length > 0 ? (
        <div className="card p-4 overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-gray-400 text-left"><tr>{['Time', 'File', 'Event', 'Previous entropy', 'Current entropy', 'Change', 'Measurement'].map(head => <th key={head} className="pr-3">{head}</th>)}</tr></thead>
          <tbody>
            {items.map((item) => (
              <Fragment key={item.id}>
                <tr className="border-t border-gray-700 cursor-pointer" onClick={() => onToggle(item.id)}>
                  <td className="py-2 pr-3"><TimeCell ts={item.timestamp} /></td>
                  <td className="py-2 pr-3 text-gray-200 break-all">{item.path}</td>
                  <td className="py-2 pr-3">{item.event}</td>
                  <td className="py-2 pr-3">{showEntropy(item.entropy_before)}</td>
                  <td className={`py-2 tabular-nums ${item.entropy_after != null && item.entropy_after >= HIGH_ENTROPY ? 'text-red-300 font-semibold' : ''}`}>{showEntropy(item.entropy_after)}</td>
                  <td className="py-2 pr-3">{item.entropy_delta == null ? 'unavailable' : item.entropy_delta.toFixed(2)}</td>
                  <td className="py-2 pr-3">{item.measurement_mode}</td>
                </tr>
                {openId === item.id ? (
                  <tr className="border-t border-gray-800">
                    <td colSpan={7} className="py-2 text-xs text-gray-400">
                      <div>Size before/after: {item.size_before ?? 'unavailable'} / {item.size_after ?? 'unavailable'}</div>
                      <div>Previous path: {item.previous_path ?? 'none'}</div>
                      <div>Bytes measured: {item.sensor === 'file.events' && item.bytes_measured === 0 ? 'not recorded on the file event' : item.bytes_measured}{item.sample_layout ? ` (${item.sample_layout})` : ''}</div>
                      <div>SHA-256: {item.content_sha256 ?? 'not calculated'}</div>
                      <div>Sensor: {item.sensor}</div>
                      <div>{item.entropy_scale}</div>
                      {item.measurement_error ? <div>Measurement note: {item.measurement_error}</div> : null}
                      <div>Risk score on this row: none. Entropy is not copied into the risk index.</div>
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            ))}
          </tbody>
        </table>
        </div>
      ) : null}
    </div>
  )
}

export default function FileMonitoring() {
  const [items, setItems] = useState<FileEntropyRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [eventType, setEventType] = useState('')
  const [pathPrefix, setPathPrefix] = useState('')
  const [minDelta, setMinDelta] = useState('')
  const [openId, setOpenId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [detail, setDetail] = useState<string | null>(null)
  const [retryVersion, setRetryVersion] = useState(0)

  useEffect(() => {
    let mounted = true
    let pending = false
    const load = async () => {
      if (pending) return
      pending = true
      setLoading(true)
      try {
        const response = await getFileEntropy({
          eventType: eventType || undefined,
          pathPrefix: pathPrefix || undefined,
          minAbsDelta: minDelta || undefined,
        })
        if (!mounted) return
        setItems(response.items)
        setNotice(response.notice)
        setDetail(response.detail)
        setError(response.available ? null : (response.detail ?? 'File entropy history is unavailable.'))
      } catch (loadError) {
        if (!mounted) return
        setError(loadError instanceof Error ? loadError.message : 'File entropy history could not be loaded.')
      } finally {
        pending = false
        if (mounted) setLoading(false)
      }
    }
    void load()
    const timer = window.setInterval(() => { void load() }, 3000)
    return () => { mounted = false; window.clearInterval(timer) }
  }, [eventType, pathPrefix, minDelta, retryVersion])

  return (
    <div>
      <FileEntropyView
        items={items}
        loading={loading}
        error={error}
        notice={notice}
        detail={detail}
        openId={openId}
        onToggle={(id) => setOpenId(current => current === id ? null : id)}
        onRetry={() => setRetryVersion(value => value + 1)}
        toolbar={
      <div className="flex flex-wrap gap-2 mb-4 text-sm">
        <select className="input" aria-label="Event type" value={eventType} onChange={(event) => setEventType(event.target.value)}>
          <option value="">All events</option>
          {['create', 'write', 'rename', 'delete'].map((item) => <option key={item} value={item}>{item}</option>)}
        </select>
        <input className="input flex-1 min-w-[10rem]" aria-label="Directory prefix" placeholder="Directory prefix" value={pathPrefix} onChange={(event) => setPathPrefix(event.target.value)} />
        <input className="input w-36" aria-label="Minimum absolute entropy change" placeholder="Min |delta|" value={minDelta} onChange={(event) => setMinDelta(event.target.value)} />
      </div>
        }
      />
    </div>
  )
}
