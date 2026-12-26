import React, { useMemo } from 'react'
import {
  Bar, BarChart, CartesianGrid, Cell, ReferenceLine, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis,
} from 'recharts'
import type { FileEntropyRecord } from '../../api'
import { buildEntropyHistogram, buildTimeAxis } from '../../lib/metrics'
import ChartCard, { ChartEmpty } from './ChartCard'
import { axisProps, CHART, SERIES, SEVERITY_COLOR, tooltipProps } from './theme'

/** Entropy at or above this (bits/byte) is typical of encrypted or compressed content. */
export const HIGH_ENTROPY = 7.5

export default function EntropyCharts({ items }: { items: FileEntropyRecord[] }) {
  const points = useMemo(() => items
    .map(item => ({ t: Date.parse(item.timestamp), entropy: item.entropy_after, path: item.path, event: item.event, delta: item.entropy_delta }))
    .filter((point): point is { t: number; entropy: number; path: string; event: string; delta: number | null } => Number.isFinite(point.t) && point.entropy != null)
    .sort((a, b) => a.t - b.t), [items])
  const timeAxis = useMemo(() => buildTimeAxis(points.map(point => point.t)), [points])
  const normal = points.filter(point => point.entropy < HIGH_ENTROPY)
  const high = points.filter(point => point.entropy >= HIGH_ENTROPY)
  const histogram = useMemo(() => buildEntropyHistogram(items.map(item => item.entropy_after), HIGH_ENTROPY), [items])
  const highShare = points.length ? Math.round(high.length / points.length * 100) : 0

  if (items.length === 0) return null
  return (
    <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 mb-5">
      <ChartCard className="xl:col-span-2" title="Entropy over time" subtitle="Current entropy of each file event (bits per byte, 0–8)"
        footnote={<>Points at or above {HIGH_ENTROPY} are typical of encrypted or compressed data. A sudden cluster of them is a classic ransomware indicator, but zip/jpg files are naturally high.</>}>
        {points.length === 0 ? <ChartEmpty>No measured entropy values.</ChartEmpty> : (
          <div className="h-64" role="img" aria-label={`Entropy over time: ${high.length} of ${points.length} events at or above ${HIGH_ENTROPY}`}>
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 8, right: 16, bottom: 0, left: -16 }}>
                <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" />
                <XAxis type="number" dataKey="t" domain={timeAxis.domain} ticks={timeAxis.ticks} scale="time" {...axisProps}
                  minTickGap={12} tickFormatter={timeAxis.format} />
                <YAxis type="number" dataKey="entropy" domain={[0, 8]} ticks={[0, 2, 4, 6, 8]} {...axisProps} />
                <ZAxis range={[36, 36]} />
                <ReferenceLine y={HIGH_ENTROPY} stroke={SEVERITY_COLOR.critical} strokeDasharray="4 4"
                  label={{ value: `High entropy ≥ ${HIGH_ENTROPY}`, position: 'insideBottomLeft', fill: SEVERITY_COLOR.critical, fontSize: 10 }} />
                <Tooltip {...tooltipProps} content={({ active, payload }) => {
                  if (!active || !payload?.length) return null
                  const point = payload[0].payload as typeof points[number]
                  return (
                    <div style={tooltipProps.contentStyle} className="px-3 py-2 max-w-xs">
                      <div className="font-semibold break-all">{point.path}</div>
                      <div>{new Date(point.t).toLocaleString()} · {point.event}</div>
                      <div>Entropy {point.entropy.toFixed(2)}{point.delta != null ? ` (Δ ${point.delta >= 0 ? '+' : ''}${point.delta.toFixed(2)})` : ''}</div>
                    </div>
                  )
                }} />
                <Scatter name="Normal" data={normal} fill={SERIES[0]} stroke={CHART.surface} strokeWidth={1} isAnimationActive={false} />
                <Scatter name="High entropy" data={high} fill={SEVERITY_COLOR.critical} stroke={CHART.surface} strokeWidth={1} isAnimationActive={false} />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>
      <ChartCard title="Entropy distribution" subtitle={`${high.length} of ${points.length} events (${highShare}%) at or above ${HIGH_ENTROPY}`}
        footnote="Bins are 0.5 bits/byte wide. Plain text sits around 4–5; encrypted data approaches 8.">
        <div className="h-64" role="img" aria-label="Histogram of file entropy values">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={histogram} margin={{ top: 8, right: 8, bottom: 0, left: -20 }} barCategoryGap="12%">
              <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
              <XAxis dataKey="label" {...axisProps} interval={1} />
              <YAxis allowDecimals={false} {...axisProps} />
              <Tooltip {...tooltipProps} cursor={{ fill: 'rgb(255 255 255 / 0.04)' }}
                labelFormatter={(label) => `Entropy ${label}–${(Number(label) + 0.5).toFixed(1)}`} />
              <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]}>
                {histogram.map(bin => <Cell key={bin.label} fill={bin.high ? SEVERITY_COLOR.critical : SERIES[0]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </ChartCard>
    </div>
  )
}
