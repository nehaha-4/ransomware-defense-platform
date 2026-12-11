import React from 'react'
import {
  Area, Bar, BarChart, CartesianGrid, Cell, ComposedChart, Legend, Line, Pie, PieChart,
  ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import type { DaySeverity, HourBucket, SignalCount } from '../../lib/metrics'
import { axisProps, CHART, SERIES, SEVERITY_COLOR, tooltipProps } from './theme'
import { ChartEmpty, LegendDot } from './ChartCard'

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

export function RiskTimelineChart({ data, threshold, activity }: { data: HourBucket[]; threshold: number; activity?: number[] }) {
  const hasActivity = Boolean(activity && activity.some(value => value > 0))
  if (!data.some(bucket => bucket.count > 0) && !hasActivity) return <ChartEmpty>No findings in the last 24 hours.</ChartEmpty>
  const rows = data.map((bucket, index) => ({ ...bucket, baseline: bucket.maxRisk ?? 0, files: activity?.[index] ?? 0 }))
  return (
    <div className="h-64" role="img" aria-label="Highest and average risk index per hour and files checked per hour over the last 24 hours">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={rows} margin={{ top: 8, right: 4, bottom: 0, left: -12 }}>
          <defs>
            <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={SERIES[0]} stopOpacity={0.35} />
              <stop offset="100%" stopColor={SERIES[0]} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
          <XAxis dataKey="label" {...axisProps} interval={3} />
          <YAxis yAxisId="risk" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} {...axisProps} />
          {hasActivity ? <YAxis yAxisId="files" orientation="right" allowDecimals={false} {...axisProps} width={36} /> : null}
          <Tooltip {...tooltipProps} formatter={(value, name) => [value ?? '—', name]} />
          {hasActivity ? <Bar yAxisId="files" dataKey="files" name="Files checked" fill="#475569" fillOpacity={0.55} radius={[2, 2, 0, 0]} /> : null}
          <ReferenceLine yAxisId="risk" y={75} stroke={SEVERITY_COLOR.critical} strokeDasharray="4 4" label={{ value: 'Critical 75', position: 'insideTopRight', fill: SEVERITY_COLOR.critical, fontSize: 10 }} />
          <ReferenceLine yAxisId="risk" y={threshold} stroke={SEVERITY_COLOR.medium} strokeDasharray="4 4" label={{ value: `Alert ${threshold}`, position: 'insideBottomRight', fill: SEVERITY_COLOR.medium, fontSize: 10 }} />
          <Area yAxisId="risk" type="monotone" dataKey="baseline" name="Highest risk" stroke={SERIES[0]} strokeWidth={2} fill="url(#riskFill)" dot={false} activeDot={{ r: 4 }} />
          <Area yAxisId="risk" type="monotone" dataKey="avgRisk" name="Average risk" stroke={SERIES[2]} strokeWidth={2} strokeDasharray="5 3" fill="none" connectNulls dot={false} activeDot={{ r: 4 }} />
          <Legend formatter={(value) => <span style={{ color: CHART.text }}>{value}</span>} verticalAlign="top" align="right" height={24} wrapperStyle={{ fontSize: 12, color: CHART.text }} />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  )
}

export function DailySeverityChart({ data, activity }: { data: DaySeverity[]; activity?: number[] }) {
  const hasActivity = Boolean(activity && activity.some(value => value > 0))
  if (!data.some(day => day.total > 0) && !hasActivity) return <ChartEmpty>No findings in the last 7 UTC days.</ChartEmpty>
  const rows = data.map((day, index) => ({ ...day, files: activity?.[index] ?? 0 }))
  return (
    <div className="h-64" role="img" aria-label="Findings per day for the last seven UTC days, stacked by severity">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={rows} margin={{ top: 8, right: 4, bottom: 0, left: -18 }} barCategoryGap="28%">
          <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
          <XAxis dataKey="label" {...axisProps} />
          <YAxis yAxisId="sev" allowDecimals={false} {...axisProps} />
          {hasActivity ? <YAxis yAxisId="files" orientation="right" allowDecimals={false} {...axisProps} width={40} /> : null}
          <Tooltip {...tooltipProps} cursor={{ fill: 'rgb(255 255 255 / 0.04)' }} />
          <Legend formatter={(value) => <span style={{ color: CHART.text }}>{value}</span>} verticalAlign="top" align="right" height={24} iconType="square" wrapperStyle={{ fontSize: 12 }} />
          {[...SEVERITIES].reverse().map((severity, index) => (
            <Bar yAxisId="sev" key={severity} dataKey={severity} name={severity.toUpperCase()} stackId="sev" fill={SEVERITY_COLOR[severity]}
              stroke={CHART.surface} strokeWidth={1}
              radius={index === SEVERITIES.length - 1 ? [4, 4, 0, 0] : 0} />
          ))}
          {hasActivity ? <Line yAxisId="files" type="monotone" dataKey="files" name="Files checked" stroke="#94a3b8" strokeWidth={2} dot={{ r: 3 }} /> : null}
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  )
}

export function SeverityDonut({ counts }: { counts: Array<{ severity: typeof SEVERITIES[number]; count: number }> }) {
  const total = counts.reduce((sum, item) => sum + item.count, 0)
  if (total === 0) return <ChartEmpty>No findings in the last 7 UTC days.</ChartEmpty>
  return (
    <div className="flex flex-col sm:flex-row items-center gap-4">
      <div className="relative w-44 h-44 shrink-0" role="img" aria-label={`Severity distribution: ${counts.map(c => `${c.severity} ${c.count}`).join(', ')}`}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={counts} dataKey="count" nameKey="severity" innerRadius="66%" outerRadius="96%" paddingAngle={2} stroke={CHART.surface} strokeWidth={2} isAnimationActive={false}>
              {counts.map(item => <Cell key={item.severity} fill={SEVERITY_COLOR[item.severity]} />)}
            </Pie>
            <Tooltip {...tooltipProps} formatter={(value, name) => [value, String(name).toUpperCase()]} />
          </PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 grid place-items-center pointer-events-none">
          <div className="text-center">
            <div className="text-2xl font-semibold tabular-nums">{total}</div>
            <div className="text-[11px] text-gray-400">findings</div>
          </div>
        </div>
      </div>
      <ul className="grid grid-cols-2 sm:grid-cols-1 gap-2 w-full">
        {counts.map(item => (
          <li key={item.severity} className="flex items-center justify-between gap-3 text-sm">
            <LegendDot color={SEVERITY_COLOR[item.severity]} label={item.severity.toUpperCase()} />
            <span className="tabular-nums text-gray-200">{item.count} <span className="text-gray-500 text-xs">({Math.round(item.count / total * 100)}%)</span></span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Horizontal bars for a short list of labelled counts (one series, one colour). */
export function HorizontalBars({ data, color = SERIES[0], colors, emptyText, height }: {
  data: Array<{ label: string; count: number }>
  color?: string
  colors?: string[]
  emptyText: string
  height?: number
}) {
  if (!data.some(item => item.count > 0)) return <ChartEmpty>{emptyText}</ChartEmpty>
  return (
    <div style={{ height: height ?? Math.max(140, data.length * 38) }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 0, right: 28, bottom: 0, left: 0 }} barCategoryGap="30%">
          <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" horizontal={false} />
          <XAxis type="number" allowDecimals={false} {...axisProps} />
          <YAxis type="category" dataKey="label" width={150} {...axisProps} axisLine={false} />
          <Tooltip {...tooltipProps} cursor={{ fill: 'rgb(255 255 255 / 0.04)' }} />
          <Bar dataKey="count" name="Count" fill={color} radius={[0, 4, 4, 0]} label={{ position: 'right', fill: CHART.textStrong, fontSize: 11 }}>
            {colors ? data.map((item, index) => <Cell key={item.label} fill={colors[index] ?? color} />) : null}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

export function SignalFrequencyChart({ data }: { data: SignalCount[] }) {
  return <HorizontalBars data={data} color={SERIES[1]} emptyText="No contributing signals recorded yet." />
}
