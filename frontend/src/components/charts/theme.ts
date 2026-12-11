/**
 * Chart tokens for the dark dashboard surface.
 * Severity uses the status palette (critical/serious/warning) plus blue for LOW,
 * always paired with a text label so colour never carries meaning alone.
 * Categorical slots are used in fixed order, never cycled.
 */
export const SEVERITY_COLOR = {
  critical: '#dc3c3d',
  high: '#f18a59',
  medium: '#fbb315',
  low: '#338ced',
  info: '#9c9c9c',
} as const

export const SERIES = ['#338ced', '#e76624', '#00a888', '#d28e05'] as const

export const CHART = {
  grid: '#303a48',
  axis: '#5b6676',
  text: '#9ca3af',
  textStrong: '#e5e7eb',
  surface: '#111827',
  tooltipBg: '#0b1220',
  tooltipBorder: '#334155',
}

export const axisProps = {
  stroke: CHART.axis,
  tick: { fill: CHART.text, fontSize: 11 },
  tickLine: false,
  axisLine: { stroke: CHART.axis },
} as const

export const tooltipProps = {
  contentStyle: { background: CHART.tooltipBg, border: `1px solid ${CHART.tooltipBorder}`, borderRadius: 8, fontSize: 12, color: CHART.textStrong },
  labelStyle: { color: CHART.textStrong, fontWeight: 600 },
  itemStyle: { color: CHART.textStrong },
  cursor: { stroke: CHART.axis, strokeDasharray: '3 3' },
} as const
