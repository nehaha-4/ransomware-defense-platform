import React from 'react'

export default function ChartCard({ title, subtitle, children, footnote, action, className = '' }: {
  title: string
  subtitle?: string
  children: React.ReactNode
  footnote?: React.ReactNode
  action?: React.ReactNode
  className?: string
}) {
  return (
    <section className={`card p-5 min-w-0 ${className}`}>
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <h3 className="text-sm font-semibold text-gray-100">{title}</h3>
          {subtitle ? <p className="text-xs text-gray-400 mt-0.5">{subtitle}</p> : null}
        </div>
        {action}
      </div>
      {children}
      {footnote ? <p className="chart-footnote">{footnote}</p> : null}
    </section>
  )
}

export function ChartEmpty({ children }: { children: React.ReactNode }) {
  return <div className="chart-empty">{children}</div>
}

export function LegendDot({ color, label, value }: { color: string; label: string; value?: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-gray-300">
      <span className="inline-block w-2.5 h-2.5 rounded-sm" style={{ background: color }} aria-hidden="true" />
      {label}{value != null ? <span className="text-gray-100 font-semibold tabular-nums ml-0.5">{value}</span> : null}
    </span>
  )
}
