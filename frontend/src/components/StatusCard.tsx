import React from 'react'

export default function StatusCard({ title, children, hint, accent }: { title: string; children: React.ReactNode; hint?: React.ReactNode; accent?: string }) {
  return (
    <div className="card p-4 relative overflow-hidden">
      {accent ? <span className="absolute inset-y-0 left-0 w-1" style={{ background: accent }} aria-hidden="true" /> : null}
      <div className="text-xs font-medium uppercase tracking-wide text-gray-400">{title}</div>
      <div className="mt-2 text-lg font-semibold">{children}</div>
      {hint ? <div className="text-xs text-gray-500 mt-1">{hint}</div> : null}
    </div>
  )
}
