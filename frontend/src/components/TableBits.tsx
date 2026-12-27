import React from 'react'

/** Shared helpers that keep wide evidence tables compact and readable. */

/** ISO timestamp -> { date: "10 Dec 2026", time: "07:52:09 AM" } in the viewer's local time. */
export function formatTimestamp(ts?: string | null): { date: string; time: string } {
  if (!ts) return { date: 'n/a', time: '' }
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return { date: ts.slice(0, 10), time: ts.slice(11, 19) }
  return {
    date: d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' }),
    time: d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
  }
}

/** Two-line time cell (time on top, date underneath, full value on hover). */
export function TimeCell({ ts }: { ts?: string | null }) {
  const when = formatTimestamp(ts)
  return (
    <div title={ts ?? undefined}>
      <div className="text-gray-200 tabular-nums whitespace-nowrap">{when.time || when.date}</div>
      {when.time ? <div className="text-xs text-gray-500 whitespace-nowrap">{when.date}</div> : null}
    </div>
  )
}

/** "17956:1796888630.898" -> "PID 17956"; long ids are shortened (full value goes in a tooltip). */
export function shortProcess(guid?: string | null): string {
  if (!guid) return 'n/a'
  const pid = /^(\d+)[:.]/.exec(guid)
  if (pid) return `PID ${pid[1]}`
  const demo = /^demo-proc-(\d+)$/.exec(guid)
  if (demo) return `PID ${demo[1]}`
  return guid.length > 16 ? `${guid.slice(0, 14)}…` : guid
}

/** Keep only the headline of an action: "Stop x.exe (PID 1): busiest writer ..." -> "Stop x.exe (PID 1)". */
export function shortAction(action: string): string {
  const head = action.split(/:\s/)[0].trim()
  return head.length > 60 ? `${head.slice(0, 57)}…` : head
}

/** First recommended step + "+N more"; the full list is in the tooltip. */
export function ActionsCell({ actions }: { actions: string[] }) {
  return (
    <div className="text-gray-200" title={actions.map((step, index) => `${index + 1}. ${step}`).join('\n')}>
      <div className="line-clamp-2 break-words">{actions.length ? shortAction(actions[0]) : 'none recorded'}</div>
      {actions.length > 1 ? <div className="text-xs text-gray-500 mt-0.5">+{actions.length - 1} more</div> : null}
    </div>
  )
}

/** snake_case machine words -> readable words. */
export function humanize(value: string): string {
  return value.replace(/_/g, ' ')
}

const STATUS_STYLES: Array<[RegExp, string]> = [
  [/fail|denied|error/i, 'bg-red-500/15 text-red-300 ring-red-500/30'],
  [/block|held|hold|pending|approval/i, 'bg-amber-500/15 text-amber-300 ring-amber-500/30'],
  [/success|contained|quarantin|resolved|released|executed|allowed|passed/i, 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30'],
  [/monitor|dry.?run|simulat/i, 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30'],
  [/open|observed|new/i, 'bg-sky-500/15 text-sky-300 ring-sky-500/30'],
]

export function StatusPill({ status }: { status: string }) {
  const cls = STATUS_STYLES.find(([re]) => re.test(status))?.[1] ?? 'bg-gray-500/15 text-gray-300 ring-gray-500/30'
  return <span title={status} className={`inline-block max-w-full truncate align-top px-2 py-0.5 rounded-full text-xs font-medium ring-1 ring-inset first-letter:uppercase ${cls}`}>{humanize(status)}</span>
}

function riskBarColor(risk: number): string {
  return risk >= 75 ? 'bg-red-500' : risk >= 50 ? 'bg-amber-500' : risk >= 25 ? 'bg-yellow-400' : 'bg-green-500'
}

/** Score + coloured bar + optional confidence line. */
export function RiskCell({ risk, confidence }: { risk?: number | null; confidence?: number | null }) {
  if (risk == null) return <span className="text-gray-500">—</span>
  return (
    <div>
      <div className="flex items-baseline gap-1">
        <span className="text-gray-100 font-semibold tabular-nums">{risk}</span>
        <span className="text-[10px] text-gray-500">/100</span>
      </div>
      <div className="mt-1 h-1 w-full max-w-[80px] rounded bg-gray-700 overflow-hidden">
        <div className={`h-full ${riskBarColor(risk)}`} style={{ width: `${Math.max(0, Math.min(100, risk))}%` }} />
      </div>
      {confidence != null ? <div className="mt-1 text-[11px] text-gray-500 tabular-nums" title="Confidence (signal agreement)">conf {confidence.toFixed(2)}</div> : null}
    </div>
  )
}

export const PROBABILITY_HELP = 'Estimated chance that a file with this risk score is ransomware. Measured on real and generated test files, not during live attacks. The risk score decides what happens, not this number.'
export function formatProbability(p: number): string {
  return p < 0.01 ? 'under 1%' : p > 0.99 ? 'over 99%' : `${Math.round(p * 100)}%`
}

/** The calibrated probability under a risk score; nothing for alerts that have none (decoy, process, network). */
export function ProbabilityNote({ value, label = 'chance' }: { value?: number | null; label?: string }) {
  if (value == null) return null
  return <div className="mt-1 text-[11px] text-gray-400 tabular-nums whitespace-nowrap" title={PROBABILITY_HELP}>{formatProbability(value)} {label}</div>
}

/** First signal in readable words + "+N more"; the full list is in the tooltip. */
export function SignalsCell({ signals, sub }: { signals: string[]; sub?: string }) {
  return (
    <div>
      <div className="line-clamp-2 break-words text-gray-300" title={signals.join(', ')}>
        {signals.length > 0 ? humanize(signals[0]) : 'none recorded'}
        {signals.length > 1 ? <span className="ml-1.5 text-xs text-gray-500 whitespace-nowrap">+{signals.length - 1} more</span> : null}
      </div>
      {sub ? <div className="text-xs text-gray-500 mt-0.5 truncate" title={sub}>{sub}</div> : null}
    </div>
  )
}

/** Only events from the last `minutes` count as "current"; older ones are history. */
export const ACTIVE_WINDOW_MINUTES = 30
export function isRecent(ts?: string | null, minutes = ACTIVE_WINDOW_MINUTES, now = Date.now()): boolean {
  if (!ts) return false
  const t = Date.parse(ts)
  return Number.isFinite(t) && now - t <= minutes * 60_000
}

/** Green "all clear" strip shown when nothing HIGH/CRITICAL happened recently. */
export function AllClear({ total, minutes = ACTIVE_WINDOW_MINUTES }: { total: number; minutes?: number }) {
  return (
    <div className="mb-4 rounded-lg border border-emerald-600/40 bg-emerald-500/10 px-4 py-3 text-sm flex items-center gap-3">
      <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shrink-0" />
      <span className="text-emerald-100 font-semibold">No active HIGH or CRITICAL threats</span>
      <span className="text-emerald-200/80">in the last {minutes} minutes. Normal files and programs score LOW. {total > 0 ? 'Older events stay listed below as history.' : ''}</span>
    </div>
  )
}
