import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import Badge from '../components/Badge'
import ScenarioPicker, { PersonaChip, type PickedScenario } from '../components/negotiation/ScenarioPicker'
import {
  ApiError, analyzeAttackerStatement, endNegotiation, getNegotiationScenarios, getOllamaStatus, streamNegotiation, startNegotiation,
  type NegotiationEngine, type NegotiationSession, type OllamaStatus, type ScenarioOption, type SimEvent, type StatementAnalysis,
} from '../api'
import {
  OFFLINE_SCENARIO, coachTip, hoursLeft, liveScore, markDefenderActive, offlineTick, scoreBreakdown, suggestMoves,
  SAMPLE_STATEMENTS,
} from '../lib/offlineNegotiation'
import { PERSONAS, freshScenario, type Persona } from '../lib/negotiation/scenarios'
import { isDemoMode } from '../lib/preferences'
import PageGuide from '../components/PageGuide'

const CLOCKS = { off: 0, normal: 60_000, fast: 10_000 } as const
type ClockSpeed = keyof typeof CLOCKS

function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message
  if (error instanceof DOMException && (error.name === 'AbortError' || error.name === 'TimeoutError')) {
    return 'The AI model took too long to respond. Switch to the fast engine, or check that Ollama is running.'
  }
  if (error instanceof Error) return error.message
  return 'The negotiation request failed.'
}

const money = (value: number) => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 0 }).format(value)

function formatLeft(hours: number): string {
  if (hours <= 0) return 'expired'
  const h = Math.floor(hours)
  const m = Math.floor((hours - h) * 60)
  return `${h}h ${String(m).padStart(2, '0')}m`
}

function scoreColor(score: number) {
  return score >= 70 ? '#00a888' : score >= 45 ? '#d28e05' : '#dc3c3d'
}

function ScoreGauge({ score }: { score: number }) {
  const angle = (score / 100) * 283
  return (
    <div className="relative w-24 h-24 shrink-0" role="img" aria-label={`Defender score ${score} of 100`}>
      <svg viewBox="0 0 100 100" className="w-24 h-24 -rotate-90">
        <circle cx="50" cy="50" r="45" fill="none" stroke="rgba(148,163,184,0.18)" strokeWidth="8" />
        <circle cx="50" cy="50" r="45" fill="none" stroke={scoreColor(score)} strokeWidth="8" strokeLinecap="round" strokeDasharray={`${angle} 283`} style={{ transition: 'stroke-dasharray 0.6s ease' }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="text-2xl font-semibold text-white">{score}</div>
        <div className="text-[10px] text-slate-400">/ 100</div>
      </div>
    </div>
  )
}

type TimelineItem = { kind: 'message'; role: 'attacker' | 'defender'; text: string; round: number; at: string } | { kind: 'event'; event: SimEvent; at: string }

/** A new incident every visit (different organisation, attacker, persona, demand, deadline and files). */
function freshPick(): PickedScenario {
  const scenario = freshScenario()
  return { option: { kind: 'library', id: scenario.scenario_id ?? null, label: scenario.title, scenario }, scenario }
}

export default function NegotiationSimulator() {
  const [liveOptions, setLiveOptions] = useState<ScenarioOption[]>([])
  const [liveWarning, setLiveWarning] = useState<string | null>(null)
  const [ollama, setOllama] = useState<OllamaStatus | null>(null)
  const [engine, setEngine] = useState<NegotiationEngine>('fast')
  const [clock, setClock] = useState<ClockSpeed>('normal')
  const [picked, setPicked] = useState<PickedScenario | null>(() => freshPick())
  const [session, setSession] = useState<NegotiationSession | null>(null)
  const [draft, setDraft] = useState('')
  const [statement, setStatement] = useState('')
  const [analysedText, setAnalysedText] = useState('')
  const [analysis, setAnalysis] = useState<StatementAnalysis | null>(null)
  const [replyStatus, setReplyStatus] = useState<string | null>(null)
  const [analysisStatus, setAnalysisStatus] = useState<string | null>(null)
  const [partial, setPartial] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [, setTick] = useState(0)
  const transcriptRef = useRef<HTMLDivElement | null>(null)
  const replyLock = useRef(false)
  const analysisLock = useRef(false)

  useEffect(() => {
    let mounted = true
    void getNegotiationScenarios().then(body => {
      if (!mounted) return
      setLiveOptions(body.options)
      setLiveWarning(body.warning)
    })
    void getOllamaStatus().then(status => { if (mounted) setOllama(status) })
    return () => { mounted = false }
  }, [])

  useEffect(() => {
    const node = transcriptRef.current
    if (node) node.scrollTop = node.scrollHeight
  }, [session?.messages.length, session?.events?.length, replyStatus, partial])

  const animate = useCallback(async (text: string) => {
    setPartial('')
    for (const word of text.split(/(\s+)/)) {
      setPartial(current => (current ?? '') + word)
      await new Promise(resolve => setTimeout(resolve, 14))
    }
  }, [])

  // Live clock: the attacker acts on its own when the deadline expires or the defender goes quiet.
  useEffect(() => {
    const timer = window.setInterval(() => {
      setTick(value => value + 1)
      if (!session || session.status !== 'active' || session.engine !== 'fast' || replyLock.current) return
      const result = offlineTick(session.session_id, CLOCKS[clock])
      if (!result) return
      replyLock.current = true
      setReplyStatus('Attacker is typing...')
      void (async () => {
        await new Promise(resolve => setTimeout(resolve, 700))
        await animate(result.text)
        setSession(result.session)
        setPartial(null)
        setReplyStatus(null)
        replyLock.current = false
      })()
    }, 1000)
    return () => window.clearInterval(timer)
  }, [session, clock, animate])

  const scenario = session?.scenario ?? picked?.scenario ?? null
  const replying = replyStatus !== null
  const active = session?.status === 'active'
  const fast = session?.engine === 'fast'
  const score = session ? (fast ? liveScore(session) : session.report?.defender_score ?? null) : null
  const suggestions = useMemo(() => (fast ? suggestMoves(session) : []), [session, fast])
  const lastAttacker = session ? [...session.messages].reverse().find(message => message.role === 'attacker') : undefined
  const left = session ? hoursLeft(session, CLOCKS[clock]) : null

  const timeline: TimelineItem[] = useMemo(() => {
    if (!session) return []
    const items: TimelineItem[] = [
      ...session.messages.map(message => ({ kind: 'message' as const, role: message.role, text: message.content, round: message.round, at: message.created_at })),
      ...(session.events ?? []).map(event => ({ kind: 'event' as const, event, at: event.created_at })),
    ]
    return items.sort((a, b) => a.at.localeCompare(b.at))
  }, [session])

  const applyStreamEvent = (event: { type: string; text?: string }) => {
    if (event.type === 'reset') setPartial('')
    else if (event.type === 'delta' && event.text) setPartial(current => (current ?? '') + event.text)
  }

  const start = async () => {
    if (replyLock.current || !picked) return
    const { option } = picked
    const live = option.kind === 'incident' || option.kind === 'risk_event'
    const input = option.kind === 'incident' && option.id
      ? { incident_id: option.id, defer_opening: true }
      : option.kind === 'risk_event' && option.id
        ? { risk_event_id: option.id, defer_opening: true }
        : { defer_opening: true }
    replyLock.current = true
    setReplyStatus(engine === 'ai' ? 'Loading the AI model...' : 'Connecting to the attacker...')
    setError(null)
    setPartial(null)
    setAnalysis(null)
    try {
      const created = await startNegotiation(engine === 'ai' && live ? input : { defer_opening: true }, engine, picked.scenario)
      setSession(created)
      setDraft('')
      setPartial('')
      setReplyStatus('Attacker is typing...')
      const finished = await streamNegotiation(`/api/negotiation/sessions/${created.session_id}/opening/stream`, {}, applyStreamEvent)
      setSession({ ...finished, engine: created.engine, deadline_set_at: finished.deadline_set_at ?? Date.now() })
      setPartial(null)
    } catch (err) {
      setPartial(null)
      setError(errorText(err))
    } finally {
      replyLock.current = false
      setReplyStatus(null)
    }
  }

  const send = async (text = draft) => {
    const content = text.trim()
    if (!session || !content || replyLock.current) return
    const previous = session
    replyLock.current = true
    if (fast) markDefenderActive(session.session_id)
    setReplyStatus('Attacker is typing...')
    setError(null)
    setDraft('')
    setPartial('')
    setSession({ ...session, messages: [...session.messages, { role: 'defender', content, round: session.current_round + 1, created_at: new Date().toISOString() }] })
    try {
      const finished = await streamNegotiation(`/api/negotiation/sessions/${session.session_id}/messages/stream`, { content }, applyStreamEvent)
      setSession({ ...finished, engine: previous.engine, deadline_set_at: finished.deadline_set_at ?? previous.deadline_set_at })
      setPartial(null)
    } catch (err) {
      setSession(previous)
      setDraft(content)
      setPartial(null)
      setError(errorText(err))
    } finally {
      replyLock.current = false
      setReplyStatus(null)
    }
  }

  const finish = async () => {
    if (!session || replyLock.current) return
    replyLock.current = true
    setReplyStatus('Writing the debrief...')
    setError(null)
    try {
      const ended = await endNegotiation(session.session_id)
      setSession({ ...ended, engine: session.engine })
      window.setTimeout(() => document.getElementById('debrief')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 100)
    } catch (err) {
      setError(errorText(err))
    } finally {
      replyLock.current = false
      setReplyStatus(null)
    }
  }

  const analyze = async (text = statement) => {
    const value = text.trim()
    if (!value || analysisLock.current) return
    analysisLock.current = true
    setStatement(value)
    setAnalysisStatus('Analysing...')
    try {
      setAnalysis(await analyzeAttackerStatement(value, session?.engine === 'ai' ? session.session_id : undefined))
      setAnalysedText(value)
      window.setTimeout(() => document.getElementById('analysis-result')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 50)
    } catch (err) {
      setError(errorText(err))
    } finally {
      analysisLock.current = false
      setAnalysisStatus(null)
    }
  }

  const exportReport = () => {
    if (!session?.report) return
    const r = session.report
    const lines = [
      'RANSOMWARE NEGOTIATION TRAINING - DEBRIEF',
      `Scenario: ${session.scenario.title}`,
      `Organisation: ${session.scenario.organization ?? '—'} (${session.scenario.sector ?? '—'})`,
      `Attacker: ${session.scenario.attacker_group ?? '—'}, ${session.scenario.persona ?? '—'} persona`,
      `Engine: ${session.ollama_model}`,
      `Date: ${new Date().toLocaleString()}`,
      '',
      `Score: ${r.defender_score}/100${r.grade ? ` (grade ${r.grade})` : ''}  Effectiveness: ${r.negotiation_effectiveness}`,
      `Outcome: ${r.outcome.replace(/_/g, ' ')}  Rounds: ${r.rounds}`,
      `Demand: ${money(r.initial_demand_usd)} -> ${money(r.final_demand_usd)}`,
      '',
      ...(r.score_breakdown ?? []).map(item => `${item.points >= 0 ? '+' : ''}${item.points}  ${item.label}`),
      '',
      `Attacker tactics: ${r.attacker_tactics.join(', ') || 'none'}`,
      `Twists: ${(r.twists ?? []).join('; ') || 'none'}`,
      `Risky disclosures: ${r.risky_information_disclosed.join('; ') || 'none'}`,
      '',
      r.defender_performance, r.defender_strategy, r.negotiation_progression, r.final_risk_assessment,
      '',
      'Recommended next steps:', ...r.recommended_next_steps.map(step => `- ${step}`),
      '',
      'TRANSCRIPT',
      ...session.messages.map(message => `[${message.role.toUpperCase()} r${message.round}] ${message.content}`),
    ]
    const blob = new Blob([lines.join('\n')], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `negotiation-debrief-${new Date().toISOString().slice(0, 10)}.txt`
    link.click()
    URL.revokeObjectURL(url)
  }

  const aiAvailable = !!ollama?.available && !isDemoMode()

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title">Negotiation Simulator</h1>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">Live ransomware-negotiation training against a simulated attacker. The attacker is fictional and cannot touch files, accounts or payments.</p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <div className="flex rounded-lg border border-slate-700 overflow-hidden" role="radiogroup" aria-label="Attacker engine">
            <button role="radio" aria-checked={engine === 'fast'} className={`px-3 py-1.5 ${engine === 'fast' ? 'bg-sky-500/25 text-sky-100' : 'text-slate-300 hover:bg-slate-800'}`} disabled={active} onClick={() => setEngine('fast')}>Fast engine · instant</button>
            <button role="radio" aria-checked={engine === 'ai'} title={aiAvailable ? `Local AI model: ${ollama?.model}` : ollama?.message ?? 'Checking for Ollama...'} className={`px-3 py-1.5 ${engine === 'ai' ? 'bg-violet-500/25 text-violet-100' : 'text-slate-300 hover:bg-slate-800'} disabled:opacity-40`} disabled={active || !aiAvailable} onClick={() => setEngine('ai')}>AI model{aiAvailable ? ` · ${ollama?.model}` : ' · not installed'}</button>
          </div>
          <label className="flex items-center gap-1 text-slate-400">Clock
            <select className="input py-1 text-xs" value={clock} onChange={event => setClock(event.target.value as ClockSpeed)} aria-label="Simulation clock speed">
              <option value="normal">1 min = 1 hour</option>
              <option value="fast">10 s = 1 hour</option>
              <option value="off">Paused</option>
            </select>
          </label>
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 ${active ? 'border-red-500/50 text-red-200' : 'border-slate-600 text-slate-300'}`}>
            <span className={`h-2 w-2 rounded-full ${active ? 'bg-red-400 animate-pulse' : 'bg-slate-500'}`} />{active ? 'LIVE SIMULATION' : session ? 'ENDED' : 'READY'}
          </span>
        </div>
      </div>
      <PageGuide page="negotiation" />

      {error ? <div className="bg-red-950/70 border border-red-800 text-red-100 rounded-lg p-3 text-sm">{error}</div> : null}

      {!session ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2">
            <ScenarioPicker liveOptions={liveOptions} liveWarning={liveWarning} selected={picked} onSelect={value => { setPicked(value); setError(null) }} disabled={replying} />
          </div>
          <div className="card p-4 space-y-3">
            <div className="text-xs uppercase tracking-wider text-slate-400">Incident briefing</div>
            {picked ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="text-white font-semibold">{picked.scenario.title}</div>
                  <Badge severity={picked.scenario.risk_label === 'unknown' ? 'info' : picked.scenario.risk_label}>{picked.scenario.risk_label}</Badge>
                </div>
                <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-sm">
                  <dt className="text-slate-400">Victim</dt><dd>{picked.scenario.organization ?? '—'}{picked.scenario.sector ? ` · ${picked.scenario.sector}` : ''}</dd>
                  <dt className="text-slate-400">Attacker</dt><dd className="flex items-center gap-2 flex-wrap">{picked.scenario.attacker_group ?? 'Assigned at start'} <PersonaChip persona={picked.scenario.persona} /></dd>
                  <dt className="text-slate-400">Entry</dt><dd>{picked.scenario.attack_vector ?? 'Unknown'}</dd>
                  <dt className="text-slate-400">Demand</dt><dd>{picked.scenario.demand_usd ? money(picked.scenario.demand_usd) : 'Set from risk'} · {picked.scenario.deadline_hours ?? '—'} h</dd>
                  <dt className="text-slate-400">Files</dt><dd className="break-words">{picked.scenario.affected_files.slice(0, 3).join(', ') || '—'}</dd>
                  <dt className="text-slate-400">Data stolen</dt><dd>{picked.scenario.suspected_exfiltration == null ? 'Unknown' : picked.scenario.suspected_exfiltration ? 'Yes' : 'No evidence'}</dd>
                </dl>
                {picked.scenario.briefing ? <p className="text-sm text-slate-300">{picked.scenario.briefing}</p> : null}
                {picked.scenario.persona ? <p className="text-xs text-slate-400">{PERSONAS[picked.scenario.persona as Persona]?.summary}</p> : null}
                {picked.scenario.twists?.length ? <p className="text-xs text-amber-300/90">{picked.scenario.twists.length} hidden twist(s) may happen during the negotiation.</p> : null}
              </>
            ) : <p className="text-sm text-slate-400">Pick a scenario.</p>}
            <button className="btn btn-primary w-full justify-center" disabled={replying || !picked} onClick={() => void start()}>
              {replying ? replyStatus : 'Start live negotiation'}
            </button>
            <p className="text-[11px] text-slate-500">{engine === 'fast' ? 'Fast engine: replies in under a second.' : 'AI model: replies are generated by your local Ollama model and can take 10 to 60 seconds on a laptop.'}</p>
          </div>
        </div>
      ) : null}

      {session ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          {/* Situation board */}
          <div className="xl:col-span-3 space-y-4">
            <div className="card p-4">
              <div className="text-xs uppercase tracking-wider text-slate-400 mb-3">Situation board</div>
              <div className="flex items-center gap-4">
                {score != null ? <ScoreGauge score={score} /> : <div className="text-sm text-slate-400">Score at the end</div>}
                <div className="text-sm space-y-1">
                  <div className="text-slate-400">Defender score {fast ? '(live)' : ''}</div>
                  <div className="text-slate-300">Round {session.current_round}</div>
                  <div className="flex items-center gap-1"><PersonaChip persona={session.scenario.persona} /></div>
                </div>
              </div>
              <div className="mt-4 grid grid-cols-2 gap-2 text-sm">
                <div className="rounded-lg bg-slate-900/60 p-2"><div className="text-[11px] text-slate-400">Current demand</div><div className="font-semibold text-white">{money(session.current_demand_usd)}</div><div className="text-[11px] text-slate-500">from {money(session.initial_demand_usd)}</div></div>
                <div className="rounded-lg bg-slate-900/60 p-2"><div className="text-[11px] text-slate-400">Deadline</div><div className={`font-semibold ${left != null && left < 12 ? 'text-red-300' : 'text-white'}`}>{active && left != null && CLOCKS[clock] ? formatLeft(left) : `${session.deadline_hours} h`}</div><div className="text-[11px] text-slate-500">{CLOCKS[clock] ? 'simulated time' : 'clock paused'}</div></div>
                <div className="rounded-lg bg-slate-900/60 p-2"><div className="text-[11px] text-slate-400">Proof</div><div>{session.proof_requested ? (session.proof_provided ? 'Provided' : 'Requested') : <span className="text-amber-300">Not asked</span>}</div></div>
                <div className="rounded-lg bg-slate-900/60 p-2"><div className="text-[11px] text-slate-400">Leak threat</div><div className={session.data_leak_threat === 'escalated' ? 'text-red-300' : session.data_leak_threat === 'threatened' ? 'text-amber-300' : ''}>{session.data_leak_threat.replace('_', ' ')}</div></div>
              </div>
              <div className="mt-3">
                <div className="flex justify-between text-[11px] text-slate-400"><span>Threat escalation</span><span>{session.threat_escalation}/6</span></div>
                <div className="mt-1 h-1.5 rounded bg-slate-800 overflow-hidden"><div className="h-full bg-gradient-to-r from-amber-400 to-red-500 transition-all" style={{ width: `${Math.min(100, (session.threat_escalation / 6) * 100)}%` }} /></div>
              </div>
            </div>
            {(session.demand_history?.length ?? 0) > 1 ? (
              <div className="card p-4">
                <div className="text-xs uppercase tracking-wider text-slate-400 mb-2">Demand by round</div>
                <div className="h-32">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={session.demand_history} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
                      <CartesianGrid stroke="rgba(148,163,184,0.12)" vertical={false} />
                      <XAxis dataKey="round" tick={{ fill: '#94a3b8', fontSize: 10 }} tickLine={false} axisLine={false} />
                      <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} tickLine={false} axisLine={false} width={48} tickFormatter={(value: number) => `$${Math.round(value / 1000)}k`} />
                      <Tooltip contentStyle={{ background: '#0f172a', border: '1px solid #334155', fontSize: 12 }} formatter={(value) => [money(Number(value)), 'Demand']} labelFormatter={(label) => `Round ${label}`} />
                      <Line type="stepAfter" dataKey="demand" stroke="#e76624" strokeWidth={2} dot={{ r: 2 }} isAnimationActive={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            ) : null}
            <div className="card p-4 text-sm">
              <div className="text-xs uppercase tracking-wider text-slate-400 mb-2">Attacker tactics seen</div>
              <div className="flex flex-wrap gap-1">{session.attacker_tactics.length ? session.attacker_tactics.map(tactic => <span key={tactic} className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-200">{tactic}</span>) : <span className="text-slate-400">None yet</span>}</div>
            </div>
          </div>

          {/* Conversation */}
          <div className="xl:col-span-6 card p-4 flex flex-col min-h-[620px]">
            <div className="flex items-center justify-between mb-3">
              <div>
                <div className="text-sm font-semibold text-white">{session.scenario.attacker_group ?? 'Attacker'} ⇄ {session.scenario.organization ?? 'Defender'}</div>
                <div className="text-[11px] text-slate-400">{session.scenario.title} · {session.ollama_model}</div>
              </div>
              {active ? <button className="btn" disabled={replying} onClick={() => void finish()}>End and debrief</button> : null}
            </div>
            <div ref={transcriptRef} className="flex-1 overflow-y-auto space-y-3 pr-1 max-h-[520px]" aria-live="polite">
              {timeline.map((item, index) => item.kind === 'event' ? (
                <div key={item.event.id} className={`text-center text-[11px] px-3 py-1.5 rounded-md border ${item.event.kind === 'twist' ? 'border-amber-500/40 bg-amber-500/10 text-amber-200' : item.event.kind === 'clock' ? 'border-red-500/40 bg-red-500/10 text-red-200' : 'border-slate-700 text-slate-400'}`}>
                  {item.event.kind === 'twist' ? 'TWIST · ' : item.event.kind === 'clock' ? 'CLOCK · ' : ''}{item.event.text}
                </div>
              ) : (
                <div key={`${item.at}-${index}`} className={`flex ${item.role === 'defender' ? 'justify-end' : 'justify-start'}`}>
                  <div className={`max-w-[85%] rounded-xl px-3 py-2 text-sm ${item.role === 'attacker' ? 'bg-red-950/70 border border-red-900/80 rounded-tl-sm' : 'bg-sky-900/40 border border-sky-800/60 rounded-tr-sm'}`}>
                    <div className="text-[10px] uppercase tracking-wide text-slate-400 mb-0.5">{item.role === 'attacker' ? session.scenario.attacker_group ?? 'Attacker' : 'You (defender)'} · round {item.round}</div>
                    <div className="whitespace-pre-wrap">{item.text}</div>
                  </div>
                </div>
              ))}
              {partial !== null ? (
                <div className="flex justify-start">
                  <div className="max-w-[85%] rounded-xl rounded-tl-sm px-3 py-2 text-sm bg-red-950/70 border border-red-900/80">
                    <div className="text-[10px] uppercase tracking-wide text-slate-400 mb-0.5">{session.scenario.attacker_group ?? 'Attacker'} · typing</div>
                    {partial ? <div className="whitespace-pre-wrap">{partial}</div> : <div className="flex gap-1 py-1" aria-label="Attacker is typing"><span className="typing-dot" /><span className="typing-dot" /><span className="typing-dot" /></div>}
                  </div>
                </div>
              ) : replyStatus ? <div className="text-xs text-amber-300">{replyStatus}</div> : null}
            </div>
            {active ? (
              <div className="mt-3 border-t border-slate-700/60 pt-3">
                {suggestions.length ? (
                  <div className="mb-2">
                    <div className="text-[11px] text-slate-400 mb-1">Suggested replies: click one to put it in the box, edit it if you like, then press Send</div>
                    <div className="flex flex-wrap gap-1.5">
                      {suggestions.map(item => (
                        <button key={item.label} title={item.why} className="rounded-full border border-slate-600 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-200 hover:border-sky-400 hover:text-white disabled:opacity-40" disabled={replying} onClick={() => setDraft(item.text)}>{item.label}</button>
                      ))}
                    </div>
                  </div>
                ) : null}
                <textarea
                  className="input w-full min-h-20"
                  aria-label="Your reply"
                  placeholder="Type your own reply as the defender, or click a suggestion above. Enter sends, Shift+Enter adds a new line."
                  value={draft}
                  disabled={replying}
                  onChange={event => { setDraft(event.target.value); if (fast) markDefenderActive(session.session_id) }}
                  onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); void send() } }}
                />
                <div className="mt-2 flex flex-wrap gap-2">
                  <button className="btn btn-primary" disabled={replying || !draft.trim()} onClick={() => void send()}>Send</button>
                  {lastAttacker ? <button className="btn" disabled={analysisStatus !== null} onClick={() => void analyze(lastAttacker.content)}>Analyse attacker's last message</button> : null}
                </div>
              </div>
            ) : null}
          </div>

          {/* Coach */}
          <div className="xl:col-span-3 space-y-4">
            <div className="card p-4 text-sm space-y-2">
              <div className="text-xs uppercase tracking-wider text-slate-400">Coach</div>
              <p className="text-slate-200">{fast ? coachTip(session) : 'AI mode: the coach and live score are shown in the fast engine. Your debrief is written by the model at the end.'}</p>
              {session.last_defender_read ? <p className="text-slate-400 text-xs border-l-2 border-sky-500/50 pl-2">{session.last_defender_read}</p> : null}
            </div>
            {fast ? (
              <div className="card p-4 text-sm space-y-3">
                <div>
                  <div className="text-xs uppercase tracking-wider text-emerald-400/90 mb-1">Good moves</div>
                  {(session.good_moves ?? []).length ? <ul className="space-y-1">{session.good_moves!.map(move => <li key={move} className="text-emerald-200 text-xs">✓ {move}</li>)}</ul> : <p className="text-xs text-slate-500">None yet</p>}
                </div>
                <div>
                  <div className="text-xs uppercase tracking-wider text-red-400/90 mb-1">Risky disclosures</div>
                  {session.risky_disclosures.length ? <ul className="space-y-1">{session.risky_disclosures.map(item => <li key={item} className="text-red-200 text-xs">✕ {item}</li>)}</ul> : <p className="text-xs text-slate-500">None. Keep it that way.</p>}
                </div>
              </div>
            ) : null}
            <div className="card p-4 text-sm space-y-2">
              <div className="text-xs uppercase tracking-wider text-slate-400">Statement analyser</div>
              <p className="text-xs text-slate-400">Type or paste what the attacker says, or try an example. You get the tactic behind it, what to do, and a reply you can use.</p>
              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_STATEMENTS.map(item => (
                  <button key={item.label} type="button" title={item.text} className="rounded-full border border-slate-600 bg-slate-800/70 px-2.5 py-1 text-xs text-slate-200 hover:border-sky-400 hover:text-white disabled:opacity-40" disabled={analysisStatus !== null} onClick={() => void analyze(item.text)}>{item.label}</button>
                ))}
                {lastAttacker ? <button type="button" className="rounded-full border border-sky-600/60 bg-sky-500/10 px-2.5 py-1 text-xs text-sky-200 hover:border-sky-400 disabled:opacity-40" disabled={analysisStatus !== null} onClick={() => void analyze(lastAttacker.content)}>Attacker's last message</button> : null}
              </div>
              <textarea className="input w-full min-h-20 text-xs" aria-label="Attacker statement to analyse" placeholder="For example: Pay $50,000 within 48 hours or your data will be released." value={statement} onChange={event => setStatement(event.target.value)} />
              <button className="btn" disabled={analysisStatus !== null || !statement.trim()} onClick={() => void analyze()}>{analysisStatus ?? 'Analyse statement'}</button>
              {analysis && statement.trim() !== analysedText ? <p className="text-xs text-amber-300">The text has changed. Press "Analyse statement" again for a new result.</p> : null}
              {analysis ? (
                <div id="analysis-result" className={`space-y-2 text-xs ${statement.trim() !== analysedText ? 'opacity-50' : ''}`} aria-live="polite">
                  <div className="flex gap-2 items-center"><Badge severity={analysis.severity}>{analysis.severity}</Badge><span className="text-slate-300">Pressure: {analysis.negotiation_pressure}</span></div>
                  <div><span className="text-slate-400">Tactic:</span> {analysis.attacker_tactic}</div>
                  <div><span className="text-slate-400">Type of threat:</span> {analysis.threat_type}</div>
                  <div><span className="text-slate-400">Why:</span> {analysis.explanation}</div>
                  <div><span className="text-slate-400">What to do:</span> {analysis.recommended_defensive_action}</div>
                  <div className="rounded bg-slate-900/70 p-2"><div className="text-slate-400 mb-0.5">Suggested reply</div>{analysis.recommended_response}</div>
                  <div><span className="text-slate-400">Do not reveal:</span> {analysis.avoid_revealing.join(', ')}</div>
                  {active ? <button className="text-sky-300 underline" onClick={() => setDraft(analysis.recommended_response)}>Use as my reply</button> : null}
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {session?.report ? (
        <div className="card p-5 text-sm" id="debrief">
          <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
            <div>
              <div className="text-xs uppercase tracking-wider text-slate-400">Debrief</div>
              <div className="text-lg font-semibold text-white mt-1">{session.scenario.title}</div>
              <div className="text-slate-400">{session.report.outcome.replace(/_/g, ' ')} · {session.report.rounds} round(s) · {money(session.report.initial_demand_usd)} → {money(session.report.final_demand_usd)}</div>
            </div>
            <div className="flex items-center gap-4">
              <ScoreGauge score={session.report.defender_score} />
              {session.report.grade ? <div className="text-5xl font-bold" style={{ color: scoreColor(session.report.defender_score) }}>{session.report.grade}</div> : null}
            </div>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div>
              <div className="text-xs uppercase tracking-wider text-slate-400 mb-2">How the score was built</div>
              <ul className="space-y-1">
                {(session.report.score_breakdown ?? (fast ? scoreBreakdown(session) : [])).map(item => (
                  <li key={item.label} className="flex justify-between gap-3"><span className="text-slate-300">{item.label}</span><span className={item.points >= 0 ? 'text-emerald-300' : 'text-red-300'}>{item.points >= 0 ? '+' : ''}{item.points}</span></li>
                ))}
              </ul>
            </div>
            <div className="space-y-2">
              <div><span className="text-slate-400">Effectiveness:</span> {session.report.negotiation_effectiveness}</div>
              <div>{session.report.defender_performance}</div>
              <div><span className="text-slate-400">Strategy:</span> {session.report.defender_strategy || '—'}</div>
              <div><span className="text-slate-400">Progression:</span> {session.report.negotiation_progression || '—'}</div>
              <div><span className="text-slate-400">Tactics faced:</span> {session.report.attacker_tactics.join(', ') || 'none'}</div>
              {session.report.twists?.length ? <div><span className="text-slate-400">Twists:</span> {session.report.twists.join('; ')}</div> : null}
              <div><span className="text-slate-400">Risky disclosures:</span> {session.report.risky_information_disclosed.join('; ') || 'none'}</div>
              <div className="text-amber-200">{session.report.final_risk_assessment}</div>
            </div>
            <div>
              <div className="text-xs uppercase tracking-wider text-slate-400 mb-2">Recommended next steps</div>
              <ul className="list-disc pl-5 space-y-1">{session.report.recommended_next_steps.map(step => <li key={step}>{step}</li>)}</ul>
              <div className="mt-4 flex gap-2">
                <button className="btn btn-primary" onClick={exportReport}>Download debrief</button>
                <button className="btn" onClick={() => { setSession(null); setAnalysis(null); setPicked(freshPick()) }}>New scenario</button>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  )
}
