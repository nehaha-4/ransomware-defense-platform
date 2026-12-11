import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import type { NegotiationScenario, ScenarioOption } from '../../api'
import {
  ATTACK_VECTORS, PERSONAS, SECTORS, buildCustomScenario, deleteCustomScenario, enrichLiveScenario,
  libraryOptions, loadCustomScenarios, randomScenario, saveCustomScenario, type Persona,
} from '../../lib/negotiation/scenarios'

export type PickedScenario = { option: ScenarioOption; scenario: NegotiationScenario }
type Tab = 'library' | 'random' | 'live' | 'mine' | 'create'

const money = (value?: number | null) => (value == null ? '—' : `$${Math.round(value).toLocaleString('en-US')}`)

const PERSONA_TONE: Record<string, string> = {
  businesslike: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  aggressive: 'bg-red-500/15 text-red-300 border-red-500/30',
  erratic: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  patient: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  'data-broker': 'bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30',
}

export function PersonaChip({ persona }: { persona?: string | null }) {
  if (!persona) return null
  const label = PERSONAS[persona as Persona]?.label ?? persona
  return <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${PERSONA_TONE[persona] ?? 'bg-slate-700 text-slate-200 border-slate-600'}`}>{label}</span>
}

function ScenarioCard({ scenario, selected, onSelect, onDelete }: { scenario: NegotiationScenario; selected: boolean; onSelect: () => void; onDelete?: () => void }) {
  return (
    <div
      role="button" tabIndex={0}
      onClick={onSelect}
      onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect() } }}
      className={`text-left rounded-lg border p-3 transition cursor-pointer ${selected ? 'border-sky-400 bg-sky-500/10 ring-1 ring-sky-400/40' : 'border-slate-700/70 bg-slate-900/40 hover:border-slate-500'}`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="font-medium text-sm text-white leading-snug">{scenario.title}</div>
        <PersonaChip persona={scenario.persona} />
      </div>
      <div className="mt-1 text-xs text-slate-400">{[scenario.sector, scenario.organization].filter(Boolean).join(' · ') || `Host ${scenario.host_id}`}</div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-300">
        <span>Demand {money(scenario.demand_usd)}</span>
        <span>{scenario.deadline_hours ?? '—'} h deadline</span>
        <span className={scenario.suspected_exfiltration ? 'text-red-300' : 'text-slate-400'}>{scenario.suspected_exfiltration ? 'Data stolen' : 'Encryption only'}</span>
      </div>
      {onDelete ? (
        <button className="mt-2 text-[11px] text-slate-400 hover:text-red-300" onClick={event => { event.stopPropagation(); onDelete() }}>Delete</button>
      ) : null}
    </div>
  )
}

export default function ScenarioPicker({ liveOptions, liveWarning, selected, onSelect, disabled }: {
  liveOptions: ScenarioOption[]
  liveWarning: string | null
  selected: PickedScenario | null
  onSelect: (picked: PickedScenario) => void
  disabled?: boolean
}) {
  const [tab, setTab] = useState<Tab>('library')
  const [custom, setCustom] = useState<ScenarioOption[]>(() => loadCustomScenarios())
  const [idea, setIdea] = useState('')
  const [advanced, setAdvanced] = useState(false)
  const [form, setForm] = useState({ organization: '', sector: '', persona: '' as '' | Persona, demand: '', deadline: '', exfil: 'auto', vector: '' })
  const library = useMemo(() => libraryOptions(), [])
  const live = useMemo(() => liveOptions.filter(option => option.kind === 'incident' || option.kind === 'risk_event'), [liveOptions])

  const pick = (option: ScenarioOption, scenario = option.scenario) => onSelect({ option, scenario })
  const isSelected = (scenario: NegotiationScenario) => !!selected && (selected.scenario.scenario_id ?? selected.scenario.title) === (scenario.scenario_id ?? scenario.title)

  const generate = () => {
    const scenario = randomScenario()
    pick({ kind: 'library', id: scenario.scenario_id ?? null, label: scenario.title, scenario })
  }

  const build = () => {
    const scenario = buildCustomScenario({
      idea,
      organization: form.organization || undefined,
      sector: form.sector || undefined,
      persona: form.persona || undefined,
      demand_usd: form.demand ? Number(form.demand.replace(/[^\d]/g, '')) || undefined : undefined,
      deadline_hours: form.deadline ? Number(form.deadline) || undefined : undefined,
      suspected_exfiltration: form.exfil === 'auto' ? undefined : form.exfil === 'yes',
      attack_vector: form.vector || undefined,
    })
    saveCustomScenario(scenario)
    setCustom(loadCustomScenarios())
    pick({ kind: 'custom', id: scenario.scenario_id ?? null, label: scenario.title, scenario })
    setIdea('')
    setTab('mine')
  }

  const tabs: Array<[Tab, string]> = [
    ['library', `Scenario library (${library.length})`],
    ['random', 'Random incident'],
    ['live', `Live incidents (${live.length})`],
    ['mine', `My scenarios (${custom.length})`],
    ['create', '+ Create from my idea'],
  ]

  return (
    <div className={`card p-4 ${disabled ? 'opacity-60 pointer-events-none' : ''}`}>
      <div className="flex flex-wrap gap-1 border-b border-slate-700/60 pb-2 mb-3" role="tablist" aria-label="Scenario source">
        {tabs.map(([key, label]) => (
          <button key={key} role="tab" aria-selected={tab === key}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${tab === key ? 'bg-sky-500/20 text-sky-200' : 'text-slate-400 hover:text-white hover:bg-slate-800'}`}
            onClick={() => setTab(key)}>{label}</button>
        ))}
      </div>

      {tab === 'library' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-3 gap-2 max-h-[360px] overflow-y-auto pr-1">
          {library.map(option => <ScenarioCard key={option.id} scenario={option.scenario} selected={isSelected(option.scenario)} onSelect={() => pick(option)} />)}
        </div>
      ) : null}

      {tab === 'random' ? (
        <div className="space-y-3">
          <p className="text-sm text-slate-300">Every click builds a new incident: a different sector, organisation, attacker group, persona, demand, deadline and hidden twists. No two runs are the same.</p>
          <button className="btn btn-primary" onClick={generate}>Generate a random incident</button>
        </div>
      ) : null}

      {tab === 'live' ? (
        live.length ? (
          <div className="space-y-2 max-h-[360px] overflow-y-auto pr-1">
            <p className="text-xs text-slate-400">Built from real detections on this system. The attacker is simulated; the incident evidence is real.</p>
            {live.map(option => {
              const scenario = enrichLiveScenario(option.scenario)
              return <ScenarioCard key={`${option.kind}:${option.id}`} scenario={{ ...scenario, title: option.label, scenario_id: `${option.kind}:${option.id}` }} selected={isSelected({ ...scenario, title: option.label, scenario_id: `${option.kind}:${option.id}` })} onSelect={() => pick(option, { ...scenario, scenario_id: `${option.kind}:${option.id}` })} />
            })}
          </div>
        ) : (
          <div className="text-sm text-slate-300 space-y-2">
            <p>{liveWarning ?? 'No live detections yet.'}</p>
            <p className="text-slate-400">Create one in seconds: open <Link className="text-sky-300 underline" to="/scanner">Live Scanner</Link> and upload a suspicious test file (or, as administrator, run the safe attack simulation). The incident then appears here and you can negotiate against it.</p>
          </div>
        )
      ) : null}

      {tab === 'mine' ? (
        custom.length ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 max-h-[360px] overflow-y-auto pr-1">
            {custom.map(option => (
              <ScenarioCard key={option.id} scenario={option.scenario} selected={isSelected(option.scenario)} onSelect={() => pick(option)}
                onDelete={() => { deleteCustomScenario(option.scenario.scenario_id ?? ''); setCustom(loadCustomScenarios()) }} />
            ))}
          </div>
        ) : <p className="text-sm text-slate-400">No saved scenarios yet. Use <button className="text-sky-300 underline" onClick={() => setTab('create')}>Create from my idea</button>.</p>
      ) : null}

      {tab === 'create' ? (
        <div className="space-y-3">
          <label className="block text-sm text-slate-300" htmlFor="scenario-idea">Describe your idea in one or two sentences</label>
          <textarea id="scenario-idea" className="input w-full min-h-20" value={idea} onChange={event => setIdea(event.target.value)}
            placeholder="Example: a college during exam week; the attackers are aggressive, stole student data, want 5 lakh and give 48 hours" />
          <p className="text-xs text-slate-400">The builder reads your idea for the sector, attacker style, stolen data, amount (USD, lakh or crore) and deadline, then fills in everything else. Open the options to set fields yourself.</p>
          <button className="text-xs text-sky-300 underline" onClick={() => setAdvanced(value => !value)}>{advanced ? 'Hide options' : 'Show options'}</button>
          {advanced ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-sm">
              <input className="input" placeholder="Organisation name" value={form.organization} onChange={event => setForm({ ...form, organization: event.target.value })} />
              <select className="input" value={form.sector} onChange={event => setForm({ ...form, sector: event.target.value })}>
                <option value="">Sector: from my idea</option>
                {SECTORS.map(sector => <option key={sector} value={sector}>{sector}</option>)}
              </select>
              <select className="input" value={form.persona} onChange={event => setForm({ ...form, persona: event.target.value as Persona | '' })}>
                <option value="">Attacker style: from my idea</option>
                {(Object.keys(PERSONAS) as Persona[]).map(key => <option key={key} value={key}>{PERSONAS[key].label}: {PERSONAS[key].summary}</option>)}
              </select>
              <select className="input" value={form.exfil} onChange={event => setForm({ ...form, exfil: event.target.value })}>
                <option value="auto">Data stolen: from my idea</option>
                <option value="yes">Data was stolen</option>
                <option value="no">Encryption only</option>
              </select>
              <input className="input" inputMode="numeric" placeholder="Opening demand in USD" value={form.demand} onChange={event => setForm({ ...form, demand: event.target.value })} />
              <input className="input" inputMode="numeric" placeholder="Deadline in hours" value={form.deadline} onChange={event => setForm({ ...form, deadline: event.target.value })} />
              <select className="input sm:col-span-2" value={form.vector} onChange={event => setForm({ ...form, vector: event.target.value })}>
                <option value="">How they got in: random</option>
                {ATTACK_VECTORS.map(vector => <option key={vector} value={vector}>{vector}</option>)}
              </select>
            </div>
          ) : null}
          <button className="btn btn-primary" disabled={!idea.trim() && !form.organization.trim()} onClick={build}>Build and save scenario</button>
        </div>
      ) : null}
    </div>
  )
}
