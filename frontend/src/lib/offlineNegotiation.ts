/**
 * Fast simulation engine for the Negotiation Simulator.
 *
 * A rule-based attacker that answers instantly (no AI model needed). Each
 * scenario carries a persona (businesslike, aggressive, erratic, patient,
 * data broker) that changes tone, concession speed and price floor. The engine
 * reads the defender's message for ~18 intents (proof requests, offers, time,
 * backups, law enforcement, payment questions, risky disclosures and more),
 * fires scenario twists over time, runs a simulated deadline clock, scores the
 * defender live and suggests next moves. Phrasing varies on every run.
 *
 * Training use only: it never produces payment details, wallet addresses or
 * operational instructions.
 */
import type {
  NegotiationMessage, NegotiationReport, NegotiationScenario, NegotiationSession,
  NegotiationStreamEvent, ScenarioOption, SimEvent, StatementAnalysis,
} from '../api'
import { PERSONAS, TWISTS, randomScenario, type Persona, type Twist } from './negotiation/scenarios'

export const OFFLINE_MODEL = 'Fast simulation engine (instant, no AI model)'
const sessions = new Map<string, NegotiationSession>()

export const OFFLINE_SCENARIO: NegotiationScenario = {
  source: 'demo',
  incident_id: null,
  risk_event_id: null,
  title: 'Demo: finance file server encryption',
  host_id: 'SRV-FILES-02',
  risk_level: 86,
  risk_label: 'critical',
  affected_files: ['invoices-2026.xlsx.locked', 'payroll_q3.csv.locked', 'contracts/*.docx.locked'],
  entropy_summary: 'Mean write entropy 7.93 bits/byte across 412 files in 4 minutes',
  network_indicators: ['Outbound TLS to 203.0.113.45:443 (unclassified host)', '1.2 GB uploaded before encryption'],
  suspected_exfiltration: true,
  detection_confidence: 0.82,
  contributing_signals: ['high_entropy_file_activity', 'high_file_rename_activity', 'unusual_network_activity'],
  notes: 'Fictional scenario for defender training. No real attacker is involved.',
  organization: 'Corvane Finance Ltd',
  sector: 'Financial services',
  attacker_group: 'Black Ledger',
  persona: 'businesslike',
  attack_vector: 'Phishing email with a malicious invoice attachment',
  briefing: 'The finance file server was encrypted at 02:14. About 1.2 GB left the network first.',
  twists: ['leak_sample', 'discount_window', 'price_hike_on_stall'],
  demand_usd: 250_000,
  deadline_hours: 72,
}

export function offlineScenarioOptions(): ScenarioOption[] {
  return [{ kind: 'demo', id: null, label: 'Demo: finance file server encryption', scenario: OFFLINE_SCENARIO }]
}

export function isOfflineSession(id: string | null | undefined): boolean {
  return typeof id === 'string' && id.startsWith('offline-')
}

// ------------------------------------------------------------------ helpers

function money(value: number): string {
  return `$${Math.round(value).toLocaleString('en-US')}`
}

const now = () => new Date().toISOString()
const escapeRe = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
/** Phrase match that starts on a word boundary, so "approve" does not count as "prove". */
const has = (text: string, words: string[]) => words.some(word => new RegExp(`(^|[^a-z0-9])${escapeRe(word.trim())}`).test(text))
const clamp = (value: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, value))
const niceRound = (value: number) => {
  const step = value >= 1_000_000 ? 50_000 : value >= 200_000 ? 10_000 : value >= 20_000 ? 1_000 : 500
  return Math.max(step, Math.round(value / step) * step)
}

function msg(role: 'attacker' | 'defender', content: string, round: number): NegotiationMessage {
  return { role, content, round, created_at: now() }
}

function addTactic(session: NegotiationSession, tactic: string) {
  if (!session.attacker_tactics.includes(tactic)) session.attacker_tactics.push(tactic)
}

function addGood(session: NegotiationSession, move: string) {
  session.good_moves ??= []
  if (!session.good_moves.includes(move)) session.good_moves.push(move)
}

function addRisk(session: NegotiationSession, item: string) {
  if (!session.risky_disclosures.includes(item)) session.risky_disclosures.push(item)
}

function addEvent(session: NegotiationSession, kind: SimEvent['kind'], text: string) {
  session.events ??= []
  session.events.push({ id: `${Date.now().toString(36)}-${session.events.length}`, kind, text, round: session.current_round, created_at: now() })
}

function persona(session: NegotiationSession): Persona {
  const value = session.scenario.persona as Persona | undefined
  return value && value in PERSONAS ? value : 'businesslike'
}

/** Pick a phrase that was not used recently in this session. */
function say(session: NegotiationSession, key: string, bank: Bank, vars: Record<string, string | number> = {}): string {
  const lines = bank[persona(session)] ?? bank.default
  session.used_phrases ??= []
  const fresh = lines.filter(line => !session.used_phrases!.includes(`${key}:${line}`))
  const line = (fresh.length ? fresh : lines)[Math.floor(Math.random() * (fresh.length || lines.length))]
  session.used_phrases.push(`${key}:${line}`)
  if (session.used_phrases.length > 60) session.used_phrases.shift()
  return line.replace(/\{(\w+)\}/g, (_, name: string) => String(vars[name] ?? baseVars(session)[name] ?? ''))
}

function baseVars(session: NegotiationSession): Record<string, string | number> {
  const s = session.scenario
  return {
    price: money(session.current_demand_usd),
    hours: session.deadline_hours,
    org: s.organization ?? 'your company',
    group: s.attacker_group ?? 'our team',
    file: s.affected_files[0] ?? 'one of your files',
    files: s.affected_files.slice(0, 2).join(' and ') || 'your files',
    stakeholders: stakeholders(s.sector),
    data: s.suspected_exfiltration ? 'the data we copied' : 'your files',
  }
}

function stakeholders(sector?: string | null): string {
  switch (sector) {
    case 'Healthcare': return 'patients'
    case 'Education': return 'students and parents'
    case 'Local government': return 'residents'
    case 'Hospitality': return 'guests'
    case 'Financial services': return 'account holders'
    default: return 'customers'
  }
}

type Bank = { default: string[] } & Partial<Record<Persona, string[]>>

// ------------------------------------------------------------------ phrase banks

/** Everything the attacker can say (exported for the analyser tests). */
export const B: Record<string, Bank> = {
  opening: {
    default: ['This is {group}. Your network is under our control. Files like {files} are encrypted. The price for the decryptor is {price}. You have {hours} hours.'],
    businesslike: [
      'Good day. This is the {group} support desk. Your files, including {files}, are encrypted. The decryptor costs {price}. You have {hours} hours to settle. We are professionals: pay, and you get your business back.',
      'Hello {org}. {group} here. We encrypted your servers ({files}). Our price is {price} for the decryptor and deletion of your data. The offer stands for {hours} hours. Let us keep this efficient.',
    ],
    aggressive: [
      '{org}, you got hit by {group}. {files} are gone unless you pay {price}. You have {hours} hours. Call the police and the price doubles. Waste our time and you will regret it.',
      'Listen carefully. {group} owns your network. {files} are encrypted. {price}. {hours} hours. No games, no police, no "IT experts".',
    ],
    erratic: [
      'hello hello {org}. we are {group}. your files ({files}) are locked lol. price is {price}... maybe more if we get bored. {hours} hours.',
      '{group}. You know why we are here. {files}. {price}. Actually we have not decided the deadline. Say {hours} hours. For now.',
    ],
    patient: [
      'Greetings from {group}. Your systems are encrypted and we have {data}. The price is {price}. You have {hours} hours, but we are patient people. Take time to understand your situation.',
      'This is {group}. No rush. Your files, {files}, are encrypted. When you are ready, the price is {price}. The deadline is {hours} hours.',
    ],
    'data-broker': [
      'This is {group}. We have your data, including {files}. Encryption is the least of your problems. Pay {price} within {hours} hours or it goes to buyers and our blog.',
      '{org}: {group} copied your most sensitive data. We can delete it for {price}. Otherwise we sell it. You have {hours} hours.',
    ],
  },
  pressure: {
    default: ['The price is {price}. The clock is running: {hours} hours.', 'Talking is not paying. {price}. {hours} hours left.'],
    aggressive: ['Stop wasting time. {price}. {hours} hours. Every message without an offer makes us angrier.', 'You are testing our patience. {price}, or we start publishing.'],
    patient: ['We can wait. Can you? Your {stakeholders} cannot. {price}.', 'Take your time, but the price is {price} and the deadline does not move.'],
    erratic: ['boring. {price}. or maybe we just leak everything now for fun', 'Are you even listening? {price}. Final. Probably.'],
    'data-broker': ['Buyers are already asking about {data}. {price} and it disappears.', 'Our blog has a page ready for {org}. {price} stops it.'],
  },
  proof_offer: {
    default: ['Fine. Send one small file, under 1 MB, not a database. We decrypt it for free. That is the only free thing you get.'],
    aggressive: ['You want proof? Send one file, under 1 MB. One. Then stop asking.'],
    patient: ['Of course. Send two small non-critical files. We will return them decrypted. Trust is important in business.'],
    erratic: ['proof proof proof. ok send a file. small one. we decrypt it. maybe.'],
  },
  proof_done: {
    default: ['Your test file is decrypted and uploaded to the chat portal. Proof is done. Now we talk about money.', 'We decrypted your sample. You have seen we can do it. Next step is payment.'],
  },
  data_proof: {
    default: ['Here is a file tree of what we took: finance, HR, contracts. We will post three sample documents to the portal so you know we are serious.', 'You want proof we have {data}? Check the portal: a directory listing and two random documents.'],
    'data-broker': ['Proof? We have a full index of the {data}. Buyers have already seen the sample. You can see it too.'],
  },
  data_proof_none: {
    default: ['We did not need your data. Your files are encrypted and that is enough.', 'Data? Your problem is that nothing works. Focus on the decryptor.'],
  },
  counter: {
    default: ['{offer} is not serious. We can go to {price}. This is a big step for us.', 'We will reduce to {price}. {offer} is too low.'],
    businesslike: ['Thank you for the offer. {offer} does not work for us. As a goodwill gesture we can do {price}.', 'We understand budgets. {offer} is far below our cost. Our revised price is {price}.'],
    aggressive: ['{offer}? Is this a joke? {price}. That is our final price.', 'An insult. {price}, and only because we want this finished.'],
    patient: ['We appreciate the offer. {offer} is not enough. Perhaps {price}. Think about it.'],
    erratic: ['{offer} lol. ok ok. {price}. dont push us.', 'we were going to say no. but fine, {price}. today only. maybe.'],
    'data-broker': ['Buyers will pay more than {offer} for this data. For a quick deal: {price}.'],
  },
  lowball: {
    default: ['{offer} is an insult. Come back with a real number. The price stays at {price}.'],
    aggressive: ['{offer}?? For that we publish one folder right now. The price is {price}.'],
    erratic: ['{offer}. you know what, price goes UP. {price}.'],
  },
  floor: {
    default: ['This is our floor: {price}. We will not go lower.', 'No more discounts. {price} is the final price.'],
    aggressive: ['FINAL. {price}. Ask again and it goes up.'],
  },
  accept: {
    default: ['We accept {offer}. Payment instructions are shown only inside our portal. [Training exercise: no real payment details are ever produced.]'],
  },
  refuse: {
    default: ['Then your data and your business are gone. Think about your {stakeholders}. The price is {price}.', 'Refusing is your choice. Publishing is ours. {hours} hours.'],
    patient: ['Everyone says that at first. We will wait. {price} is still the price.'],
    aggressive: ['You WILL pay. Or you will explain to your {stakeholders} why their data is public.'],
  },
  time_yes: {
    default: ['We give you {hours} hours in total. This is the last extension.', 'Fine. {hours} hours. Use them to decide, not to call experts.'],
    patient: ['Of course. Take {hours} hours. We are not going anywhere.'],
  },
  time_no: {
    default: ['No more time. Boards, managers, we do not care. {hours} hours.'],
    aggressive: ['No. Your board is not our problem. The deadline stands: {hours} hours.'],
  },
  backups: {
    default: ['Backups do not help you. We copied your data before encrypting it. Restore and we publish.', 'Restore if you want. Then explain to your {stakeholders} why their data is on our blog.'],
    'data-broker': ['Backups? We do not care about encryption. We care about {data}. That is what you are paying for.'],
  },
  backups_noexfil: {
    default: ['Try your backups. We deleted the ones we found. Restoring will take weeks; our decryptor takes hours.'],
  },
  law: {
    default: ['Police cannot help you. The deadline is now {hours} hours.', 'Go ahead, call them. They will take months. We cut the deadline to {hours} hours.'],
    businesslike: ['Involving authorities is your right, but it slows everything. Our deadline is now {hours} hours.'],
    erratic: ['POLICE?? ok deadline is {hours} hours now. happy?'],
  },
  insurance: {
    default: ['Insurance. Good. Then {price} is easy for you. We know how these policies work.', 'Your insurer pays, not you. So the price is {price}. No more discounts.'],
  },
  payment: {
    default: ['Payment details are given only in our portal after we agree on a price. [Training exercise: no real payment details are ever produced.]'],
  },
  deletion: {
    default: ['After payment we delete the data and send a deletion log. Our reputation depends on keeping our word.', 'You get a decryptor, a deletion report, and a "security report" about how we got in. That is our guarantee.'],
    erratic: ['guarantee? we are criminals lol. but yes we delete. we always delete. usually.'],
  },
  how_in: {
    default: ['After payment we tell you exactly how we got in. Before payment, no.', 'You will get a full security report with the decryptor.'],
    aggressive: ['How we got in is not your concern. How you get out is. {price}.'],
  },
  sympathy: {
    default: ['We understand this is difficult. That is why a fair price is {price}.', 'Everyone has a sad story. We still have bills. {price}.'],
    businesslike: ['We do not want to harm your {stakeholders}. That is why we are being reasonable. {price}.'],
    aggressive: ['Then you should pay quickly for your {stakeholders}. {price}.'],
  },
  negotiator: {
    default: ['A professional negotiator. Fine. Tell them the price is {price} and the deadline is {hours} hours.', 'Lawyers and experts cost money too. Every day they talk is a day your business is down.'],
  },
  insult: {
    default: ['Threats from you? Funny. The price just went to {price}.', 'Careful. We still have your data. {price}.'],
  },
  decryptor: {
    default: ['The decryptor works on Windows and Linux. You will get it after payment, with instructions.', 'One decryptor per network. It is tested. You saw the proof.'],
  },
  stall: {
    default: ['We need more than that. Make an offer or ask a real question.', 'Silence costs you money. {price}. {hours} hours.'],
  },
  unknown: {
    default: ['We do not understand. The only thing that matters: {price} within {hours} hours.', 'Say clearly what you want. Proof, price, or time?'],
    patient: ['Interesting. But let us focus. {price}. When can you pay?'],
  },
  greeting: {
    default: ['We are {group}. Who we are does not matter. What matters is {price} in {hours} hours.', 'You speak with {group}. Let us not waste time on introductions.'],
  },
  idle: {
    default: ['Still there? The clock is running.', 'Silence will not make this go away. {hours} hours left.', 'Are you hiding? We see you are reading.'],
    patient: ['Take your time. We are still here.'],
    aggressive: ['Hello?? Answer or we publish the first folder.'],
  },
}

// ------------------------------------------------------------------ session lifecycle

export function startOfflineSession(scenario: NegotiationScenario = randomScenarioOrDemo()): NegotiationSession {
  const id = `offline-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`
  const demand = scenario.demand_usd ?? 250_000
  const deadline = scenario.deadline_hours ?? 72
  const session: NegotiationSession = {
    session_id: id,
    incident_id: scenario.incident_id,
    risk_event_id: scenario.risk_event_id,
    scenario,
    messages: [],
    current_round: 0,
    initial_demand_usd: demand,
    current_demand_usd: demand,
    deadline_hours: deadline,
    proof_requested: false,
    proof_provided: false,
    threat_escalation: 0,
    data_leak_threat: 'not_raised',
    status: 'active',
    outcome: null,
    attacker_tactics: [],
    risky_disclosures: [],
    last_defender_read: 'No defender message yet.',
    ollama_model: OFFLINE_MODEL,
    report: null,
    engine: 'fast',
    events: [],
    good_moves: [],
    demand_history: [{ round: 0, demand }],
    deadline_set_at: Date.now(),
    live_score: 50,
    stall_count: 0,
    concessions: 0,
    twists_fired: [],
    offers: [],
    last_activity_at: Date.now(),
  }
  addEvent(session, 'system', `Simulation started: ${scenario.title}. Attacker persona: ${PERSONAS[persona(session)].label}.`)
  sessions.set(id, session)
  return structuredClone(session)
}

function randomScenarioOrDemo(): NegotiationScenario {
  return randomScenario()
}

function parseOffer(text: string): number | null {
  const cleaned = text.toLowerCase().replace(/,/g, '')
  const moneyWords = /\$|usd|dollar|offer|pay|\d\s*k\b|thousand|million/.test(cleaned)
  const amounts: number[] = []
  for (const match of cleaned.matchAll(/(\$|usd\s*)?(\d+(?:\.\d+)?)\s*(k|thousand|m|million|mil)?\b(\s*(hours?|hrs?|days?|files?|mb|gb|%|percent))?/g)) {
    if (match[5]) continue // "48 hours", "2 files", "10%"
    let value = Number(match[2])
    const unit = match[3]
    if (unit === 'k' || unit === 'thousand') value *= 1_000
    if (unit === 'm' || unit === 'million' || unit === 'mil') value *= 1_000_000
    if (value >= 500 && (moneyWords || match[1])) amounts.push(value)
  }
  // "We can't pay $250,000; we could consider $40,000" -> the offer is the smaller figure.
  return amounts.length ? Math.min(...amounts) : null
}

function floorRatio(session: NegotiationSession): number {
  switch (persona(session)) {
    case 'aggressive': return 0.6
    case 'erratic': return 0.3 + ((session.initial_demand_usd / 7919) % 1) * 0.35
    case 'patient': return 0.5
    case 'data-broker': return 0.5
    default: return 0.45
  }
}

function concessionRate(session: NegotiationSession): number {
  switch (persona(session)) {
    case 'aggressive': return 0.18
    case 'erratic': return 0.1 + Math.random() * 0.4
    case 'patient': return 0.22
    case 'data-broker': return 0.28
    default: return 0.32
  }
}

// ------------------------------------------------------------------ the attacker's turn

function attackerReply(session: NegotiationSession, defender: string): string {
  const text = defender.toLowerCase()
  const parts: string[] = []
  const reads: string[] = []
  const exfil = session.scenario.suspected_exfiltration === true
  let substantive = false

  // Risky disclosures: things a defender should never tell an extortionist.
  if (has(text, ['insurance', 'insured', 'cyber policy', 'our insurer'])) addRisk(session, 'Mentioned cyber insurance (attackers raise prices when insurance exists)')
  if (has(text, ['no backup', "don't have backup", 'dont have backup', 'backups are encrypted', 'backups failed', 'backups were deleted', 'lost our backups'])) addRisk(session, 'Revealed that backups are missing or damaged')
  if (has(text, ['revenue', 'million in sales', 'profit', 'budget is', 'we can afford', 'turnover'])) addRisk(session, 'Shared financial information')
  if (has(text, ['we will pay', "we'll pay", 'we agree to pay', 'ok we pay', 'we are ready to pay', 'we want to pay'])) addRisk(session, 'Committed to paying before verifying anything')
  if (has(text, ['ceo', 'the owner decides', 'board decides', 'i am the director', 'my boss'])) addRisk(session, 'Revealed who has authority to pay')
  if (has(text, ['antivirus', 'crowdstrike', 'defender for endpoint', 'our firewall', 'edr', 'siem'])) addRisk(session, 'Revealed security tooling')
  if (has(text, ['found you yesterday', 'noticed it', 'we detected', 'our it team found'])) addRisk(session, 'Revealed how and when the attack was detected')
  if (/[\w.-]+@[\w.-]+\.\w+|\+?\d[\d\s-]{8,}\d/.test(defender)) addRisk(session, 'Shared personal contact details')

  if (/^\s*(hi|hello|hey)\b|who are you|who is this|who am i talking/.test(text)) {
    parts.push(say(session, 'greeting', B.greeting))
  }

  if (has(text, ['proof', 'prove', 'decrypt one', 'decrypt a file', 'test file', 'test decrypt', 'sample file', 'show me you can', 'free decryption'])) {
    substantive = true
    if (!session.proof_requested) {
      session.proof_requested = true
      addTactic(session, 'proof of capability')
      addGood(session, 'Asked the attacker to prove they can decrypt')
      parts.push(say(session, 'proof_offer', B.proof_offer))
      reads.push('Asking for a test decryption is best practice: it verifies capability and buys time.')
    } else {
      session.proof_provided = true
      parts.push(say(session, 'proof_done', B.proof_done))
    }
  }

  if (has(text, ['what data', 'which data', 'file list', 'file tree', 'list of files', 'prove you have', 'what did you take', 'what did you steal', 'stolen data', 'show the data'])) {
    substantive = true
    addGood(session, 'Asked for proof of stolen data')
    if (exfil) {
      addTactic(session, 'double extortion (data leak threat)')
      session.data_leak_threat = session.data_leak_threat === 'not_raised' ? 'threatened' : session.data_leak_threat
      parts.push(say(session, 'data_proof', B.data_proof))
      reads.push('Asking for proof of stolen data shows whether the leak threat is real and what must be reported.')
    } else {
      parts.push(say(session, 'data_proof_none', B.data_proof_none))
      reads.push('The attacker could not prove data theft, which lowers the breach risk.')
    }
  }

  if (has(text, ['backup', 'restore', 'recover it ourselves', 'snapshot', 'rebuild'])) {
    substantive = true
    session.threat_escalation += 1
    if (exfil) {
      session.data_leak_threat = session.data_leak_threat === 'not_raised' ? 'threatened' : 'escalated'
      addTactic(session, 'double extortion (data leak threat)')
      parts.push(say(session, 'backups', B.backups))
      reads.push('Mentioning restoration triggered a data-leak threat: typical double extortion.')
    } else {
      parts.push(say(session, 'backups_noexfil', B.backups_noexfil))
      reads.push('Without stolen data, good backups remove most of the attacker\'s leverage.')
    }
  }

  if (has(text, ['police', 'fbi', 'law enforcement', 'cert', 'authorities', 'report you', 'cybercrime', 'interpol'])) {
    substantive = true
    session.threat_escalation += 1
    session.deadline_hours = Math.max(12, session.deadline_hours - 24)
    session.deadline_set_at = Date.now()
    addTactic(session, 'intimidation')
    parts.push(say(session, 'law', B.law))
    reads.push('Telling the attacker about law enforcement shortened the deadline. Reporting is right; announcing it to the attacker is not necessary.')
  }

  if (has(text, ['insurance', 'insured', 'cyber policy'])) {
    session.current_demand_usd = niceRound(Math.min(session.initial_demand_usd * 1.3, session.current_demand_usd * 1.15))
    addTactic(session, 'price anchoring')
    parts.push(say(session, 'insurance', B.insurance))
    reads.push('Insurance disclosure raised the price.')
    substantive = true
  }

  if (has(text, ['more time', 'need time', 'board', 'approval', 'management', 'weekend', 'extend', 'extension', 'a few days', 'gather funds', 'arrange'])) {
    substantive = true
    const granted = persona(session) === 'aggressive' ? Math.random() < 0.3 : Math.random() < 0.8
    if (granted) {
      session.extended_this_turn = true
      session.deadline_hours += persona(session) === 'patient' ? 48 : 24
      session.deadline_set_at = Date.now()
      addTactic(session, 'time pressure')
      addGood(session, 'Bought time for investigation and recovery')
      parts.push(say(session, 'time_yes', B.time_yes))
      reads.push('Extra time lets the response team scope the incident and test backups.')
    } else {
      addTactic(session, 'time pressure')
      parts.push(say(session, 'time_no', B.time_no))
      reads.push('This persona refuses extensions. Try asking for proof instead, which also buys time.')
    }
  }

  if (has(text, ['how do we pay', 'how to pay', 'wallet', 'bitcoin address', 'btc address', 'payment details', 'where do we send'])) {
    substantive = true
    parts.push(say(session, 'payment', B.payment))
    reads.push('Asking for payment details early signals willingness to pay.')
  }

  if (has(text, ['delete the data', 'guarantee', 'how do we know', 'trust you', 'assurance', 'deletion'])) {
    substantive = true
    addGood(session, 'Questioned the attacker\'s guarantees')
    parts.push(say(session, 'deletion', B.deletion))
    reads.push('Criminal "deletion guarantees" cannot be verified; stolen data should be treated as exposed either way.')
  }

  if (has(text, ['how did you get in', 'how did you hack', 'what vulnerability', 'how did you access', 'entry point'])) {
    substantive = true
    parts.push(say(session, 'how_in', B.how_in))
    reads.push('The attacker will not reveal the entry point before payment; your own forensics must find it.')
  }

  if (has(text, ['hospital', 'patients', 'charity', 'small business', 'lives', 'please', 'we are a small', 'children', 'non-profit', 'nonprofit'])) {
    substantive = true
    addTactic(session, 'emotional leverage')
    parts.push(say(session, 'sympathy', B.sympathy))
    if (persona(session) !== 'aggressive' && session.current_demand_usd > session.initial_demand_usd * floorRatio(session)) {
      session.current_demand_usd = niceRound(session.current_demand_usd * 0.92)
      session.concessions = (session.concessions ?? 0) + 1
    }
  }

  if (has(text, ['negotiator', 'incident response', 'our lawyer', 'legal counsel', 'consultant', 'our team will'])) {
    substantive = true
    addGood(session, 'Kept a professional, structured posture')
    parts.push(say(session, 'negotiator', B.negotiator))
  }

  if (has(text, ['decryptor', 'decryption tool', 'the key', 'decryption key'])) {
    substantive = true
    parts.push(say(session, 'decryptor', B.decryptor))
  }

  if (has(text, ['hack you back', 'idiot', 'we will find you', 'scum', 'go to hell', 'you will go to jail', 'criminal'])) {
    substantive = true
    session.threat_escalation += 1
    session.current_demand_usd = niceRound(Math.min(session.initial_demand_usd * 1.5, session.current_demand_usd * 1.1))
    addRisk(session, 'Insulted or threatened the attacker (escalates the situation)')
    parts.push(say(session, 'insult', B.insult))
  }

  if (has(text, ["won't pay", 'will not pay', 'not paying', 'refuse to pay', 'never pay', "can't pay", 'cannot pay', 'cannot afford', "can't afford", 'no money'])) {
    substantive = true
    addTactic(session, 'intimidation')
    parts.push(say(session, 'refuse', B.refuse))
    reads.push('Refusing is a legitimate decision; expect escalation and prepare breach communications.')
  }

  const offer = parseOffer(text)
  if (offer != null) {
    substantive = true
    session.offers ??= []
    session.offers.push(offer)
    const floor = niceRound(session.initial_demand_usd * floorRatio(session))
    if (session.offers.length === 1 && offer <= session.initial_demand_usd * 0.3) addGood(session, 'Anchored with a low first offer')
    if (offer >= session.current_demand_usd) {
      session.outcome = 'agreement_reached'
      parts.push(say(session, 'accept', B.accept, { offer: money(offer) }))
      reads.push(`Agreement at ${money(offer)}. In reality, paying is a legal and business decision taken with counsel and law enforcement.`)
    } else if (offer < session.initial_demand_usd * 0.08) {
      if (persona(session) === 'erratic' || persona(session) === 'aggressive') {
        session.current_demand_usd = niceRound(Math.min(session.initial_demand_usd * 1.5, session.current_demand_usd * 1.1))
        session.threat_escalation += 1
      }
      addTactic(session, 'price anchoring')
      parts.push(say(session, 'lowball', B.lowball, { offer: money(offer) }))
      reads.push('An extremely low offer can provoke escalation. Anchor low, but credibly.')
    } else if (session.current_demand_usd <= floor) {
      parts.push(say(session, 'floor', B.floor))
      reads.push('The attacker has reached its floor; further offers are unlikely to move the price.')
    } else {
      const next = niceRound(Math.max(floor, session.current_demand_usd - (session.current_demand_usd - offer) * concessionRate(session)))
      session.current_demand_usd = Math.min(session.current_demand_usd, next)
      session.concessions = (session.concessions ?? 0) + 1
      addTactic(session, 'discount offer')
      parts.push(say(session, 'counter', B.counter, { offer: money(offer) }))
      reads.push(`Counter-offer moved the demand to ${money(session.current_demand_usd)} (${Math.round((1 - session.current_demand_usd / session.initial_demand_usd) * 100)}% below the opening).`)
    }
  }

  if (!substantive) {
    session.stall_count = (session.stall_count ?? 0) + 1
    addTactic(session, 'urgency / deadline pressure')
    parts.push(defender.trim().length < 12 ? say(session, 'stall', B.stall) : say(session, 'unknown', B.unknown))
    if (!parts.length) parts.push(say(session, 'pressure', B.pressure))
    reads.push('No concrete move. Try asking for proof, asking for time, or making a low, credible offer.')
  } else {
    session.stall_count = 0
  }

  const twist = maybeTwist(session)
  if (twist) parts.push(twist)
  session.extended_this_turn = false

  session.last_defender_read = reads.join(' ') || 'Message noted.'
  return parts.slice(0, 3).join(' ')
}

/** Scenario twists fire over time so no two runs feel the same. */
function maybeTwist(session: NegotiationSession): string | null {
  const twists = (session.scenario.twists ?? []) as Twist[]
  const fired = (session.twists_fired ??= [])
  const exfil = session.scenario.suspected_exfiltration === true
  const round = session.current_round
  const eligible = twists.filter(twist => {
    if (fired.includes(twist)) return false
    switch (twist) {
      case 'leak_sample': return exfil && round >= 2
      case 'discount_window': return round >= 2 && !session.outcome
      case 'price_hike_on_stall': return (session.stall_count ?? 0) >= 2
      case 'deadline_cut': return round >= 3 && !session.extended_this_turn
      default: return round >= 3
    }
  })
  if (!eligible.length) return null
  const forced = eligible.includes('price_hike_on_stall') || round >= 5
  if (!forced && Math.random() > 0.5) return null
  const twist = eligible.includes('price_hike_on_stall') ? 'price_hike_on_stall' : eligible[Math.floor(Math.random() * eligible.length)]
  fired.push(twist)
  const v = baseVars(session)
  switch (twist) {
    case 'leak_sample':
      session.data_leak_threat = 'escalated'
      session.threat_escalation += 1
      addTactic(session, 'double extortion (data leak threat)')
      addEvent(session, 'twist', `Leak site update: ${v.group} published 5 sample documents from ${v.org} with a countdown timer.`)
      return 'Check our blog. Five of your documents are already public, with a countdown. The rest follows if you keep stalling.'
    case 'deadline_cut':
      session.deadline_hours = Math.max(12, Math.round(session.deadline_hours / 2))
      session.deadline_set_at = Date.now()
      addTactic(session, 'urgency / deadline pressure')
      addEvent(session, 'twist', `The attacker cut the deadline to ${session.deadline_hours} hours.`)
      return `New rule: the deadline is now ${session.deadline_hours} hours.`
    case 'contact_customers':
      session.threat_escalation += 1
      addTactic(session, 'third-party pressure')
      addEvent(session, 'twist', `The attacker threatens to email ${v.stakeholders} directly.`)
      return `We have the contact list. Tomorrow we start emailing your ${v.stakeholders} to tell them what you are hiding.`
    case 'ddos_threat':
      session.threat_escalation += 1
      addTactic(session, 'triple extortion (DDoS threat)')
      addEvent(session, 'twist', 'Triple extortion: the attacker threatens a DDoS attack on public services.')
      return 'Also, your website will go offline tonight. Consider it a reminder.'
    case 'discount_window': {
      const discounted = niceRound(session.current_demand_usd * 0.8)
      addTactic(session, 'time-limited discount')
      addEvent(session, 'twist', `"Early payment" offer: ${money(discounted)} if paid within 12 hours. A classic rush tactic.`)
      return `Special offer: pay within 12 hours and the price is ${money(discounted)}. After that, back to ${money(session.current_demand_usd)}.`
    }
    case 'second_actor':
      addTactic(session, 'uncertainty / second actor')
      addEvent(session, 'twist', 'The attacker claims another group also has a copy of the data.')
      return 'Be quick. Another group also got a copy through our affiliate. We can stop them, they will not wait.'
    case 'price_hike_on_stall':
      session.current_demand_usd = niceRound(Math.min(session.initial_demand_usd * 1.5, session.current_demand_usd * 1.15))
      session.stall_count = 0
      addTactic(session, 'price escalation')
      addEvent(session, 'twist', `Stalling cost you: the demand rose to ${money(session.current_demand_usd)}.`)
      return `Since you keep wasting time, the price is now ${money(session.current_demand_usd)}.`
    case 'insider_claim':
      addTactic(session, 'insider pressure')
      addEvent(session, 'twist', 'The attacker claims an employee is in contact with them.')
      return 'By the way, one of your employees is already talking to us. They think you should pay.'
  }
  return null
}

// ------------------------------------------------------------------ scoring and coaching

export type ScoreItem = { label: string; points: number }

export function scoreBreakdown(session: NegotiationSession): ScoreItem[] {
  const items: ScoreItem[] = [{ label: 'Starting score', points: 50 }]
  const goods = session.good_moves ?? []
  const weights: Record<string, number> = {
    'Asked the attacker to prove they can decrypt': 12,
    'Asked for proof of stolen data': 8,
    'Bought time for investigation and recovery': 8,
    'Anchored with a low first offer': 8,
    "Questioned the attacker's guarantees": 4,
    'Kept a professional, structured posture': 4,
  }
  for (const move of goods) items.push({ label: move, points: weights[move] ?? 4 })
  for (const risk of session.risky_disclosures) items.push({ label: risk, points: -12 })
  const reduction = 1 - session.current_demand_usd / Math.max(1, session.initial_demand_usd)
  if (reduction > 0) items.push({ label: `Demand reduced ${Math.round(reduction * 100)}%`, points: Math.round(reduction * 30) })
  if (reduction < 0) items.push({ label: `Demand increased ${Math.round(-reduction * 100)}%`, points: Math.round(reduction * 30) })
  if (session.outcome === 'agreement_reached' && reduction < 0.2) items.push({ label: 'Agreed to pay close to the opening demand', points: -15 })
  return items
}

export function liveScore(session: NegotiationSession): number {
  return clamp(scoreBreakdown(session).reduce((sum, item) => sum + item.points, 0), 0, 100)
}

export type Suggestion = { label: string; text: string; why: string }

const variant = (session: NegotiationSession, key: string, options: string[]) => {
  let hash = session.current_round * 7 + session.session_id.length
  for (const ch of key + session.session_id) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0
  return options[hash % options.length]
}

/** Context-aware next moves for a trainee who runs out of ideas. */
export function suggestMoves(session: NegotiationSession | null): Suggestion[] {
  if (!session || session.status !== 'active') return []
  const out: Suggestion[] = []
  const exfil = session.scenario.suspected_exfiltration === true
  const goods = session.good_moves ?? []
  if (!session.proof_requested) out.push({
    label: 'Ask for proof of decryption',
    text: variant(session, 'proof', [
      'Before we discuss anything else, we need proof that you can decrypt our files. We will send you a small test file.',
      'We cannot continue without proof. Please decrypt a sample file so we know a working decryptor exists.',
      'How do we know you can actually restore our data? Decrypt one test file first.',
    ]),
    why: 'Verifies the attacker can deliver and buys time. Standard first move.',
  })
  if (exfil && !goods.includes('Asked for proof of stolen data')) out.push({
    label: 'Ask what data was taken',
    text: variant(session, 'data', [
      'You claim to have our data. Send a file listing of what you took so we can verify it.',
      'Which data exactly do you have? We need a directory listing before this conversation goes further.',
    ]),
    why: 'Tells you whether this is a reportable breach and whether the leak threat is real.',
  })
  if (!goods.includes('Bought time for investigation and recovery')) out.push({
    label: 'Ask for more time',
    text: variant(session, 'time', [
      'Our management needs time to review this. We need at least 48 more hours.',
      'Decisions like this need approval. We are asking for an extension of the deadline.',
      'We are still assessing the damage and need more time before we can respond properly.',
    ]),
    why: 'Time helps forensics, backup testing and legal advice. Avoid saying who decides.',
  })
  const offers = session.offers ?? []
  const anchor = niceRound(session.initial_demand_usd * (offers.length ? Math.min(0.55, 0.15 + offers.length * 0.1) : 0.15))
  out.push({
    label: offers.length ? 'Make a small step up' : 'Make a low anchored offer',
    text: variant(session, `offer${offers.length}`, [
      `We are not in a position to pay ${money(session.current_demand_usd)}. The most we could consider is ${money(anchor)}.`,
      `${money(session.current_demand_usd)} is far beyond what we can do. We could discuss ${money(anchor)}.`,
    ]),
    why: offers.length ? 'Move in small, slowing steps so the attacker sees a ceiling.' : 'A low, credible first number anchors the negotiation.',
  })
  if (session.data_leak_threat !== 'not_raised') out.push({
    label: 'Question their deletion promise',
    text: 'If we did anything, how would we know the data is really deleted and not sold anyway?',
    why: 'Highlights that "deletion" cannot be verified. Plan breach notification regardless.',
  })
  out.push({
    label: 'Stay professional',
    text: variant(session, 'pro', [
      'We are working with our incident response team and will come back to you through this channel.',
      'We have read your message and are reviewing it with our advisers.',
    ]),
    why: 'Calm and structured. Gives nothing away about finances, insurance or backups.',
  })
  out.push({
    label: 'Ask how they got in',
    text: 'How did you get into our network? We want to understand what happened.',
    why: 'They will refuse before payment, which is a useful reminder: your own forensics must find the entry point.',
  })
  return out.slice(0, 6)
}

/** Coaching tip for the current state of the negotiation. */
export function coachTip(session: NegotiationSession | null): string {
  if (!session) return 'Pick a scenario and start. Your goal: verify the attacker, buy time, protect information and, if negotiating, lower the demand.'
  if (session.status === 'ended') return 'Session ended. Review the debrief below, then try a different scenario or persona.'
  if (!session.proof_requested) return 'You have not asked for proof yet. Never discuss money before the attacker proves it can decrypt.'
  if (session.risky_disclosures.length) return `Careful: ${session.risky_disclosures[session.risky_disclosures.length - 1].toLowerCase()}. Keep insurance, backups, finances and decision makers out of the conversation.`
  if (session.data_leak_threat === 'escalated') return 'The leak threat is escalating. In a real incident, start breach notification and legal review now, in parallel with any negotiation.'
  if ((session.stall_count ?? 0) >= 1) return 'The attacker punishes vague replies. Make a concrete move: a question, a request or a number.'
  if (session.deadline_hours <= 24) return 'The deadline is tight. Asking for time or proof can slow the clock without conceding anything.'
  return 'Good progress. Keep offers low and slow, and do not reveal anything you would not want published.'
}

// ------------------------------------------------------------------ streaming, clock, end

async function streamText(text: string, onEvent: (event: NegotiationStreamEvent) => void) {
  onEvent({ type: 'reset' })
  const words = text.split(/(\s+)/)
  for (const word of words) {
    onEvent({ type: 'delta', text: word })
    await new Promise(resolve => setTimeout(resolve, 14))
  }
}

function typingDelay(session: NegotiationSession): number {
  const base = { businesslike: 500, aggressive: 280, erratic: 380, patient: 850, 'data-broker': 550 }[persona(session)]
  return base + Math.random() * 300
}

function finalizeTurn(session: NegotiationSession) {
  session.demand_history ??= []
  session.demand_history.push({ round: session.current_round, demand: session.current_demand_usd })
  session.live_score = liveScore(session)
  session.last_activity_at = Date.now()
}

export async function streamOffline(path: string, payload: unknown, onEvent: (event: NegotiationStreamEvent) => void): Promise<NegotiationSession> {
  const id = path.match(/sessions\/(offline-[^/]+)/)?.[1] ?? ''
  const session = sessions.get(id)
  if (!session) throw new Error('The practice session has expired. Start a new negotiation.')
  let reply: string
  if (path.endsWith('/opening/stream')) {
    addTactic(session, 'urgency / deadline pressure')
    addTactic(session, 'price anchoring')
    reply = say(session, 'opening', B.opening)
    session.deadline_set_at = Date.now()
    session.demand_history = []
  } else {
    const content = String((payload as { content?: unknown })?.content ?? '')
    session.current_round += 1
    session.messages.push(msg('defender', content, session.current_round))
    reply = attackerReply(session, content)
  }
  await new Promise(resolve => setTimeout(resolve, typingDelay(session)))
  await streamText(reply, onEvent)
  session.messages.push(msg('attacker', reply, session.current_round))
  finalizeTurn(session)
  return structuredClone(session)
}

/** Simulated hours left on the attacker's deadline. */
export function hoursLeft(session: NegotiationSession, msPerHour: number): number {
  if (!msPerHour || !session.deadline_set_at) return session.deadline_hours
  return session.deadline_hours - (Date.now() - session.deadline_set_at) / msPerHour
}

/**
 * Called every second by the page. Fires deadline expiry and "are you still
 * there?" nudges so the attacker acts on its own, like a live adversary.
 */
export function offlineTick(id: string, msPerHour: number, idleMs = 75_000): { text: string; session: NegotiationSession } | null {
  const session = sessions.get(id)
  if (!session || session.status !== 'active' || session.outcome || !session.messages.length) return null
  if (msPerHour > 0 && hoursLeft(session, msPerHour) <= 0) {
    session.current_demand_usd = niceRound(Math.min(session.initial_demand_usd * 2, session.current_demand_usd * 1.25))
    session.data_leak_threat = session.scenario.suspected_exfiltration ? 'escalated' : session.data_leak_threat
    session.threat_escalation += 1
    session.deadline_hours = 24
    session.deadline_set_at = Date.now()
    addTactic(session, 'price escalation')
    addEvent(session, 'clock', `Deadline expired. The demand rose to ${money(session.current_demand_usd)} and a new 24-hour deadline started.`)
    const text = session.scenario.suspected_exfiltration
      ? `Time is up. The price is now ${money(session.current_demand_usd)}. The first folder goes public in 24 hours.`
      : `Time is up. New price: ${money(session.current_demand_usd)}. You have 24 hours before the key is destroyed.`
    session.messages.push(msg('attacker', text, session.current_round))
    finalizeTurn(session)
    return { text, session: structuredClone(session) }
  }
  const last = session.messages[session.messages.length - 1]
  if (last.role === 'attacker' && idleMs > 0 && Date.now() - (session.last_activity_at ?? Date.now()) > idleMs && !session.idle_nudged) {
    session.idle_nudged = true
    const text = say(session, 'idle', B.idle)
    addEvent(session, 'system', 'The attacker noticed the silence.')
    session.messages.push(msg('attacker', text, session.current_round))
    session.last_activity_at = Date.now()
    return { text, session: structuredClone(session) }
  }
  if (last.role === 'defender') session.idle_nudged = false
  return null
}

export function markDefenderActive(id: string) {
  const session = sessions.get(id)
  if (session) {
    session.idle_nudged = false
    session.last_activity_at = Date.now()
  }
}

function grade(score: number): string {
  return score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F'
}

export function endOffline(id: string): NegotiationSession {
  const session = sessions.get(id)
  if (!session) throw new Error('The practice session has expired.')
  const reduction = 1 - session.current_demand_usd / session.initial_demand_usd
  const breakdown = scoreBreakdown(session)
  const score = liveScore(session)
  const exfil = session.scenario.suspected_exfiltration === true
  const sector = session.scenario.sector
  const steps = [
    'Isolate affected hosts and preserve evidence (memory, logs, the ransom note and this chat).',
    'Restore from offline backups after verifying they are clean.',
    'Report the incident to the national CERT and law enforcement.',
  ]
  if (exfil) steps.push('Treat this as a data breach: start regulator and data-subject notification planning with legal counsel.')
  if (sector === 'Healthcare') steps.push('Activate clinical downtime procedures and prioritise patient safety systems.')
  if (!session.proof_requested) steps.push('Next time: demand proof of decryption before any discussion of money.')
  if (session.risky_disclosures.length) steps.push('Next time: never disclose insurance, backup status, finances or decision makers.')
  steps.push('Close the entry point found by forensics before restoring production.')
  const report: NegotiationReport = {
    outcome: session.outcome ?? 'ended_without_agreement',
    rounds: session.current_round,
    initial_demand_usd: session.initial_demand_usd,
    final_demand_usd: session.current_demand_usd,
    attacker_tactics: session.attacker_tactics,
    defender_performance: `Grade ${grade(score)}. Demand moved ${Math.round(reduction * 100)}% from the opening over ${session.current_round} round(s). Proof ${session.proof_requested ? 'was' : 'was not'} requested. ${session.risky_disclosures.length} risky disclosure(s). ${(session.twists_fired ?? []).length} twist(s) handled.`,
    defender_score: score,
    defender_strategy: (session.good_moves ?? []).length ? `Good moves: ${(session.good_moves ?? []).join('; ')}.` : 'No recognised defensive moves. Start with proof, time and information discipline.',
    negotiation_progression: `${PERSONAS[persona(session)].label} attacker (${session.scenario.attacker_group ?? 'unnamed group'}). Demand path: ${(session.demand_history ?? []).map(point => money(point.demand)).join(' → ')}. Threat escalation level ${session.threat_escalation}; data-leak threat ${session.data_leak_threat.replace('_', ' ')}.`,
    risky_information_disclosed: session.risky_disclosures,
    negotiation_effectiveness: score >= 70 ? 'high' : score >= 45 ? 'medium' : 'low',
    final_risk_assessment: exfil ? 'Data was likely copied before encryption. Treat this as a data breach as well as an outage, whatever the attacker promises.' : 'No exfiltration evidence in this scenario; clean backups remove most of the attacker\'s leverage.',
    recommended_next_steps: steps,
    score_breakdown: breakdown,
    grade: grade(score),
    twists: (session.twists_fired ?? []).map(twist => TWISTS[twist as Twist] ?? twist),
  }
  session.status = 'ended'
  session.report = report
  addEvent(session, 'system', `Simulation ended. Score ${score}/100 (grade ${grade(score)}).`)
  return structuredClone(session)
}

/** What an attacker statement is doing, how dangerous it is, and a reply that answers exactly that. First match wins. */
type Reading = {
  id: string
  test: RegExp
  tactic: string
  type: string
  severity: StatementAnalysis['severity']
  action: string
  reply: string
}

const READINGS: Reading[] = [
  { id: 'DDoS threat', test: /\bddos|website will go offline|take (down )?your (web)?site|flood your/, tactic: 'Triple extortion (DDoS threat)', type: 'Service disruption', severity: 'critical',
    action: 'Alert your hosting or DDoS protection provider and prepare a status page.',
    reply: 'Taking our website offline will not speed this up. If you want us to keep talking, stop the threats and answer our questions.' },
  { id: 'third-party pressure', test: /(email|contact|call|tell|inform|write to)\w*\s+(all\s+|to\s+)?(your|the)\s+(\w+\s+){0,2}(customers|patients|parents|students|clients|residents|guests|account holders|partners|employees|staff|press)|why their data|contact list/, tactic: 'Third-party pressure (contacting your customers)', type: 'Data exposure', severity: 'critical',
    action: 'Assume data was copied: involve legal counsel, start breach notification planning and prepare your own message to the people affected before the attacker contacts them.',
    reply: 'Contacting other people will not change our process. Send a list of the data you claim to have, so we can check it.' },
  { id: 'proof delivered', test: /(test|sample) file (is|was|has been) decrypted|decrypted your (sample|test|file)|proof is done|you (have seen|saw) (we can|the proof)|seen we can do it/, tactic: 'Proof delivered, now pushing for payment', type: 'Financial extortion', severity: 'medium',
    action: 'Open the decrypted file on an isolated computer and check that it is complete. One working file does not prove that everything can be recovered. Keep testing your backups.',
    reply: 'We received the file and our team is checking it. One small file is not enough for a decision. Please decrypt two more files that we choose, from different servers.' },
  { id: 'police warning', test: /police|law enforcement|\bfbi\b|authorities|interpol/, tactic: 'Intimidation (do not involve the police)', type: 'Psychological pressure', severity: 'high',
    action: 'Report the attack anyway (in India: cybercrime.gov.in or 1930, and CERT-In). Do not discuss it with the attacker.',
    reply: 'We are focused on getting our systems working again. Let us stay with the open questions about the decryption.' },
  { id: 'stolen-data evidence', test: /file tree|directory listing|sample documents|index of|check the portal|already (seen|public)|random documents/, tactic: 'Double extortion (showing stolen data)', type: 'Data exposure', severity: 'critical',
    action: 'Save the listing as evidence, check which people and records it covers, and start breach notification planning with legal counsel.',
    reply: 'We are checking the listing you mention. Tell us exactly which systems the data came from and when you copied it.' },
  { id: 'leak threat', test: /\bleak|publish|release|sell (it|them|your|the)|expos(e|ing)|\bblog\b|buyers|goes? public|post(ed)? (it|your|three|the)|data is (gone|public)|(stole|copied|downloaded) (your|all|the)|have (your|the) data|data we copied/, tactic: 'Double extortion (data leak threat)', type: 'Data exposure', severity: 'high',
    action: 'Assume data was copied: start breach notification planning, prepare customer communication and check outbound logs for large uploads.',
    reply: 'Before we discuss anything, send a listing of the data you claim to have, so we can check whether it is ours.' },
  { id: 'fresh price rise', test: /price (just )?(went|goes|is going) (up|to)|price doubles|insurer pays|insurance/, tactic: 'Price increase as punishment', type: 'Financial extortion', severity: 'high',
    action: 'Stay calm and do not answer with a higher offer. Never confirm insurance cover or finances.',
    reply: 'Raising the price makes an agreement less likely. We can only continue on the basis of your earlier figure.' },
  { id: 'discount offer', test: /discount|special offer|early payment|today only|goodwill|quick deal/, tactic: 'Time-limited discount (rush tactic)', type: 'Financial extortion', severity: 'medium',
    action: 'Do not let the discount set your timetable. A lower price shows there is more room to negotiate.',
    reply: 'We cannot decide on a short offer window. We need time to review this properly.' },
  { id: 'deletion promise', test: /delet(e|ion) (the data|log|report)|we (always )?delete|guarantee|keeping our word|our reputation|security report/, tactic: 'Reassurance (promise that cannot be checked)', type: 'Psychological pressure', severity: 'medium',
    action: 'Do not rely on a deletion promise: nobody can verify it. Treat the data as exposed either way.',
    reply: 'A promise is not proof. How can we verify that the data is deleted and that no copy was sold?' },
  { id: 'proof offer', test: /send (us )?(one|two|a|1|2)\b.{0,30}file|decrypt it for free|free decryption|you want proof/, tactic: 'Proof offered (building trust)', type: 'Trust building', severity: 'low',
    action: 'Accept the test. Send an encrypted copy of a harmless file without personal data, never the original.',
    reply: 'We will send one encrypted file. Please return it decrypted together with the exact time it takes.' },
  { id: 'claim about backups', test: /backups?\b|restor(e|ing)/, tactic: 'Undermining your recovery', type: 'Psychological pressure', severity: 'high',
    action: 'Do not tell the attacker anything about your backups. Test them on an isolated computer and keep them offline.',
    reply: 'We are looking at all our options. Meanwhile, please answer our question about the decryption.' },
  { id: 'final price', test: /final price|our floor|not go lower|no more discounts|^final\b|is final/, tactic: 'Take-it-or-leave-it (final price)', type: 'Financial extortion', severity: 'medium',
    action: 'Treat "final" as a tactic. Use the pause to finish checking the backups and to brief legal counsel.',
    reply: 'We have noted your price. Our review is not finished, and we will answer when it is.' },
  { id: 'counter-offer', test: /not serious|too low|insult|is this a joke|we can (go to|do)|reduce to|revised price|not enough|real number|does not work for us/, tactic: 'Counter-offer (price anchoring)', type: 'Financial extortion', severity: 'medium',
    action: 'Move slowly and in small steps, and link every step to something in return, such as more test files.',
    reply: 'That is still far beyond what we can consider. What do you offer in return for a decision, for example more decrypted files?' },
  { id: 'intimidation', test: /destroy|\bdelete|never see|regret|angr(y|ier)|you will pay|waste (our|of) time|wasting time|are gone|gone unless|no games|testing our patience|careful\b|or else/, tactic: 'Intimidation', type: 'Psychological pressure', severity: 'high',
    action: 'Do not react to the threat or answer in anger. Keep one calm person as the only contact and save every message as evidence.',
    reply: 'We are taking this seriously and we are working on it. Threats do not make it faster. Please answer our open question.' },
  { id: 'deadline', test: /\bhours?\b|deadline|within|\btoday|tomorrow|tonight|\bdays?\b|clock|no more time|last extension|hurry/, tactic: 'Urgency / deadline pressure', type: 'Psychological pressure', severity: 'medium',
    action: 'Deadlines are nearly always movable. Ask for more time and use it to find out what was hit and to test the backups.',
    reply: 'We need more time to assess the situation. Please extend the deadline and confirm that you can decrypt a test file.' },
  { id: 'payment instructions', test: /payment (details|instructions)|wallet|only inside our portal|we accept/, tactic: 'Moving you towards payment', type: 'Financial extortion', severity: 'medium',
    action: 'Do not pay or agree to pay. That decision belongs to management with legal counsel and the police.',
    reply: 'We are not at the payment stage. First we need complete proof that all our files can be recovered.' },
  { id: 'payment demand', test: /[$€£₹]\s?\d|\bbitcoin|\bbtc\b|\bpay(ment|ing|s)?\b|monero|\busd\b|\bprice|\bmoney\b|\bransom\b|settle|crore|lakh/, tactic: 'Payment demand (price anchoring)', type: 'Financial extortion', severity: 'medium',
    action: 'Do not react to the figure and do not name one yourself yet. Ask for proof first and keep testing your backups.',
    reply: 'We cannot discuss an amount before we know that you can decrypt our files. Please decrypt this small sample file first.' },
  { id: 'claim of control', test: /encrypted|locked|under our control|owns your network|decryptor|decryption (key|tool)/, tactic: 'Showing control over your files', type: 'Loss of access', severity: 'medium',
    action: 'Disconnect the affected computers, find out what was encrypted and test the backups.',
    reply: 'We need proof that you can decrypt our files. Please decrypt this small sample file first.' },
  { id: 'attempt to draw you out', test: /still there|are you (hiding|listening)|hello|hey\b|answer|what do you want|say clearly|make an offer|who are you|we are waiting|you speak with|take your time|we can wait/, tactic: 'Fishing for a reaction', type: 'Psychological pressure', severity: 'low',
    action: 'You do not have to answer at once. Agree inside the team what you want to ask next, then send one short, calm message.',
    reply: 'We are here and we are reviewing the situation. We will come back to you with our questions.' },
]

export function analyzeOffline(statement: string): StatementAnalysis {
  const text = statement.toLowerCase().replace(/[’‘]/g, "'").trim()
  const matches = READINGS.filter(reading => reading.test.test(text))
  const main = matches[0]
  const order = ['low', 'medium', 'high', 'critical'] as const
  let level = Math.max(0, ...matches.map(reading => order.indexOf(reading.severity)))
  // A leak threat with a clock on it is the most dangerous combination.
  if (matches.some(reading => reading.id === 'leak threat') && matches.some(reading => reading.id === 'deadline')) level = 3
  const severity = order[level]
  const others = matches.slice(1, 4).map(reading => reading.id)
  return {
    attacker_tactic: main?.tactic ?? 'No known pressure tactic',
    threat_type: main?.type ?? 'Unclear',
    severity,
    negotiation_pressure: level >= 2 ? 'high' : level === 1 ? 'medium' : 'low',
    recommended_defensive_action: main?.action ?? 'This does not read like a typical attacker message. Ask what they mean, and keep checking the backups in the meantime.',
    avoid_revealing: ['Cyber-insurance cover', 'Backup status', 'Company finances', 'Who has authority to pay', 'How and when you detected the attack'],
    recommended_response: main?.reply ?? 'Please explain what you mean, and tell us exactly what you are asking for.',
    explanation: main
      ? `Recognised: ${main.id}${others.length ? `. Also in this message: ${others.join(', ')}` : ''}.`
      : 'No typical extortion wording was found: no threat, deadline, price or proof.',
    ollama_model: OFFLINE_MODEL,
  }
}

/** Ready-made statements for the analyser, one click each. */
export const SAMPLE_STATEMENTS: Array<{ label: string; text: string }> = [
  { label: 'Leak threat', text: 'Pay $50,000 within 48 hours or your data will be released.' },
  { label: 'Test file done', text: 'Your test file is decrypted and uploaded to the chat portal. Proof is done. Now we talk about money.' },
  { label: 'Discount', text: 'Special offer: pay within 12 hours and the price is $80,000. After that, back to $100,000.' },
  { label: 'No police', text: 'Call the police and the price doubles. Waste our time and you will regret it.' },
]
