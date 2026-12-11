/**
 * Negotiation training scenarios: a curated library, a randomised generator
 * (a different incident every run) and custom scenarios built from the
 * trainee's own idea. All organisations, groups and figures are fictional.
 */
import type { NegotiationScenario, ScenarioOption } from '../../api'

export type Persona = 'businesslike' | 'aggressive' | 'erratic' | 'patient' | 'data-broker'
export type Twist =
  | 'leak_sample' | 'deadline_cut' | 'contact_customers' | 'ddos_threat'
  | 'discount_window' | 'second_actor' | 'price_hike_on_stall' | 'insider_claim'

export const PERSONAS: Record<Persona, { label: string; summary: string }> = {
  businesslike: { label: 'Businesslike', summary: 'Calm, structured, treats it as a transaction. Concedes in measured steps.' },
  aggressive: { label: 'Aggressive', summary: 'Insults, threats and deadline cuts. Concedes little and punishes stalling.' },
  erratic: { label: 'Erratic', summary: 'Mood swings, contradicts itself, may raise the price without warning.' },
  patient: { label: 'Patient', summary: 'Long deadlines, slow concessions, wears the victim down over time.' },
  'data-broker': { label: 'Data broker', summary: 'Cares mostly about stolen data; threatens to sell or publish it.' },
}

export const TWISTS: Record<Twist, string> = {
  leak_sample: 'Publishes a sample of stolen files on its leak site',
  deadline_cut: 'Cuts the deadline without warning',
  contact_customers: 'Threatens to contact customers, patients or students directly',
  ddos_threat: 'Adds a DDoS threat (triple extortion)',
  discount_window: 'Offers a short "early payment" discount to rush a decision',
  second_actor: 'Claims another group also holds the data',
  price_hike_on_stall: 'Raises the price when the defender stalls',
  insider_claim: 'Claims an employee is already talking to them',
}

export const SECTORS = [
  'Healthcare', 'Education', 'Manufacturing', 'Legal', 'Local government', 'Retail', 'Logistics',
  'Financial services', 'Technology', 'Media', 'Energy', 'Hospitality', 'Small business',
] as const

export const ATTACK_VECTORS = [
  'Phishing email with a malicious invoice attachment',
  'Exposed remote desktop (RDP) with a reused password',
  'Unpatched VPN appliance',
  'Compromised software update from a supplier',
  'Stolen contractor credentials',
  'Malicious macro in a shared document',
  'Vulnerable public web application',
] as const

const GROUPS = ['Black Ledger', 'Quiet Harbor', 'Iron Veil', 'Glass Raven', 'Nightfall Syndicate', 'Cold Lantern', 'Grey Meridian', 'Hollow Crown', 'Static Orchid', 'Ninth Tide']

type SectorProfile = { orgs: string[]; files: string[]; data: string; scale: number; stakeholders: string }
const SECTOR_DATA: Record<string, SectorProfile> = {
  Healthcare: { orgs: ['St. Aldric Regional Hospital', 'Meadowbrook Clinics', 'Northgate Diagnostics'], files: ['radiology/scan_index.db', 'patients_2026.xlsx', 'pharmacy_orders.csv', 'ehr_export.bak'], data: 'patient records', scale: 1.6, stakeholders: 'patients' },
  Education: { orgs: ['Westfield University', 'Lakeside School District', 'Harbor Institute of Technology'], files: ['admissions_2026.xlsx', 'research/grant_data.zip', 'exam_results.csv', 'staff_payroll.xlsx'], data: 'student and research data', scale: 0.8, stakeholders: 'students and parents' },
  Manufacturing: { orgs: ['Kestrel Precision Parts', 'Ardent Steelworks', 'Blue Fern Packaging'], files: ['cad/turbine_housing.dwg', 'mes/production_schedule.db', 'supplier_contracts.pdf', 'qa_reports.xlsx'], data: 'designs and supplier contracts', scale: 1.4, stakeholders: 'customers' },
  Legal: { orgs: ['Hartley & Moss LLP', 'Calder Legal Partners'], files: ['clients/merger_draft.docx', 'case_files_2026.zip', 'billing.xlsx', 'privileged_memos.pdf'], data: 'privileged client files', scale: 1.2, stakeholders: 'clients' },
  'Local government': { orgs: ['City of Port Elden', 'Ashford County Council'], files: ['permits.db', 'tax_records_2026.xlsx', 'council_minutes.docx', 'citizen_portal.bak'], data: 'citizen records', scale: 0.9, stakeholders: 'residents' },
  Retail: { orgs: ['Northwind Outfitters', 'Copperleaf Markets'], files: ['pos/terminal_config.ini', 'loyalty_members.csv', 'inventory.db', 'supplier_prices.xlsx'], data: 'loyalty-programme customer data', scale: 1.1, stakeholders: 'customers' },
  Logistics: { orgs: ['Swiftline Freight', 'Polar Route Logistics'], files: ['dispatch/routes.db', 'fleet_telemetry.csv', 'customs_docs.zip', 'driver_records.xlsx'], data: 'shipment and driver data', scale: 1.3, stakeholders: 'shipping customers' },
  'Financial services': { orgs: ['Granite Peak Credit Union', 'Lumen Pay'], files: ['kyc/customer_ids.zip', 'loan_book.xlsx', 'transactions_q3.csv', 'audit_2026.pdf'], data: 'customer identity documents', scale: 2.0, stakeholders: 'account holders' },
  Technology: { orgs: ['Brightstack Software', 'Cobalt Cloud Services'], files: ['src/release_2.4.tar.gz', 'customer_tenants.db', 'signing_keys_backup.zip', 'roadmap.pptx'], data: 'source code and customer tenant data', scale: 1.5, stakeholders: 'customers' },
  Media: { orgs: ['Silverline Studios', 'Daybreak Media Group'], files: ['unreleased/episode_09.mov', 'contracts/talent.pdf', 'subscriber_list.csv', 'ad_sales.xlsx'], data: 'unreleased content and subscriber data', scale: 1.2, stakeholders: 'subscribers' },
  Energy: { orgs: ['Redwater Utilities', 'Halcyon Grid Services'], files: ['scada/historian.db', 'billing_customers.csv', 'maintenance_plans.xlsx', 'network_diagrams.vsdx'], data: 'customer billing data and engineering plans', scale: 1.8, stakeholders: 'customers' },
  Hospitality: { orgs: ['Seabright Hotels', 'Juniper Resorts'], files: ['reservations.db', 'guest_passports.zip', 'payroll.xlsx', 'loyalty.csv'], data: 'guest records', scale: 1.0, stakeholders: 'guests' },
  'Small business': { orgs: ['Patel & Rowe Accounting', 'Greenline Dental Practice', 'Oakridge Architects'], files: ['clients_2026.xlsx', 'tax_returns.zip', 'invoices.pdf', 'quickbooks.qbw'], data: 'client financial records', scale: 0.3, stakeholders: 'clients' },
}

export type ScenarioSeed = {
  title: string
  organization: string
  sector: string
  attacker_group: string
  persona: Persona
  attack_vector: string
  affected_files: string[]
  suspected_exfiltration: boolean | null
  demand_usd: number
  deadline_hours: number
  risk_level: number
  twists: Twist[]
  briefing: string
  data_volume_gb?: number
}

const pick = <T,>(items: readonly T[], rand = Math.random): T => items[Math.floor(rand() * items.length)]
const sample = <T,>(items: readonly T[], count: number, rand = Math.random): T[] => [...items].sort(() => rand() - 0.5).slice(0, count)
const roundTo = (value: number, step: number) => Math.max(step, Math.round(value / step) * step)
const riskLabel = (risk: number) => (risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low')

export function scenarioFromSeed(seed: ScenarioSeed, source: 'library' | 'custom', id: string): NegotiationScenario {
  const volume = seed.data_volume_gb
  return {
    source,
    incident_id: null,
    risk_event_id: null,
    title: seed.title,
    host_id: `${seed.organization.split(/\s+/)[0].toUpperCase().replace(/[^A-Z]/g, '')}-SRV-0${(id.length % 8) + 1}`,
    risk_level: seed.risk_level,
    risk_label: riskLabel(seed.risk_level),
    affected_files: seed.affected_files.map(file => (/\.(locked|enc)$/.test(file) ? file : `${file}.${seed.attacker_group.split(' ')[0].toLowerCase()}`)),
    entropy_summary: `Mean write entropy ${(7.6 + Math.random() * 0.35).toFixed(2)} bits/byte on rewritten files`,
    network_indicators: seed.suspected_exfiltration
      ? [`Outbound transfer of about ${volume ?? 40} GB to an unclassified host before encryption`]
      : [],
    suspected_exfiltration: seed.suspected_exfiltration,
    detection_confidence: Math.round((0.7 + Math.random() * 0.25) * 100) / 100,
    contributing_signals: ['high_entropy_file_activity', 'ransomware_extension_rename', ...(seed.suspected_exfiltration ? ['unusual_network_activity'] : [])],
    notes: 'Fictional training scenario. No real attacker, organisation or payment is involved.',
    organization: seed.organization,
    sector: seed.sector,
    attacker_group: seed.attacker_group,
    persona: seed.persona,
    attack_vector: seed.attack_vector,
    briefing: seed.briefing,
    twists: seed.twists,
    demand_usd: seed.demand_usd,
    deadline_hours: seed.deadline_hours,
    scenario_id: id,
  }
}

export const LIBRARY: Array<ScenarioSeed & { id: string }> = [
  { id: 'hospital-radiology', title: 'Hospital radiology outage', organization: 'St. Aldric Regional Hospital', sector: 'Healthcare', attacker_group: 'Black Ledger', persona: 'aggressive', attack_vector: ATTACK_VECTORS[1], affected_files: ['radiology/scan_index.db', 'patients_2026.xlsx', 'pharmacy_orders.csv'], suspected_exfiltration: true, demand_usd: 1_200_000, deadline_hours: 48, risk_level: 96, twists: ['contact_customers', 'deadline_cut', 'leak_sample'], briefing: 'Imaging systems are down and ambulances are being diverted. The group claims to hold 300 GB of patient records and is pushing hard on the human impact.', data_volume_gb: 300 },
  { id: 'university-research', title: 'University research data theft', organization: 'Westfield University', sector: 'Education', attacker_group: 'Quiet Harbor', persona: 'patient', attack_vector: ATTACK_VECTORS[0], affected_files: ['research/grant_data.zip', 'admissions_2026.xlsx', 'staff_payroll.xlsx'], suspected_exfiltration: true, demand_usd: 450_000, deadline_hours: 120, risk_level: 78, twists: ['leak_sample', 'second_actor'], briefing: 'Unpublished research and admissions data were copied before encryption. The group is in no hurry and expects a long negotiation.', data_volume_gb: 85 },
  { id: 'factory-line-stop', title: 'Factory production line stopped', organization: 'Kestrel Precision Parts', sector: 'Manufacturing', attacker_group: 'Iron Veil', persona: 'businesslike', attack_vector: ATTACK_VECTORS[2], affected_files: ['mes/production_schedule.db', 'cad/turbine_housing.dwg', 'qa_reports.xlsx'], suspected_exfiltration: false, demand_usd: 800_000, deadline_hours: 72, risk_level: 88, twists: ['discount_window', 'price_hike_on_stall'], briefing: 'Encryption stopped the production line. No evidence of data theft yet. Every hour of downtime costs the company money, which the group knows.' },
  { id: 'law-firm-leak', title: 'Law firm client files leak', organization: 'Hartley & Moss LLP', sector: 'Legal', attacker_group: 'Glass Raven', persona: 'data-broker', attack_vector: ATTACK_VECTORS[4], affected_files: ['clients/merger_draft.docx', 'privileged_memos.pdf', 'case_files_2026.zip'], suspected_exfiltration: true, demand_usd: 2_000_000, deadline_hours: 96, risk_level: 84, twists: ['leak_sample', 'contact_customers'], briefing: 'Pure extortion: few systems are encrypted, but privileged client files about a pending merger were stolen. The group threatens to sell them.', data_volume_gb: 60 },
  { id: 'city-services', title: 'City services knocked offline', organization: 'City of Port Elden', sector: 'Local government', attacker_group: 'Nightfall Syndicate', persona: 'erratic', attack_vector: ATTACK_VECTORS[6], affected_files: ['permits.db', 'tax_records_2026.xlsx', 'citizen_portal.bak'], suspected_exfiltration: true, demand_usd: 600_000, deadline_hours: 72, risk_level: 81, twists: ['ddos_threat', 'deadline_cut', 'price_hike_on_stall'], briefing: 'Citizen portal, permits and tax systems are encrypted. The group is unpredictable and has already contradicted itself on the price.', data_volume_gb: 25 },
  { id: 'retail-pos', title: 'Retail point-of-sale and loyalty data', organization: 'Northwind Outfitters', sector: 'Retail', attacker_group: 'Cold Lantern', persona: 'businesslike', attack_vector: ATTACK_VECTORS[5], affected_files: ['loyalty_members.csv', 'inventory.db', 'pos/terminal_config.ini'], suspected_exfiltration: true, demand_usd: 900_000, deadline_hours: 72, risk_level: 79, twists: ['discount_window', 'leak_sample'], briefing: 'Tills are offline across 40 stores during a sales weekend. 2 million loyalty-programme records were copied.', data_volume_gb: 12 },
  { id: 'logistics-dispatch', title: 'Logistics dispatch encrypted', organization: 'Swiftline Freight', sector: 'Logistics', attacker_group: 'Grey Meridian', persona: 'aggressive', attack_vector: ATTACK_VECTORS[3], affected_files: ['dispatch/routes.db', 'customs_docs.zip', 'driver_records.xlsx'], suspected_exfiltration: false, demand_usd: 1_500_000, deadline_hours: 36, risk_level: 92, twists: ['deadline_cut', 'insider_claim'], briefing: 'A compromised supplier update spread encryption to dispatch servers. Trucks are idle. The group gives a very short deadline.' },
  { id: 'fintech-kyc', title: 'Fintech identity documents stolen', organization: 'Lumen Pay', sector: 'Financial services', attacker_group: 'Hollow Crown', persona: 'data-broker', attack_vector: ATTACK_VECTORS[4], affected_files: ['kyc/customer_ids.zip', 'transactions_q3.csv'], suspected_exfiltration: true, demand_usd: 3_000_000, deadline_hours: 96, risk_level: 90, twists: ['second_actor', 'leak_sample', 'contact_customers'], briefing: 'No encryption at all: the group stole passport scans of 400,000 customers and is threatening regulators and customers directly.', data_volume_gb: 180 },
  { id: 'school-district', title: 'School district before exams', organization: 'Lakeside School District', sector: 'Education', attacker_group: 'Static Orchid', persona: 'erratic', attack_vector: ATTACK_VECTORS[0], affected_files: ['exam_results.csv', 'student_records.db', 'staff_payroll.xlsx'], suspected_exfiltration: true, demand_usd: 250_000, deadline_hours: 72, risk_level: 74, twists: ['contact_customers', 'price_hike_on_stall'], briefing: 'Two weeks before exams, student records and grades are encrypted. The group threatens to email parents.', data_volume_gb: 8 },
  { id: 'software-supplier', title: 'Software supplier breach', organization: 'Brightstack Software', sector: 'Technology', attacker_group: 'Ninth Tide', persona: 'patient', attack_vector: ATTACK_VECTORS[6], affected_files: ['src/release_2.4.tar.gz', 'customer_tenants.db', 'signing_keys_backup.zip'], suspected_exfiltration: true, demand_usd: 2_500_000, deadline_hours: 144, risk_level: 95, twists: ['leak_sample', 'insider_claim'], briefing: 'Source code and a code-signing key backup were stolen. Downstream customers could be attacked with signed malware.', data_volume_gb: 40 },
  { id: 'small-accounting', title: 'Small accounting firm', organization: 'Patel & Rowe Accounting', sector: 'Small business', attacker_group: 'Cold Lantern', persona: 'businesslike', attack_vector: ATTACK_VECTORS[1], affected_files: ['clients_2026.xlsx', 'tax_returns.zip', 'quickbooks.qbw'], suspected_exfiltration: false, demand_usd: 45_000, deadline_hours: 72, risk_level: 70, twists: ['discount_window'], briefing: 'Twelve-person firm in tax season. Everything on the shared drive is encrypted. Backups were on the same drive.' },
  { id: 'energy-utility', title: 'Energy utility billing systems', organization: 'Redwater Utilities', sector: 'Energy', attacker_group: 'Iron Veil', persona: 'aggressive', attack_vector: ATTACK_VECTORS[2], affected_files: ['billing_customers.csv', 'maintenance_plans.xlsx', 'network_diagrams.vsdx'], suspected_exfiltration: true, demand_usd: 2_200_000, deadline_hours: 48, risk_level: 93, twists: ['ddos_threat', 'leak_sample', 'deadline_cut'], briefing: 'Billing is down and engineering diagrams were stolen. Operational technology is not affected, but the group implies it could be.', data_volume_gb: 70 },
]

export function libraryOptions(): ScenarioOption[] {
  return LIBRARY.map(seed => ({ kind: 'library', id: seed.id, label: seed.title, scenario: scenarioFromSeed(seed, 'library', seed.id) }))
}

/** A new, different incident every call. */
export function randomScenario(rand = Math.random): NegotiationScenario {
  const sector = pick(Object.keys(SECTOR_DATA), rand)
  const profile = SECTOR_DATA[sector]
  const organization = pick(profile.orgs, rand)
  const persona = pick(Object.keys(PERSONAS) as Persona[], rand)
  const exfil = rand() < 0.75
  const volume = Math.round(5 + rand() * 300)
  const base = 50_000 + rand() * 1_500_000
  const demand = roundTo(base * profile.scale, base > 500_000 ? 50_000 : 5_000)
  const deadline = pick([24, 36, 48, 72, 96, 120], rand)
  const twists = sample(Object.keys(TWISTS) as Twist[], 2 + Math.floor(rand() * 2), rand)
  const vector = pick(ATTACK_VECTORS, rand)
  const group = pick(GROUPS, rand)
  const id = `random-${Date.now().toString(36)}`
  return scenarioFromSeed({
    title: `${sector}: ${organization}`,
    organization, sector, attacker_group: group, persona, attack_vector: vector,
    affected_files: sample(profile.files, 3, rand),
    suspected_exfiltration: exfil,
    demand_usd: demand,
    deadline_hours: deadline,
    risk_level: 70 + Math.floor(rand() * 30),
    twists,
    data_volume_gb: volume,
    briefing: `${group} entered through: ${vector.toLowerCase()}. ${exfil ? `About ${volume} GB of ${profile.data} appears to have been copied before encryption.` : `No sign yet that ${profile.data} left the network.`} The ${stakeholderLine(profile)} are affected. Persona: ${PERSONAS[persona].label.toLowerCase()}.`,
  }, 'library', id)
}

function stakeholderLine(profile: SectorProfile) {
  return profile.stakeholders
}

const LAST_KEY = 'rdp-last-scenarios-v1'

/**
 * A different scenario every time the simulator opens or a new negotiation starts:
 * either a library incident with a fresh attacker group, persona, demand and deadline,
 * or a fully generated one. Never repeats any of the last few titles.
 */
export function freshScenario(rand = Math.random): NegotiationScenario {
  let recent: string[] = []
  try { recent = JSON.parse(window.localStorage.getItem(LAST_KEY) ?? '[]') } catch { recent = [] }
  let scenario: NegotiationScenario | null = null
  for (let attempt = 0; attempt < 12 && !scenario; attempt++) {
    let candidate: NegotiationScenario
    if (rand() < 0.5) {
      const seed = pick(LIBRARY, rand)
      const scale = 0.7 + rand() * 0.6
      candidate = scenarioFromSeed({
        ...seed,
        attacker_group: pick(GROUPS, rand),
        persona: pick(Object.keys(PERSONAS) as Persona[], rand),
        demand_usd: roundTo(seed.demand_usd * scale, seed.demand_usd > 500_000 ? 50_000 : 5_000),
        deadline_hours: pick([24, 36, 48, 72, 96], rand),
        twists: sample(Object.keys(TWISTS) as Twist[], 2 + Math.floor(rand() * 2), rand),
      }, 'library', `${seed.id}-${Date.now().toString(36)}`)
    } else {
      candidate = randomScenario(rand)
    }
    if (!recent.includes(candidate.title)) scenario = candidate
  }
  scenario = scenario ?? randomScenario(rand)
  try { window.localStorage.setItem(LAST_KEY, JSON.stringify([scenario.title, ...recent].slice(0, 6))) } catch { /* ignore */ }
  return scenario
}

// ------------------------------------------------------------------ custom scenarios

const CUSTOM_KEY = 'rdp-custom-scenarios-v1'

export type CustomScenarioInput = {
  idea: string
  title?: string
  organization?: string
  sector?: string
  attacker_group?: string
  persona?: Persona
  attack_vector?: string
  affected_files?: string[]
  suspected_exfiltration?: boolean | null
  demand_usd?: number
  deadline_hours?: number
  twists?: Twist[]
}

const SECTOR_WORDS: Array<[RegExp, string]> = [
  [/hospital|clinic|patient|health|medical|pharma/i, 'Healthcare'],
  [/school|college|universit|student|exam|campus/i, 'Education'],
  [/factory|manufactur|plant|production|industrial/i, 'Manufacturing'],
  [/law|legal|attorney|lawyer/i, 'Legal'],
  [/city|council|government|municipal|county|ministry/i, 'Local government'],
  [/shop|store|retail|ecommerce|e-commerce|mall/i, 'Retail'],
  [/logistic|shipping|freight|transport|airline|port/i, 'Logistics'],
  [/bank|fintech|finance|insurance|credit|payment/i, 'Financial services'],
  [/software|tech|saas|startup|it company|cloud/i, 'Technology'],
  [/media|news|studio|tv|film|music/i, 'Media'],
  [/energy|power|utility|grid|oil|gas/i, 'Energy'],
  [/hotel|resort|restaurant|travel/i, 'Hospitality'],
]

function parseAmount(text: string): number | null {
  const match = text.toLowerCase().replace(/,/g, '').match(/(?:\$|usd\s*|rs\.?\s*|₹)?\s*(\d+(?:\.\d+)?)\s*(k|thousand|m|million|lakh|crore)?\b/)
  if (!match) return null
  let value = Number(match[1])
  const unit = match[2]
  if (unit === 'k' || unit === 'thousand') value *= 1_000
  if (unit === 'm' || unit === 'million') value *= 1_000_000
  if (unit === 'lakh') value *= 1_200 // about USD per lakh rupees
  if (unit === 'crore') value *= 120_000
  return value >= 1_000 ? Math.round(value) : null
}

/** Turn a free-text idea ("a hospital where they threaten to leak patient data") into a full scenario. */
export function buildCustomScenario(input: CustomScenarioInput): NegotiationScenario {
  const idea = input.idea.trim()
  const sector = input.sector || SECTOR_WORDS.find(([re]) => re.test(idea))?.[1] || pick(Object.keys(SECTOR_DATA))
  const profile = SECTOR_DATA[sector] ?? SECTOR_DATA['Small business']
  const persona: Persona = input.persona
    ?? (/angry|aggressive|threat|violent|rude|harsh/i.test(idea) ? 'aggressive'
      : /sell|leak|publish|data broker|stolen data|expose/i.test(idea) ? 'data-broker'
        : /crazy|unpredictable|erratic|random/i.test(idea) ? 'erratic'
          : /slow|patient|long|weeks/i.test(idea) ? 'patient' : 'businesslike')
  const exfil = input.suspected_exfiltration !== undefined ? input.suspected_exfiltration
    : /no (data )?(theft|exfil|leak)|only encrypt/i.test(idea) ? false
      : /leak|stole|stolen|exfil|copied|publish|sell/i.test(idea) ? true : true
  const hours = idea.match(/(\d+)\s*(hours|hrs|h)\b/i)
  const days = idea.match(/(\d+)\s*days?\b/i)
  const deadline = input.deadline_hours ?? (hours ? Number(hours[1]) : days ? Number(days[1]) * 24 : 72)
  const demand = input.demand_usd ?? parseAmount(idea) ?? roundTo((100_000 + Math.random() * 900_000) * profile.scale, 5_000)
  const twists: Twist[] = input.twists?.length ? input.twists : [
    ...(exfil ? ['leak_sample' as Twist] : []),
    ...(/customer|patient|parent|student|client/i.test(idea) ? ['contact_customers' as Twist] : []),
    ...(/ddos|website down|flood/i.test(idea) ? ['ddos_threat' as Twist] : []),
    ...(/insider|employee|staff/i.test(idea) ? ['insider_claim' as Twist] : []),
    'price_hike_on_stall',
  ]
  const organization = input.organization?.trim() || pick(profile.orgs)
  const id = `custom-${Date.now().toString(36)}`
  return scenarioFromSeed({
    title: input.title?.trim() || (idea ? idea.slice(0, 60) + (idea.length > 60 ? '…' : '') : `Custom: ${organization}`),
    organization,
    sector,
    attacker_group: input.attacker_group?.trim() || pick(GROUPS),
    persona,
    attack_vector: input.attack_vector || pick(ATTACK_VECTORS),
    affected_files: input.affected_files?.length ? input.affected_files : sample(profile.files, 3),
    suspected_exfiltration: exfil,
    demand_usd: Math.min(50_000_000, Math.max(1_000, demand)),
    deadline_hours: Math.min(336, Math.max(6, deadline)),
    risk_level: 75 + Math.floor(Math.random() * 20),
    twists: [...new Set(twists)],
    briefing: idea || 'Custom training scenario.',
    data_volume_gb: Math.round(10 + Math.random() * 200),
  }, 'custom', id)
}

export function loadCustomScenarios(): ScenarioOption[] {
  try {
    const raw = window.localStorage.getItem(CUSTOM_KEY)
    const list = raw ? JSON.parse(raw) as NegotiationScenario[] : []
    return list.filter(item => item && typeof item.title === 'string')
      .map(scenario => ({ kind: 'custom', id: scenario.scenario_id ?? scenario.title, label: scenario.title, scenario }))
  } catch {
    return []
  }
}

export function saveCustomScenario(scenario: NegotiationScenario): void {
  try {
    const existing = loadCustomScenarios().map(option => option.scenario).filter(item => item.scenario_id !== scenario.scenario_id)
    window.localStorage.setItem(CUSTOM_KEY, JSON.stringify([scenario, ...existing].slice(0, 30)))
  } catch {
    /* storage unavailable: the scenario still works for this session */
  }
}

export function deleteCustomScenario(id: string): void {
  try {
    const remaining = loadCustomScenarios().map(option => option.scenario).filter(item => item.scenario_id !== id)
    window.localStorage.setItem(CUSTOM_KEY, JSON.stringify(remaining))
  } catch {
    /* ignore */
  }
}

/** Fill persona and twists for a scenario that came from a live detection. */
export function enrichLiveScenario(scenario: NegotiationScenario): NegotiationScenario {
  if (scenario.persona) return scenario
  const seedText = `${scenario.incident_id ?? ''}${scenario.risk_event_id ?? ''}${scenario.title}`
  let hash = 0
  for (const ch of seedText) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0
  const personas = Object.keys(PERSONAS) as Persona[]
  const risk = scenario.risk_level ?? 60
  return {
    ...scenario,
    attacker_group: GROUPS[hash % GROUPS.length],
    persona: personas[hash % personas.length],
    organization: scenario.organization ?? 'your organisation',
    sector: scenario.sector ?? 'Live environment',
    twists: scenario.suspected_exfiltration ? ['leak_sample', 'price_hike_on_stall', 'deadline_cut'] : ['price_hike_on_stall', 'discount_window'],
    demand_usd: scenario.demand_usd ?? (risk >= 75 ? 500_000 : risk >= 50 ? 250_000 : 100_000),
    deadline_hours: scenario.deadline_hours ?? (risk >= 75 ? 48 : 72),
    briefing: scenario.briefing ?? `Built from a live detection on host ${scenario.host_id}: ${scenario.contributing_signals.map(s => s.replace(/_/g, ' ')).join(', ') || 'no signals recorded'}. The attacker is simulated; the incident evidence is real.`,
  }
}
