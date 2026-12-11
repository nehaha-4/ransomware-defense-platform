export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type HealthPayload = {
  status: string
  service: string
  app_name?: string
  schema_version?: string
  expected_schema_version?: string
  prevention_dry_run?: boolean
  config_dir?: string
  config_files_loaded?: string[]
}

export type Detection = {
  id: string
  severity: Severity
  timestamp: string
  source: string
  entropy: number | null
  ml_prediction?: string
  confidence?: number | null
  classification?: string
  status: string
  demo?: boolean
}

export type RiskEvent = {
  id: string
  timestamp: string
  host_id: string
  process_guid?: string | null
  risk: number
  confidence: number
  contributing_signals: string[]
  signal_details: SignalDetail[]
  explanation: string | null
  recommended_actions: string[]
  classification?: string | null
  status?: string | null
  ml_prediction?: string | null
  demo?: boolean
}

export type SignalDetail = {
  signal: string
  source: string
  evidence: string
  weight: number
  triggered?: boolean
  details?: Record<string, unknown>
}

export type ResponseEvent = {
  id: string
  timestamp: string | null
  risk: number
  action: string
  recommendation: string
  policy_result: string
  safeguard_result: string
  execution_status: string
  explanation: string
  contributing_signals: string[]
  signal_details: SignalDetail[]
  demo?: boolean
}

export type FileEvent = {
  id: string
  filename: string
  path: string
  event: string
  entropy: number
  size: number
  timestamp: string
  risk: Severity
  action: string
  demo?: boolean
}

export type HostEvent = {
  id: string
  pid: number | null
  process_guid: string | null
  name: string | null
  image_path: string | null
  parent_pid: number | null
  parent_guid: string | null
  cpu_percent: number | null
  memory_bytes: number | null
  file_handles: number | null
  create_time: string | null
  timestamp: string | null
  demo?: boolean
}

export type NetworkEvent = {
  id: string
  src_ip: string
  dst_ip: string
  port: number
  protocol: string
  bytes: number
  status: string
  threat_score?: number
  classification?: string
  demo?: boolean
}

export type AuditEntry = {
  id: string
  timestamp: string
  event: string
  component: string
  severity: Severity
  result: string
  demo?: boolean
}

export type AuditRecord = {
  id: string
  kind: 'detection' | 'response_decision'
  event_type: string
  timestamp: string | null
  host_id: string
  process_guid?: string | null
  risk?: number | null
  confidence?: number | null
  severity: Severity
  contributing_signals: string[]
  recommended_action?: string | null
  action?: string | null
  decision?: string | null
  policy_result?: string | null
  safeguard_result?: string | null
  execution_status?: string | null
  executed: boolean
  dry_run?: boolean | null
  success?: boolean | null
  explanation?: string | null
  detail?: string | null
  risk_event_id?: string | null
}

export type ThreatActionExplanation = {
  rule_id: string
  matched: boolean
  inputs: Record<string, unknown>
  evidence_source: string
  risk_policy: string
  threshold: string
  why_matched: string
  why_selected: string
  safeguards_checked: string[]
  skip_reason: string | null
}

export type ThreatResponseAction = {
  incident_id: string
  action_id: string
  action_type: string
  rule_id: string
  status: string
  mode: string
  reason: string
  evidence_references: string[]
  started_at: string | null
  completed_at: string | null
  result_summary: string
  error_details: string | null
  verification_status: string
  explanation: ThreatActionExplanation
  network?: Record<string, unknown> | null
  file?: Record<string, unknown> | null
  alert?: Record<string, unknown> | null
}

export type ThreatResponseCase = {
  incident_id: string
  risk_event_id: string
  threat_classification: string
  classification_note?: string | null
  severity: string
  risk_score: number
  risk_scale?: string | null
  confidence: number
  model_scores: { p_rf?: number | null; p_xgb?: number | null; note?: string }
  host_id: string
  detected_at?: string | null
  incident_status: string
  mode: string
  mode_label: string
  popup_eligible: boolean
  manual_review_required: boolean
  signals: string[]
  entropy_peak: number | null
  entropy_peak_source?: string | null
  suspected_exfiltration: string
  suspected_exfiltration_note?: string | null
  policy: Record<string, string>
  actions: ThreatResponseAction[]
  evidence: {
    artifact_sha256?: string
    signals?: SignalDetail[]
    files?: Array<Record<string, unknown>>
    network?: Array<Record<string, unknown>>
  }
  protection_decisions?: Array<{ threat_id: string; name: string; state: string; reason: string }>
  containment?: {
    status: 'contained' | 'partially_contained' | 'simulated' | 'failed' | 'containment_in_progress'
    all_clear: boolean
    mode?: string
    requested_by?: string
    requested_at?: string
    completed_at?: string
    process_attribution?: string
    file_activity_verification?: { status: string; detail: string }
    actions?: Array<{ action: string; status: string; verification: string; detail: string }>
  } | null
  updated_at?: string | null
}

export type ModelStatus = {
  name: string
  present: boolean
  purpose: string
  input_features?: string[]
  prediction_type?: string
}
