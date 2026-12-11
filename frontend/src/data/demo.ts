import type { Detection, FileEvent, NetworkEvent, AuditEntry, ModelStatus } from '../types'

export const DEMO_DETECTIONS: Detection[] = [
  {
    id: 'd1', severity: 'critical', timestamp: '2026-08-25T09:12:34Z',
    source: 'C:\\Users\\Alice\\Documents\\invoice.exe', entropy: 7.8,
    ml_prediction: 'malicious', confidence: 0.92, classification: 'ransomware', status: 'quarantined', demo: true
  },
  {
    id: 'd2', severity: 'high', timestamp: '2026-08-25T08:55:10Z',
    source: 'svchost.exe (pid 4520)', entropy: 6.5,
    ml_prediction: 'suspicious', confidence: 0.74, classification: 'possible payload', status: 'observed', demo: true
  },
  {
    id: 'd3', severity: 'medium', timestamp: '2026-08-25T07:40:00Z',
    source: 'C:\\temp\\doc.bin', entropy: 5.4,
    ml_prediction: 'benign', confidence: 0.42, classification: 'low risk', status: 'ignored', demo: true
  }
]

export const DEMO_FILE_EVENTS: FileEvent[] = [
  { id: 'f1', filename: 'invoice.exe', path: 'C:\\Users\\Alice\\Documents', event: 'create', entropy: 7.8, size: 2345234, timestamp: '2026-08-25T09:12:34Z', risk: 'critical', action: 'quarantine', demo: true },
  { id: 'f2', filename: 'notes.doc', path: 'C:\\Users\\Bob\\Desktop', event: 'modify', entropy: 3.2, size: 52345, timestamp: '2026-08-25T08:00:00Z', risk: 'low', action: 'none', demo: true },
  { id: 'f3', filename: 'payload.tmp', path: 'C:\\Windows\\Temp', event: 'create', entropy: 6.9, size: 145234, timestamp: '2026-08-25T08:50:12Z', risk: 'high', action: 'observed', demo: true }
]

export const DEMO_NETWORK: NetworkEvent[] = [
  { id: 'n1', src_ip: '10.0.0.12', dst_ip: '93.184.216.34', port: 443, protocol: 'TLS', bytes: 42342, status: 'open', threat_score: 87, classification: 'C2', demo: true },
  { id: 'n2', src_ip: '10.0.0.15', dst_ip: '172.217.0.14', port: 80, protocol: 'HTTP', bytes: 234, status: 'closed', threat_score: 12, classification: 'benign', demo: true }
]

export const DEMO_AUDIT: AuditEntry[] = [
  { id: 'a1', timestamp: '2026-08-25T09:13:00Z', event: 'quarantine_file', component: 'response', severity: 'critical', result: 'success', demo: true },
  { id: 'a2', timestamp: '2026-08-25T08:56:00Z', event: 'detection', component: 'detection_engine', severity: 'high', result: 'logged', demo: true }
]

export const DEMO_MODELS: ModelStatus[] = [
  { name: 'Random Forest', present: true, purpose: 'File classification', input_features: ['entropy','byte_hist','imports'], prediction_type: 'binary' },
  { name: 'XGBoost', present: true, purpose: 'Threat scoring', input_features: ['entropy','process_behavior'], prediction_type: 'score' },
]
