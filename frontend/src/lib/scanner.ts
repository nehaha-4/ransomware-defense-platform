/**
 * Live Scanner client. Files are scanned by the API (engine/scanner.py) when it
 * is running; otherwise the same indicators are computed here in the browser so
 * a dropped file can still be analysed. The two implementations use the same
 * thresholds and points.
 */
import { isDemoMode } from './preferences'

export type ScanIndicator = { id: string; title: string; evidence: string; points: number }
export type ScanResult = {
  id: string
  name: string
  path: string | null
  relative_path?: string
  size: number
  extension: string
  entropy: number | null
  entropy_mode: string
  modified_at: number | null
  risk: number
  severity: 'critical' | 'high' | 'medium' | 'low'
  verdict: string
  indicators: ScanIndicator[]
  source?: 'upload' | 'browser' | 'folder'
  /** Set by the backend when the upload was stored as a live detection. */
  recorded?: boolean
  risk_event_id?: string | null
  uploaded_by?: string | null
  /** Second opinion from the random-forest model (backend scans only). */
  ml?: { probability: number; label: string; reasons: string[] } | null
  /** Calibrated probability for this risk score (backend scans only). */
  probability?: number | null
}
export type WatchReport = {
  available: boolean
  root: string
  detail?: string
  truncated?: boolean
  files: ScanResult[]
  summary: {
    file_count?: number
    flagged_count?: number
    high_entropy_count?: number
    recent_high_entropy_count?: number
    burst_detected?: boolean
    max_risk?: number
    scanned_at?: number
  }
}

export const HIGH_ENTROPY = 7.5
const MARKERS = ['locked', 'encrypt', 'crypt', 'wncry', 'wcry', 'wnry', 'wannacry', 'lockbit', 'ryuk', 'ryk', 'conti', 'akira', 'locky', 'cerber', 'zepto', 'ransom', 'pay2key', 'djvu', 'stop', 'enc']
const NOTE_NAME = /(how[_ -]?to[_ -]?(decrypt|restore|recover)|readme[_ -]?(decrypt|for[_ -]?decrypt|restore)|decrypt[_ -]?(instructions|files|me)|restore[_ -]?(my[_ -]?)?files|_readme|!+readme!*|recovery[_ -]?instructions)/i
/** Program code: security tools quote ransom-note wording, ransom notes are never code. */
const CODE = new Set(['.py', '.js', '.mjs', '.ts', '.tsx', '.jsx', '.css', '.java', '.c', '.cpp'])
const NOTE_WORDS = ['bitcoin', 'btc wallet', 'monero', 'decrypt your files', 'your files have been encrypted', 'private key', 'tor browser', '.onion', 'pay the ransom', 'decryption tool']
const COMPRESSED = new Set(['.zip', '.7z', '.rar', '.gz', '.bz2', '.xz', '.tgz', '.jpg', '.jpeg', '.png', '.gif', '.webp', '.mp3', '.mp4', '.m4a', '.mkv', '.avi', '.mov', '.docx', '.xlsx', '.pptx', '.odt', '.ods', '.pdf', '.jar', '.apk', '.exe', '.dll', '.msi', '.iso', '.woff', '.woff2', '.pyc'])
const TEXT = new Set(['.txt', '.csv', '.md', '.json', '.xml', '.html', '.htm', '.log', '.py', '.js', '.ts', '.css', '.ini', '.yaml', '.yml', '.sql', '.java', '.c', '.cpp', '.rtf'])
const MAGIC: Record<string, number[][]> = {
  '.pdf': [[0x25, 0x50, 0x44, 0x46]], '.png': [[0x89, 0x50, 0x4e, 0x47]], '.jpg': [[0xff, 0xd8, 0xff]], '.jpeg': [[0xff, 0xd8, 0xff]],
  '.gif': [[0x47, 0x49, 0x46, 0x38]], '.zip': [[0x50, 0x4b, 3, 4], [0x50, 0x4b, 5, 6]], '.docx': [[0x50, 0x4b, 3, 4]], '.xlsx': [[0x50, 0x4b, 3, 4]],
  '.pptx': [[0x50, 0x4b, 3, 4]], '.odt': [[0x50, 0x4b, 3, 4]], '.jar': [[0x50, 0x4b, 3, 4]], '.exe': [[0x4d, 0x5a]], '.dll': [[0x4d, 0x5a]],
  '.7z': [[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], '.gz': [[0x1f, 0x8b]], '.rar': [[0x52, 0x61, 0x72, 0x21]],
  '.doc': [[0xd0, 0xcf, 0x11, 0xe0]], '.xls': [[0xd0, 0xcf, 0x11, 0xe0]], '.ppt': [[0xd0, 0xcf, 0x11, 0xe0]],
}

export function severityFor(risk: number): ScanResult['severity'] {
  return risk >= 75 ? 'critical' : risk >= 50 ? 'high' : risk >= 25 ? 'medium' : 'low'
}

export function shannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0
  const counts = new Array<number>(256).fill(0)
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++
  let entropy = 0
  for (const count of counts) {
    if (!count) continue
    const p = count / bytes.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

function extensions(name: string): [string, string] {
  const parts = name.toLowerCase().split('.')
  if (parts.length < 2) return ['', '']
  const last = `.${parts[parts.length - 1]}`
  const inner = parts.length >= 3 ? `.${parts[parts.length - 2]}` : ''
  return [last, inner]
}

function isRansomExtension(ext: string): boolean {
  const bare = ext.replace(/^\./, '')
  if (!bare || COMPRESSED.has(ext) || TEXT.has(ext) || MAGIC[ext]) return false
  return MARKERS.some(marker => marker === bare || (marker.length > 4 && bare.includes(marker)))
}

function printableRatio(bytes: Uint8Array): number {
  if (!bytes.length) return 1
  let printable = 0
  for (const b of bytes) if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) printable++
  return printable / bytes.length
}

const hex = (bytes: Uint8Array | number[]) => Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(' ')

/** Browser implementation of engine/scanner.analyze for a whole file in memory. */
export function analyzeInBrowser(name: string, bytes: Uint8Array): ScanResult {
  const [ext, inner] = extensions(name)
  const indicators: ScanIndicator[] = []
  const ransomExt = isRansomExtension(ext)
  if (ransomExt) indicators.push({ id: 'ransom_extension', title: 'Ransomware-style file extension', evidence: `Extension '${ext}' matches known ransomware renaming patterns${inner ? ` (original type '${inner}')` : ''}`, points: 35 })
  const effective = ransomExt && inner ? inner : ext
  const entropy = shannonEntropy(bytes)
  const header = bytes.subarray(0, 4096)
  const expected = MAGIC[effective]
  const mismatch = !!expected && header.length > 0 && !expected.some(sig => sig.every((b, i) => header[i] === b))
  if (entropy >= HIGH_ENTROPY && bytes.length >= 256) {
    if (COMPRESSED.has(effective) && !ransomExt && !mismatch) indicators.push({ id: 'high_entropy_expected', title: 'High entropy (normal for this file type)', evidence: `${entropy.toFixed(2)} bits/byte; '${effective}' files are normally compressed`, points: 5 })
    else indicators.push({ id: 'high_entropy', title: 'Encrypted-looking content', evidence: `Shannon entropy ${entropy.toFixed(2)} bits/byte (threshold ${HIGH_ENTROPY}); plain documents are usually 3.5 to 6`, points: 40 })
  }
  if (mismatch && expected) indicators.push({ id: 'magic_mismatch', title: 'Content does not match the file type', evidence: `A '${effective}' file should start with ${hex(expected[0])}, found ${hex(header.subarray(0, 4))}`, points: 20 })
  else if (TEXT.has(effective) && header.length && printableRatio(header.subarray(0, 1024)) < 0.7) indicators.push({ id: 'binary_in_text', title: 'Text file contains binary data', evidence: `Only ${Math.round(printableRatio(header.subarray(0, 1024)) * 100)}% printable characters in a '${effective}' file`, points: 20 })
  const stem = name.replace(/\.[^.]*$/, '')
  if (NOTE_NAME.test(stem)) indicators.push({ id: 'ransom_note_name', title: 'Ransom-note file name', evidence: `'${name}' matches common ransom-note names`, points: 40 })
  if (TEXT.has(ext) || ext === '' || ext === '.hta' || NOTE_NAME.test(stem)) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 65536)).toLowerCase()
    const found = NOTE_WORDS.filter(word => text.includes(word))
    if (found.length >= 2 && CODE.has(ext)) indicators.push({ id: 'ransom_topic', title: 'Text about ransomware', evidence: `Mentions ${found.slice(0, 5).join(', ')} in program code, not in a note to the reader`, points: 5 })
    else if (found.length >= 2) indicators.push({ id: 'ransom_note_text', title: 'Ransom-note wording', evidence: `Contains: ${found.slice(0, 5).join(', ')}`, points: 40 })
  }
  const risk = Math.min(100, indicators.reduce((sum, item) => sum + item.points, 0))
  const severity = severityFor(risk)
  return {
    id: `browser:${name}:${Date.now()}`,
    name, path: null, size: bytes.length, extension: ext, entropy: Math.round(entropy * 1000) / 1000, entropy_mode: 'exact',
    modified_at: Date.now() / 1000, risk, severity,
    verdict: { critical: 'Likely ransomware activity', high: 'Suspicious: investigate', medium: 'Unusual: review', low: 'No ransomware indicators' }[severity],
    indicators, source: 'browser',
  }
}

const MAX_BYTES = 50 * 1024 * 1024

/** Scan with the API; fall back to in-browser analysis if the API is unreachable or Demo mode is on. */
export async function scanFile(file: File): Promise<ScanResult> {
  if (file.size > MAX_BYTES) throw new Error(`${file.name} is larger than the 50 MB scan limit.`)
  const buffer = new Uint8Array(await file.arrayBuffer())
  if (!isDemoMode()) {
    try {
      const res = await fetch(`/api/scanner/file?filename=${encodeURIComponent(file.name)}`, {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: buffer,
      })
      if (res.ok) return { ...(await res.json() as ScanResult), source: 'upload' }
    } catch {
      /* API offline: analyse locally */
    }
  }
  return analyzeInBrowser(file.name, buffer)
}

export async function getWatchReport(): Promise<WatchReport | null> {
  if (isDemoMode()) return null
  try {
    const res = await fetch('/api/scanner/watch')
    if (!res.ok) return null
    return await res.json() as WatchReport
  } catch {
    return null
  }
}

export async function runSimulation(files = 8): Promise<{ folder: string; files_created: string[] }> {
  const res = await fetch(`/api/scanner/simulate?files=${files}`, { method: 'POST' })
  if (!res.ok) throw new Error(res.status >= 500 ? 'The backend API is not running.' : `Simulation failed (HTTP ${res.status}).`)
  return res.json()
}

export async function cleanupSimulation(): Promise<{ removed: string[] }> {
  const res = await fetch('/api/scanner/simulate', { method: 'DELETE' })
  if (!res.ok) throw new Error(res.status >= 500 ? 'The backend API is not running.' : `Clean-up failed (HTTP ${res.status}).`)
  return res.json()
}

// ------------------------------------------------------------------ test samples

export type SampleKind = 'clean' | 'encrypted' | 'note' | 'fake_pdf' | 'burst'
export const SAMPLES: Array<{ kind: SampleKind; label: string; expect: string }> = [
  { kind: 'clean', label: 'Normal document', expect: 'low risk' },
  { kind: 'encrypted', label: 'Encrypted file (.locked)', expect: 'critical' },
  { kind: 'fake_pdf', label: 'Fake PDF (scrambled content)', expect: 'high' },
  { kind: 'note', label: 'Ransom note', expect: 'high' },
]

function randomBytes(size: number): Uint8Array {
  const out = new Uint8Array(size)
  for (let offset = 0; offset < size; offset += 65536) crypto.getRandomValues(out.subarray(offset, Math.min(size, offset + 65536)))
  return out
}

/** Harmless generated files for testing the scanner. Nothing here is malware. */
export function makeSample(kind: SampleKind): File {
  const stamp = new Date().toISOString().slice(11, 19).replace(/:/g, '')
  switch (kind) {
    case 'clean':
      return new File([`Project status report\n\nAll milestones are on track. The next review meeting is on Monday.\n`.repeat(40)], `status_report_${stamp}.txt`, { type: 'text/plain' })
    case 'encrypted':
      return new File([randomBytes(48 * 1024)], `budget_2026_${stamp}.xlsx.locked`, { type: 'application/octet-stream' })
    case 'fake_pdf':
      return new File([randomBytes(64 * 1024)], `invoice_${stamp}.pdf`, { type: 'application/pdf' })
    case 'note':
      return new File([
        'YOUR FILES HAVE BEEN ENCRYPTED\n\nAll your documents were encrypted. To decrypt your files you need our decryption tool.\n'
        + 'Payment is accepted in bitcoin only. Install the Tor browser and visit our .onion page.\n'
        + '[TRAINING SAMPLE - generated by the Ransomware Defense Platform, not a real ransom note]\n',
      ], `HOW_TO_RESTORE_FILES_${stamp}.txt`, { type: 'text/plain' })
    case 'burst':
    default:
      return new File([randomBytes(32 * 1024)], `photo_${stamp}.jpg.enc`, { type: 'application/octet-stream' })
  }
}

export function downloadFile(file: File) {
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = file.name
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
