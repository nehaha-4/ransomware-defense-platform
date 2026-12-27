import React, { useState } from 'react'
import Icon from './Icon'

/**
 * "What this page does and how it helps": a short, collapsible explainer shown
 * at the top of every page. The open/closed choice is remembered per page.
 */
export type Guide = { what: string; how: string[]; tip?: string }

export const GUIDES: Record<string, Guide> = {
  dashboard: {
    what: 'A single view of the platform\'s health: live risk score, recent detections, alerts and the state of every sensor.',
    how: ['Shows at a glance whether anything on this PC needs attention right now.', 'Charts show how risk changes over time, so a slow build-up is as visible as a sudden attack.', 'Every number links to the page with the details.'],
  },
  alerts: {
    what: 'Every alert raised by the detectors, newest first, with its severity and whether someone has acknowledged it.',
    how: ['Makes sure no warning is missed, even if it appeared while you were away.', 'Acknowledging an alert marks it as handled, and the page shows how quickly alerts are answered.'],
  },
  scanner: {
    what: 'Checks any file you choose (or the watch folder) for ransomware signs: encrypted content, ransomware extensions, ransom notes and file-type mismatches.',
    how: ['Lets anyone test a suspicious file in seconds before opening it.', 'Each upload becomes a real detection, so it appears in Threat Detection and the admin\'s queue.', 'The safe attack simulation (admin) creates harmless test files that look like an attack, to show the whole pipeline working.'],
    tip: 'Try the sample files on this page: they are harmless but trigger the same indicators as real ransomware.',
  },
  detection: {
    what: 'Live view of what the protection engine sees on this PC: every file created or changed in the monitored folders, scored in real time, plus the full risk events with their evidence.',
    how: ['Ransomware encrypts files one after another. Watching file changes live catches it within seconds of the first encrypted file.', 'Each row shows why it was flagged (entropy, extension, ransom-note text, burst of changes) and which program wrote it.', 'The "Response" column shows what the system decided: quarantined, held for review, monitoring or released.'],
    tip: 'To see it work: save a file called test.txt.locked with random content into your Documents folder.',
  },
  entropy: {
    what: 'Measures how random each file\'s content is (Shannon entropy, 0 to 8 bits per byte) and how that changed between two versions of the file.',
    how: ['Encrypted data is close to 8.0. A document that jumps from 4.5 to 7.9 has almost certainly been encrypted.', 'Normal compressed files (zip, jpg, mp4) are high too, so the platform looks at the change and the file type, not just the number.'],
  },
  network: {
    what: 'Network monitoring and live packet capture: which program is connected to which address, how many connections there are, and the traffic volume.',
    how: ['Much ransomware contacts its operators or copies data out before encrypting, so unusual traffic can be an early warning.', 'It points out sudden bursts of connections, repeated connections to one address, unusual ports, a very high packet rate and one computer trying many ports.'],
    tip: 'Live connections always work. For packet capture, install Npcap (free, from npcap.com), then right-click start.bat and choose Run as administrator.',
  },
  response: {
    what: 'Incident response for each threat case: the evidence, the recommended steps, and the "Stop Suspicious Activity" button that contains the threat.',
    how: ['Containment stops the program that was writing the files, moves the affected files into the quarantine vault and records everything.', 'Each step shows a clear result: done, not needed, or why it could not be done.', 'Files can be restored from here if they turn out to be safe.'],
  },
  protection: {
    what: 'The administrator\'s live control room. The system analyses every threat by itself and decides: quarantine, hold for review, keep monitoring or release. You can override any decision.',
    how: ['Critical threats are isolated within seconds, even when nobody is watching. A program that scrambles many files is paused until you decide.', 'Uncertain cases wait for a person, so a false alarm never deletes anyone\'s work.', 'Every decision shows its reasons and a full history of who did what.', 'Decoy files are tripwires: nobody should change them, so one touched decoy is a critical alert.'],
    tip: 'Release restores the exact original file (its SHA-256 hash is checked). Delete is permanent.',
  },
  host: {
    what: 'Every program running on this PC right now, refreshed every 2 seconds: process ID (PID), CPU, memory, how much it is writing to disk, and the user that started it.',
    how: ['Ransomware is a program: it uses CPU to encrypt and writes a lot to disk, so the busiest writers are shown here.', 'A process is flagged SUSPICIOUS if it ran a ransomware-style command (for example deleting shadow copies) or wrote a file that scored 50 or more.', 'The writing process of a dangerous file is what Live Protection can stop with one click.'],
    tip: 'Sort by CPU, memory or disk writes, or tick "Suspicious only" to see just the flagged programs.',
  },
  ml: {
    what: 'The machine-learning model that checks every file next to the fixed rules: how it was trained, how accurate it is, and its live predictions on this PC.',
    how: ['Rules catch known patterns; the model also learns subtle ones, such as documents encrypted only in parts (a trick used by LockBit-style ransomware) and ransom notes with ordinary names.', 'Both opinions are shown together, so an analyst can see when they agree and when they differ.', 'Accuracy is measured on test files the model never saw, and compared with the rules on the same files.'],
    tip: 'Administrators can retrain the model; it takes about 30 seconds and is saved on this PC.',
  },
  backups: {
    what: 'Clean copies of every file in the watched folders, and one-click recovery of files that ransomware encrypted or deleted.',
    how: ['Even if ransomware gets a file, the last good version is kept here and can be put back in seconds.', 'Every change is backed up live, plus a full snapshot at start-up and every 6 hours.', 'Encrypted or suspicious files are never backed up, so they cannot overwrite a good copy.', 'A second copy on a USB drive or in a cloud folder is used by itself if the copy on this PC is lost.'],
    tip: '"Recover all affected files" restores every file that live protection quarantined or removed.',
  },
  audit: {
    what: 'A saved history of what the platform found on this PC: the files it checked, the threats it detected and the response decisions it made.',
    how: ['Each detection shows its time, risk score and the signals behind it, which helps when writing an incident report.', 'Response decisions show whether the action was really carried out. Click a row for the full detail.'],
  },
  negotiation: {
    what: 'A training simulator for ransomware negotiation. An attacker persona with its own goals, deadlines and tricks talks to you in real time.',
    how: ['Practises the calm, evidence-first communication that incident responders use.', 'Suggested replies, a live score and a debrief show what worked and what to avoid.'],
  },
  users: {
    what: 'Manage who can sign in and whether they are an administrator or a normal user.',
    how: ['Administrators can change protection settings and act on threats. Users can watch and test files.'],
  },
  settings: {
    what: 'Preferences for this browser plus, for administrators, which folders live protection watches.',
    how: ['Watch the folders where people keep their work (Desktop, Documents, Downloads). Those are what ransomware targets first.', 'Demo mode shows sample data without a backend, for presentations.'],
  },
}

function remembered(key: string): boolean {
  try { return localStorage.getItem(`rdp-guide-${key}`) !== 'closed' } catch { return true }
}

export default function PageGuide({ page }: { page: keyof typeof GUIDES | string }) {
  const guide = GUIDES[page]
  const [open, setOpen] = useState(() => remembered(page))
  if (!guide) return null
  const toggle = () => {
    const next = !open
    setOpen(next)
    try { localStorage.setItem(`rdp-guide-${page}`, next ? 'open' : 'closed') } catch { /* ignore */ }
  }
  return (
    <section className="mb-5 rounded-xl border border-sky-500/30 bg-sky-500/5" data-testid="page-guide">
      <button type="button" onClick={toggle} className="w-full flex items-center justify-between gap-3 px-4 py-2.5 text-left" aria-expanded={open}>
        <span className="flex items-center gap-2 text-sm font-semibold text-sky-200"><Icon name="info" className="w-4 h-4" />What this page does and how it helps</span>
        <span className="text-xs text-sky-300/80">{open ? 'Hide' : 'Show'}</span>
      </button>
      {open ? (
        <div className="px-4 pb-4 text-sm text-gray-300 space-y-2">
          <p>{guide.what}</p>
          <ul className="list-disc pl-5 space-y-1 text-gray-400">
            {guide.how.map(line => <li key={line}>{line}</li>)}
          </ul>
          {guide.tip ? <p className="text-xs text-sky-200/90"><span className="font-semibold">Tip:</span> {guide.tip}</p> : null}
        </div>
      ) : null}
    </section>
  )
}
