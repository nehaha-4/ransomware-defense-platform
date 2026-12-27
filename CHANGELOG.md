# Changelog

## 2.8.3 (2026-12-27)

### Fixed
- **Alert Center missed threats** that happened while the page was closed. They are now added from the saved detections of the last 24 hours, with the time they happened, so the list, the counters and the graph agree. Hours in the graphs follow this PC's clock. Time to acknowledge covers the last 7 days and is shown in minutes, hours or days.
- **Healthy PDFs were quarantined.** PDFs whose pages are stored as text (ASCII85, used by ReportLab and others) or without a checksum were read as scrambled.
- **The platform flagged its own program code** because it quotes ransom-note wording, and its files could be quarantined, after which it could not start. Program code no longer counts as a ransom note, and the platform refuses to move its own code.
- **A guessed program is no longer named as the one to stop.** The advice says that it is not known for sure, and "Stop Suspicious Activity" does not close a program that was only a guess. OneDrive's sync service is never blamed.
- **Statement analyser:** recognises 19 kinds of attacker statement, explains why, and suggests a reply that fits. Example statements can be tried with one click.
- The threat window shrinks to a small button after 12 seconds, only shows cases of the last 30 minutes, and Dismiss no longer brings up the next older case.
- Dashboard threat table, Live Protection cards, Audit Logs, File Entropy and Response tables: no more overlapping text; times are shown in local time.
- Alert Center shows above the list that it is live: when it last checked and how old the newest alert is. The Acknowledge link is no longer cut off on smaller windows.
- A new serious threat no longer moves you away from the Alert Center, Live Scanner, Network Monitoring or Negotiation Simulator; the threat window still appears.
- Host Monitoring no longer marks a program as suspicious when it was only a guess.
- Network Monitoring shows the live connections first. Packet capture suggests the network that is in use instead of the internal loopback one, and "Run as administrator" on `start.bat` now also works when protection is already running.
- Alert Center lists files with a small warning sign (risk 1 to 24) as LOW, for information only.
- Medium findings (risk 25 to 49) now raise alerts too. The alert level is still set in Settings.
- The Dashboard's Response status chart counts the files Live Protection really quarantined, held, watched or released. It used to count recommended steps only.
- `stop.bat` waits until everything has really closed, so `start.bat` can be used right after it.
- Help text of Network Monitoring and Alert Center describes only what the platform does.

## 2.8.2 (2026-12-26)

### Changed
- **Faster on Windows.** The list of running programs now comes from one system call instead of one question per program (new `services/api/app/process_io.py`), so finding the program behind an attack no longer takes seconds. Start-up scans and backups wait while live files are being checked.

## 2.8.1 (2026-12-26)

### Fixed
- **An innocent program could be paused.** On a Windows PC, Firefox was paused while Windows Explorer unpacked sample files: Explorer was left out of the comparison, so the busiest other program looked guilty. Windows' own programs are now counted. A program that wrote far more or far less than the damaged files hold is not suspected, and for installed programs the writing pattern alone is never enough.
- Programs are only paused automatically, never closed.
- Finding the program behind an attack needs less time on Windows. Slow checks are noted in `data/logs/platform.log`.

## 2.8.0 (2026-12-26)

### Added
- **Protection without a window.** `start.bat` starts the platform in the background, it restarts itself after a crash, `stop.bat` turns it off. Administrators can switch on *Start with Windows* (current user only). New `services/api/app/background.py`, `GET/PUT /api/protection/always-on`.
- **Pause instead of guess.** A program recognised by its writing pattern over several damaged files is frozen, not closed. Live Protection shows it with *Resume* and *Stop*. New `GET /api/protection/paused`, `POST /api/protection/paused/{pid}/resume` and `/stop`.
- **Partly scrambled files.** `engine/structure.py` checks the inside of zip and Office files, PDF, JPEG, PNG, GIF, old Office files, gzip, 7z, MP3 and text. Files are also compared with their last clean backup.
- **Real files.** Model and probability are now based on real files from the NapierOne research data set (including files encrypted by real ransomware) plus generated ones. See `docs/real-file-evaluation.md`.

### Changed
- Files are checked after 0.6 s, or 0.15 s when many change at once, and never later than about 2 s even if the changes do not stop.
- Unknown endings behind a normal name, and files whose start is scrambled, score higher. A fully scrambled document now scores 85 (quarantined) instead of 55 to 60 (held).
- Confidence in the writing program is high, strong or medium. Medium is shown as a guess and never triggers an action.

### Fixed
- Harmless text that only mentions ransomware, password-protected Office files and Windows update files no longer score as threats.

## 2.7.1 (2026-12-26)

### Fixed
- File Entropy page: the "Entropy over time" chart printed one time label per file, so they overlapped. It now shows a few evenly spaced times, with the date when the data covers more than one day.
- Audit Logs help text and the administrator role bar no longer say that records are tamper-evident or that logins are recorded. The platform does neither.

## 2.7.0 (2026-12-23)

### Added
- **Decoy (canary) files** (Live Protection, administrators): "Place decoy files" puts three harmless documents in each watched folder, named so they sort first and last. Any change, rename or deletion raises a critical alert (risk 100) and opens a response case; opening one does nothing. Several decoys hit together give one alert. Nothing is placed until the button is pressed, and an existing file is never overwritten. New `services/api/app/canary.py`, `GET /api/live/decoys`, `POST /api/live/decoys/place` and `/remove`.
- **Second backup copy on a USB drive or in a cloud-synced folder** (Backup & Recovery, administrators). Only new files are copied and each is hash-checked. The copy waits while the drive is unplugged, never writes to a different drive under the same letter, and never replaces the drive's list with an emptier one. Recovery uses it when the copy on this PC is missing or damaged. "Check copy" re-reads every file; "Load list from this copy" restores a lost local store. New `services/api/app/external_backup.py` and `/api/backups/external`.
- **Estimated probability next to the risk score** for files. Isotonic regression on 6,000 generated files, checked on 3,000 others. It is measured on our own test files, not on real attacks, and no decision uses it. New `engine/ml/calibration.py`, `engine/ml/risk_calibration.json`, `GET /api/ml/calibration`.

### Changed
- Restoring a file now checks the stored copy's hash before writing it, not only afterwards.
- "Scan a folder now" skips the platform's own backup and quarantine stores.

Risk scores, thresholds, the ML model and automatic decisions for ordinary files are unchanged from 2.6.0.

## 2.6.0 (2026-12-10)

### Changed
- **Realistic severity mix in Demo mode:** most sample activity is now normal (about 60% LOW, 25% MEDIUM, 10% HIGH, 5% CRITICAL). Normal files and programs get their own everyday signals ("routine document save", "signed process activity") and score LOW with "No action needed". Fixed a seeding bug that made every new sample event the same severity.
- **"Current" threat status only looks at recent events.** The red banner on Dashboard, Threat Detection and Response & Prevention now shows only HIGH/CRITICAL events from the last 30 minutes; otherwise a green "No active HIGH or CRITICAL threats" strip is shown. The Dashboard score card is now "Highest risk (last hour)".
- **One-click "Switch to live"** next to the DEMO DATA badge in the header.
- **Audit Logs table fits the screen:** readable time, host and PID in one column, severity + risk bar, readable signal names, short action, and execution status with policy/safeguard checks in one column. The pipeline stages show as a compact progress bar; the full stage badges are in the row's detail panel.
- **Administrator and User portals are clearly different:** coloured role banner on every page (amber "ADMINISTRATOR CONSOLE", violet "USER VIEW · READ-ONLY") with a "What can I do here?" list, coloured header line and role label, and administrator pages shown locked in the User sidebar. Users can no longer send test alerts or clear the alert history.
- **Smaller alerts:** toasts are compact, sit in the bottom-right corner, show at most two at a time and hide themselves (critical after 12 s). They stay in the bell menu and Alert Center.
- **Threat Detection fixes:** "Open file, process, and network evidence" no longer hangs on "Loading…" (demo events now open, missing ones show a clear message); readable classification names; file names in the live feed no longer break mid-word.
- **Live file checks in Audit Logs:** every real file created or changed in the watched folders (Desktop, Documents, Downloads, data\watch) appears within seconds with its condition (Safe / Suspicious / Ransomware), risk, the reasons, the ML opinion, the program that wrote it and the action taken. Filter by condition or search by name. The newest 5,000 checks are saved in data\file_checks.jsonl (new endpoint `GET /api/live/file-checks`), so the history survives a restart.
- **New Host Monitoring page** (replaces the ML Model page in the menu; the ML model still checks every file). Every running process, refreshed every 2 s: status (Normal / Watch / Suspicious), name and program file, PID, CPU %, memory, disk writes in the last 10 s and user, with total CPU and memory cards, sorting, search and "Suspicious only". A process is Suspicious if it ran a ransomware-style command or wrote a file that scored 50+; "Watch" means heavy disk writing (50 MB+ in 10 s). New endpoint `GET /api/live/processes`.
- **Negotiation Simulator: a different scenario every time.** Opening the page or pressing "New scenario" picks a new incident: either a library case with a new attacker group, persona, demand and deadline, or a fully generated one (organisation, industry, files, entry route, twists). The last 6 scenarios are never repeated.
- **Live data is now the default.** Browsers that still had Demo mode on are switched to live once; Demo mode can be turned back on in Settings.
- The dashboard page (index.html) is no longer cached by the browser, so updates show without a hard refresh.

## 2.5.0 (2026-12-10)

### Changed
- **Threat Detection: the "Risk events (full evidence)" table now fits neatly inside its card** at 1366 and 1920 wide screens, with no sideways page scrolling:
  - Fixed column widths; the page itself never scrolls sideways (very narrow windows scroll inside the card only).
  - Readable time ("07:52:09 AM" with the date underneath) instead of the raw ISO string; hover shows the full value.
  - Host and process share one column; the process shows as "PID 17956" (hover for the full process ID).
  - Risk shows a coloured score bar with the confidence underneath.
  - Signals show the first signal plus "+N more"; Recommended Response shows a short headline plus "+N more actions" (hover for all). The full list is in the row's "Why?" panel, now numbered.
  - Status is a coloured pill (Observed, Contained, Held, Monitoring...).
- The red alert banner shows a readable time and short process ID.

## 2.4.0 (2026-12-02)

### Changed
- **Dashboard opens near-instantly**, even with large Desktop, Documents and Downloads folders:
  - Every dashboard source is requested at the same time and shown as soon as it answers; one slow source no longer holds up the page.
  - The last dashboard is saved in the browser and painted at once on return visits, then refreshed live ("Saved view from … · refreshing…").
  - Grey placeholders show while the first data arrives, instead of "unavailable".
  - Process and connection lists are served from a snapshot at most a few seconds old and refreshed in the background (listing every process takes a second or more on a busy Windows PC). They are pre-loaded at start-up.
- **Background work no longer slows the web server:**
  - The start-up scan waits 3 seconds, analyses only the 300 newest files per folder (it used to analyse 500 and keep 300) and pauses briefly between files.
  - The first backup snapshot starts 45 seconds after launch, skips files that have not changed since the last backup without reading them, saves its index in batches instead of after every file, and pauses between files.
  - File entropy is counted at C speed, and files over 1 MB are measured from three 128 KB samples (start, middle, end), which spots encryption just as reliably.
- Measured with 6,600 files (1.3 GB) in the watched folders during the start-up scan and backup: the slowest dashboard request fell from about 4.5 s to under 0.07 s, and the Dashboard shows live data within half a second.

## 2.3.0 (2026-12-02)

### Added
- **Machine-learning detection:** a random-forest model (40 trees, 15 file features, pure Python, no extra installs) scores every file next to the rule engine. On 600 held-out test files it is 99.3% accurate versus 83.8% for the rules alone, and it catches partly encrypted documents and ransom notes with ordinary names. New **ML Model** page with accuracy, confusion matrices, accuracy by file type, feature importance, live predictions and a Retrain button (administrators).
- **Backup & Recovery:** clean copies of every file in the watched folders (live, plus a full snapshot at start-up and every 6 hours), stored once per SHA-256 hash, up to 10 versions per file and 2 GB. One click restores a single file or "Recover all affected files" after an attack, mapping `report.pdf.locked` back to `report.pdf` and checking the hash. Encrypted files are never backed up.
- **Phone and e-mail alerts:** Telegram bot and SMTP e-mail (Gmail app password works) for threats at or above a chosen risk, bundled within a minute, with a test button. Off until filled in; secrets are never shown again.
- **PDF reports:** a downloadable incident report per case (summary, evidence chart, files and decisions, actions taken, timeline, recommendations) and a security summary report from the Dashboard.
- **Recover original** on each Live Protection threat, and a "restore clean copies" step in Stop Suspicious Activity.

### Changed
- **Graphs never open empty:** a start-up baseline scan of the watched folders and an hourly activity log (kept for 8 days) fill the Dashboard and File Entropy charts straight away. File Entropy now shows every checked file, not two points.
- **Stronger ransom-note detection:** names such as `!!!READ_ME!!!.txt`, `FILES_ENCRYPTED.txt` and `GET_YOUR_FILES_BACK.html` are recognised, and the ML model reads the note's wording, so such notes now score high or critical.
- Live Scanner shows the ML model's opinion beside the rule score.

## 2.2.0 (2026-12-02)

### Added
- **Live protection of real folders:** Desktop, Documents and Downloads (plus OneDrive copies and the watch folder) are watched in real time with watchdog. Every new, changed or renamed file is scored within about a second; a burst of suspicious files raises a mass-encryption finding.
- **Process attribution:** a live sampler links each suspicious file to the program that wrote it (open file handle, or the busiest disk writer at that moment), and flags ransomware-preparation commands such as `vssadmin delete shadows`, `wbadmin delete`, `bcdedit /set recoveryenabled no` and disabling Defender.
- **Automatic response with reasons:** risk 75+ is quarantined at once (moved to a locked vault with a verified SHA-256), 50-74 is held for an administrator, 25-49 is monitored and benign files are released. The program is stopped automatically only at risk 90+ with high-confidence attribution; system programs are never stopped. Modes: Automatic, Manual review, Simulate.
- **Live Protection page (administrator):** live decision queue with each decision's reasons and history, and overrides: Hold, Release and restore (exact bytes, hash checked), Quarantine, Delete, Stop process. Counters, watched folders and "Scan a folder now".
- **Live feed on Threat Detection (all users):** every file the engine checks, its risk, why, which program wrote it and what the system did.
- **Settings:** administrators choose the watched folders.
- **Packet capture findings** (Tor, SMB spreading, port sweeps and more) become live network detections in standalone mode; Scapy is installed by start.bat.
- **"What this page does and how it helps"** explainer on every page.

### Changed
- **Stop Suspicious Activity really contains the threat in standalone mode:** it stops the writing program, quarantines the incident's files and reports each step as Done, Not needed, Refused for safety or Failed with a plain reason. It is available from risk 50. Previously the dry-run default and the missing process ID made it show "Threat Containment Failed".
- A file an administrator released is not flagged again when it is restored.
- High-risk popups no longer pull you away from Threat Detection or Live Protection.

## 2.1.0 (2026-12-02)

### Added
- **Negotiation Simulator, rebuilt as a live exercise:**
  - Fast attacker engine (instant replies) with 5 personas, about 18 recognised defender intents and 8 scenario twists.
  - Simulated deadline clock with automatic escalation, and idle nudges.
  - Live defender score with good moves and risky disclosures, a coach, and suggested replies that adapt to the situation.
  - Graded debrief with score breakdown, downloadable as text.
- **Scenarios:**
  - 12-incident library across sectors.
  - Random incident generator.
  - Scenarios built from live detections.
  - "Create from my idea" builder that reads sector, attacker style, stolen data, amount (USD, lakh, crore) and deadline from one sentence; saved under My scenarios.
- **AI mode:** the Ollama attacker accepts library and custom scenarios, including persona and victim context.
- **Live Scanner test files** (normal document, encrypted file, fake PDF, ransom note) generated in the browser, with download buttons.
- **Uploads become live detections:** every upload is stored as a file observation; suspicious ones create a risk event, alert and response case like the watch folder.
- **Dashboard shortcuts:** "Test a file" and "Practice negotiation".

### Changed
- The fast engine is the default. The AI model is optional and only offered when Ollama is running, so the page no longer waits for a slow model.

## 2.0.0 (2026-12-02)

### Added
- **One-click start:** `start.bat` (Windows) and `start.sh` create a private Python environment on first run and start `run.py`, which serves the API, the background detector and the built dashboard from one address. No Node.js, PostgreSQL, Redis or Docker needed.
- **Standalone mode:** SQLite database (`data/rdp.db`) created automatically, in-process event handling instead of Redis Streams, live psutil process and network readings, timezone-safe timestamps on SQLite.
- **Sign-in with administrator and user views:** PBKDF2-SHA256 password hashes, HMAC-signed 12-hour tokens, login rate limiting, role rules enforced by API middleware, user management page, change password, account menu.
- **Live Scanner** (`/scanner`, `POST /api/scanner/file`, `GET /api/scanner/watch`): drag-and-drop file analysis and a watched-folder view with entropy, signature mismatch, ransomware extension, ransom-note name and wording indicators, and mass-encryption burst detection. Works in the browser too when the API is down.
- **Folder detection worker:** new suspicious files in `data/watch` become stored entropy events, a risk score with mapped detection signals, operator alerts and a dry-run response case.
- **Safe attack simulation** (administrator): harmless random-byte files and a fake ransom note in a dedicated `SAFE_SCANNER_DEMO_*` folder; clean-up removes only those folders.
- **Offline negotiation trainer:** a scripted attacker so the Negotiation Simulator works without Ollama or the API.
- `GET /api/system/status`; standalone-aware `/health/dependencies`.

### Changed
- Every page works in demo mode without the backend, and the header now shows the real backend status.
- The high-risk threat popup is a compact card with "Show details" instead of covering half the screen, and stays hidden on the Response & Prevention page.
- Response actions accept a signed-in administrator as operator authorization when sign-in is enabled.

## 1.0.0 (2026-12-02)

### Added
- **Charts (Recharts):** risk timeline with alert/critical threshold lines, findings per day stacked by severity, severity donut, top detection signals, telemetry source and response status bars, file entropy scatter and histogram, alert volume chart.
- **Operator alerting:** alert engine that polls new risk events against a configurable threshold; toast notifications; header bell with unread count and dropdown; optional desktop notifications and alert tones; API offline/online alerts.
- **Alert Center page** (`/alerts`): KPIs (open, open critical, last 24 h, mean time to acknowledge), filters, search, acknowledge / acknowledge all, CSV export, test alert.
- **Settings page:** alert rules, toast duration, sound and notification toggles, demo mode, backend and dependency status.
- **Demo mode:** generated, clearly labelled sample data for presentations without the backend stack.
- **`GET /health/dependencies`:** PostgreSQL, Redis and HMAC-secret reachability with latency; shown on the dashboard and Settings.
- **Python test suite** (`tests/`): health, dependency probe, structured database-outage error, entropy maths.
- Frontend tests for chart aggregations, alert selection and demo data.
- UI error boundary so one failing page does not blank the console.

### Changed
- Redesigned shell: sticky header with live API status, clock and DEMO badge; grouped sidebar with icons; mobile navigation; consistent cards, buttons, inputs and page titles.
- Database outages now return `503` JSON (`{"available": false, "error": "database_unavailable", "request_id": ...}`) instead of an unstructured 500 that echoed connection details.
- Production build split into `react`, `charts` and app chunks.
- README rewritten; the previous detailed instructions moved to `docs/operations-guide.md`.

### Fixed
- `pip install -e .` failed because `pyproject.toml` listed a `simulations` package that does not exist.
- README and `pyproject.toml` referenced a `tests/` directory that was missing.
- `data/watch`, `data/models`, `data/quarantine` and `data/logs` directories were missing.
- Loading messages on the File Entropy page showed "?" instead of an ellipsis.

### Removed
- Shipped build output and caches (`frontend/dist`, `frontend/node_modules`, `__pycache__`).
- Duplicate script archives in `scripts/` (identical to the `.py` files beside them) and `config/monitoring.yaml.backup`.
