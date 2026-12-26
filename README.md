# Ransomware Defense Platform (RDP)

**AI-assisted ransomware detection, alerting and controlled response.**

RDP watches three independent planes of a Windows/Linux host (the **filesystem**, **running processes** and **network connections**), turns that telemetry into time-windowed feature vectors, scores them with deterministic rules plus optional Random Forest / XGBoost models, and presents the result in a real-time Security Operations dashboard with charts, operator alerts and an auditable, policy-gated response workflow.

> Defensive use only. Prevention defaults to **dry-run**; nothing changes on the host unless an operator explicitly authorizes it.

![Dashboard](docs/screenshots/dashboard.png)

| Sign in (admin and user accounts) | Live Scanner (user view) |
|---|---|
| ![Login](docs/screenshots/login.png) | ![Live Scanner](docs/screenshots/live-scanner.png) |
| **Alert Center** | **Response & Prevention (admin)** |
| ![Alert Center](docs/screenshots/alert-center.png) | ![Response](docs/screenshots/response.png) |

![Negotiation Simulator](docs/screenshots/negotiation.png)

---

## Highlights

| Area | What it does |
|---|---|
| **Detection** | Shannon-entropy measurement of file writes, rename/write-burst rules, process and network anomaly rules, multi-plane correlation, 0–100 risk index with an independent confidence value |
| **Machine learning** | Offline training of Random Forest and XGBoost on a labelled feature table; model registry in PostgreSQL; model evidence feeds the risk score when an artifact is present |
| **Graphs** | Risk timeline (24 h, with alert and critical thresholds), findings per day stacked by severity, severity donut, top detection signals, telemetry sources, response outcomes, entropy-over-time scatter and entropy histogram, alert volume |
| **Alerts** | New findings at or above a configurable threshold raise toast alerts, a notification bell with unread count, optional desktop notifications and alert tones, API-offline/online alerts, and an **Alert Center** with filtering, acknowledgement, mean-time-to-acknowledge and CSV export |
| **Response** | Policy → safeguards → optional authorized execution (process termination, file protection with verified recovery copies, network block request) → signed audit trail |
| **Forensics & audit** | Evidence manifests with SHA-256, unified audit log of detections and response decisions |
| **Training** | Negotiation Simulator: live, instant attacker engine with 5 personas, scenario twists, a deadline clock, suggested replies, live scoring and a graded debrief; 12 scenarios, random incidents, scenarios from live detections and "create from my idea"; optional local LLM (Ollama). No external AI API |
| **Live protection** | Real-time watching of Desktop, Documents and Downloads; each suspicious file is linked to the program that wrote it and automatically quarantined, held for review, monitored or released, with the reasons shown; administrators override from a live queue (hold, release and restore, quarantine, delete, stop process) |
| **ML file model (v2.3)** | Built-in random forest (40 trees, 21 features) scores every file beside the rules. Since v2.8 it is trained on real files too: 96.1% accurate on held-out real files, see [the test on real files](docs/real-file-evaluation.md); ML Model page with confusion matrices, accuracy by file type, feature importance, live predictions and retraining |
| **Backup & recovery (v2.3)** | Clean, hash-verified copies of every watched file (live plus 6-hourly snapshots); one-click recovery of files ransomware encrypted or removed |
| **Phone and e-mail alerts (v2.3)** | Telegram and SMTP e-mail for threats above a chosen risk, bundled within a minute; off until configured |
| **PDF reports (v2.3)** | Per-incident report (timeline, evidence chart, files, actions taken) and a security summary report |
| **Live Scanner** | Drag-and-drop file analysis and a continuously watched folder: entropy, signature mismatch, ransomware extensions, ransom-note names and wording, mass-encryption burst detection |
| **Admin and user views** | Sign-in with PBKDF2-hashed passwords and signed tokens; administrators get response, audit, simulation, packet capture and user management, analysts get monitoring and training; enforced in the API, not just hidden in the UI |
| **One-click standalone mode** | `start.bat` runs API, detector and dashboard in one process on SQLite; no PostgreSQL, Redis, Docker or Node.js needed |
| **Demo mode** | Clearly labelled sample data for presenting on a machine where the platform cannot run |

## Architecture

```mermaid
flowchart LR
  subgraph Host["Monitored host"]
    FS[Filesystem watcher<br/>entropy]
    PR[Process sampler<br/>psutil]
    NET[Network sampler<br/>+ optional packet capture]
  end
  FS & PR & NET -- HMAC-signed events --> BUS[(Redis Streams)]
  BUS --> FEAT[Feature assembly<br/>5s / 30s / 5m windows]
  FEAT --> DET[Detection<br/>rules + correlation + ML]
  DET -- RiskScore --> DB[(PostgreSQL)]
  DET --> RESP[Response pipeline<br/>policy · safeguards · audit]
  RESP --> DB
  DB --> API[FastAPI service]
  BUS --> API
  API --> UI[React dashboard<br/>charts · alerts · response]
  OLL[Ollama local LLM] --> API
```

| Path | Role |
|---|---|
| `packages/rdp_common/` | Shared Pydantic contracts, HMAC signing, YAML config loader |
| `engine/monitoring/` | Filesystem (`fs`), process (`host`) and network (`net`) sensors |
| `engine/features/` | Time windows and feature assembly |
| `engine/detection/` | Rules, correlation, risk scoring, persistence, live worker |
| `engine/ml/` | Offline training, evaluation, artifact registry |
| `engine/response/` | Policy, safeguards, executor, recovery, audit |
| `engine/forensics/` | Evidence assembly |
| `services/api/` | FastAPI app, SQLAlchemy models, error handling, health probes |
| `frontend/` | React + TypeScript + Tailwind + Recharts dashboard |
| `config/` | YAML configuration (`default`, `detection`, `prevention`, `monitoring`, `logging`) |
| `alembic/` | Database migrations |
| `tests/` | Python test suite (no Docker needed) |
| `scripts/` | Install, run and **safe** ransomware-behaviour simulation scripts |
| `docs/` | Operations guide, frontend/backend integration map, screenshots |

## How to run it (Windows, step by step)

You do **not** need to start a backend and a frontend separately, install Node.js, or install PostgreSQL, Redis or Docker. One file starts everything.

1. Install **Python 3.12** from <https://www.python.org/downloads/>. On the first installer screen tick **"Add python.exe to PATH"**.
2. Unzip this folder somewhere simple, for example `C:\RDP`.
3. Double-click **`start.bat`**.
   - The **first run** needs internet for a few minutes while it installs the Python packages into a private `.venv` folder.
   - Later runs start in a few seconds and work offline.
4. Your browser opens <http://127.0.0.1:8000> by itself. You can close the black window: protection keeps running in the background. Double-click **`stop.bat`** to turn it off.
5. Sign in with one of the built-in accounts (or click its card on the login page):

| Account | Password | View |
|---|---|---|
| `admin` | `Admin@123` | **Administrator view**: everything, including Response & Prevention, Audit Logs, attack simulation, packet capture and Users & Roles |
| `analyst` | `User@123` | **User view**: Dashboard, Alert Center, Live Scanner, Threat Detection, File Entropy, Network Monitoring and Negotiation Simulator. No response actions, audit logs or user management |

Change these passwords in **Settings → Account** before showing the project to anyone else. An administrator can add more users in **Users & Roles**.

Options: `start.bat --port 9000` uses another port, `start.bat --no-browser` does not open the browser. On macOS or Linux run `./start.sh`.

### Showing a live detection

Pick any of these while signed in. Each one goes through the real detection engine, not sample data.

- **Live Scanner → drop a file.** Drag any file onto the drop zone. It is analysed (entropy, file signature, ransomware extensions, ransom-note names and wording) and gets a 0–100 risk score with the reasons listed. Try a normal `.docx` or `.pdf` (low risk), then a file renamed to `something.locked`, or a `.txt` file named `HOW_TO_DECRYPT.txt` that mentions bitcoin.
- **Watched folder.** Copy files into `data\watch` inside the project folder. The background detector checks it every few seconds; suspicious files raise an alert, appear on the Dashboard, Threat Detection and File Entropy pages, and open a response case.
- **Run safe attack simulation** (administrator, Live Scanner page). Creates harmless random-byte files named like encrypted files plus a fake ransom note inside `data\watch\SAFE_SCANNER_DEMO_*`. Within a few seconds you get a CRITICAL alert (risk 100), a mass-encryption burst finding and a dry-run response case. **Clean up** removes only the folders the simulation created. Nothing on your computer is encrypted or changed.

### Live protection (v2.2)

When the platform starts, it watches your **Desktop, Documents and Downloads** folders in real time (change the list in **Settings**). Nothing is uploaded anywhere; everything happens on this PC.

1. **Detect:** every new or changed file is checked within about a second (at once when many files change together): the inner structure of the file (partly scrambled files), entropy (encrypted data is close to 8 bits per byte), ransomware extensions, a file type that does not match its contents, ransom-note names and wording, and bursts of many such files. A process sampler finds the program that wrote the file and flags commands ransomware runs before encrypting (deleting shadow copies or backups, disabling recovery or Defender).
2. **Decide automatically** (shown on **Live Protection**, with the reasons):

   | Risk | Decision |
   |---|---|
   | 75-100 | **Quarantined** at once: moved into `data\quarantine`, made read-only, SHA-256 recorded |
   | 50-74 | **Held** for an administrator |
   | 25-49 | **Monitoring**: logged and watched |
   | benign | **Released**, for example a normal zip or photo |

   The program behind it: caught with the damaged file open at risk 90+, it is **stopped**. Recognised by its writing pattern over several damaged files, it is **paused** until an administrator resumes or stops it. A guess is only shown. Windows system programs, the platform itself and its parent are never stopped.
3. **Administrator override** on **Live Protection**: *Hold*, *Release & restore* (puts back the exact original bytes, hash checked; the file is not flagged again), *Quarantine*, *Delete* (permanent), *Stop process*. Modes: **Automatic** (default), **Manual review** (nothing is moved until you decide) and **Simulate** (shows what it would do, changes nothing).
4. **Contain an incident:** on **Response & Prevention**, *Stop Suspicious Activity* stops the writing program, quarantines all of the incident's files and reports each step in plain words.

Everyone can watch the live feed on **Threat Detection**. To try it, save a file named `test.txt.locked` with random content into Documents, or a text file called `HOW_TO_DECRYPT.txt` that mentions bitcoin.

**Why the old screen said "Threat Containment Failed":** earlier versions kept every action in dry-run (record only) and had no process ID for files found in the watch folder, so each step was skipped. v2.2 links files to programs and performs safe, reversible containment in standalone mode.

**Packet capture (Network Monitoring):** on Windows install the free [Npcap](https://npcap.com) driver (tick "WinPcap API-compatible mode") and start `start.bat` with *Run as administrator*. Findings such as Tor traffic or SMB spreading then appear as live detections too.

### New in v2.8: always on, faster, real files

- **Runs without a window.** `start.bat` starts protection in the background; it restarts itself after a crash. *Start with Windows* is a button on Live Protection. `stop.bat` turns it off. `start.bat window` keeps the old way.
- **Reacts during the attack.** Many changes at once are checked immediately, and the program behind them is frozen until you decide.
- **Finds partly scrambled files** by checking the inner structure of documents, photos, archives and text, and by comparing with the last clean backup.
- **Trained and measured on real files**, including files encrypted by real ransomware: [method, results and limits](docs/real-file-evaluation.md). No live ransomware was run.

### New in v2.7: decoy files, second backup copy, probability

- **Decoy files** (Live Protection): tripwire documents in every watched folder. Changing, renaming or deleting one raises a critical alert.
- **Second backup copy** (Backup & Recovery): a USB drive, or a folder that OneDrive, Google Drive or Dropbox syncs. The platform does not sign in to any cloud account.
- **Estimated probability** beside each file's risk score. It comes from real and generated test files of which about half are encrypted, so it is not the chance on a real PC. Rebuild it with `python -m engine.ml.calibration`.

### New in v2.4: fast dashboard

The Dashboard loads all its sources in parallel, shows each one as soon as it arrives, and paints the last saved view at once while it refreshes. Process and connection lists come from a snapshot refreshed in the background, and the start-up scan and backups pause between files so the web server always answers quickly. With 6,600 files (1.3 GB) being scanned and backed up, every dashboard request answered in under 0.07 s.

### New in v2.3

- **ML Model page.** A random-forest model trained on 2,400 generated files (normal documents, photos, archives, code; fully, partly and intermittently encrypted files; ransom notes) checks every file next to the rules. Features include the entropy of the start, end and a sample, byte uniformity, printable text, whether the file's signature and ending match its type, ransomware extensions, ransom-note names and words, and size. When the model is at least 75% sure and the rules saw little, it adds evidence to the risk score. The bundled model is `engine/ml/file_model.json`; *Retrain model* (administrator) saves a new one to `data/models/`.
- **Backup & Recovery (administrator).** Clean files in the watched folders are copied into `data/backups` (once per SHA-256, up to 10 versions per file, 2 GB in total) as they change, plus a snapshot at start-up and every 6 hours. Encrypted or suspicious files are never backed up. *Recover all affected files* maps each ransomware file back to its original name (`report.pdf.locked` → `report.pdf`), puts back the newest clean version and checks the hash. Each threat on Live Protection also has *Recover original*, and *Stop Suspicious Activity* now restores clean copies as its last step.
- **Phone and e-mail alerts (Settings, administrator).** *Telegram:* message @BotFather, send `/newbot`, copy the token, send any message to the new bot, then open `api.telegram.org/bot<token>/getUpdates` to find your chat ID. *Gmail:* turn on 2-step verification, create an App password and use `smtp.gmail.com`, port 587, STARTTLS. Press *Save and send test*. Threats close together are combined into one message. Settings live in `data/notify.json` on this PC.
- **PDF reports.** *Download incident report (PDF)* on Response & Prevention, and *Security report (PDF)* on the Dashboard (last 7 days).
- **Graphs with history.** A start-up scan of the watched folders and an hourly activity log (8 days) mean the Dashboard and File Entropy charts are filled as soon as you open them.
- **Stronger ransom-note detection.** Names like `!!!READ_ME!!!.txt` and `FILES_ENCRYPTED.txt` and the note's wording now score high or critical.

### Testing with your own files (any account)

Open **Live Scanner** (or press **Test a file** on the Dashboard).

- **Upload:** drag any file from your computer onto the box, or click the box to pick one. It gets a 0-100 risk score with the reasons listed.
- **No suspicious file at hand?** Click one of the test-file buttons: *Normal document*, *Encrypted file (.locked)*, *Fake PDF* or *Ransom note*. They are generated in the browser and are harmless. The small download icon next to each saves the test file so you can upload it yourself.
- **It goes live:** every upload is logged on the File Entropy page. A suspicious upload is also recorded as a real detection: it raises an alert, appears on the Dashboard, Threat Detection and Alert Center, opens a response case for administrators, and can be used as a Negotiation Simulator scenario.

### Negotiation Simulator

A live ransomware-negotiation exercise against a simulated attacker.

- **Fast engine (default):** replies in under a second, with no AI model needed. Five attacker personas (businesslike, aggressive, erratic, patient, data broker) change the tone, how fast the price drops and the lowest price.
  - It recognises about 18 kinds of defender messages: proof requests, offers, more time, backups, police, insurance, payment questions, deletion guarantees, insults and more.
  - Hidden twists happen during the negotiation, such as a leak-site post, a deadline cut, threats to contact customers, a DDoS threat, a fake "early payment" discount or a claimed insider.
- **Live clock:** the deadline counts down in simulated time (1 minute = 1 hour, faster or paused in the header). When it expires the attacker raises the price on its own. If you go quiet, the attacker nudges you.
- **Scenarios:**
  - **12 ready-made incidents**, from a hospital and a university to a factory, a law firm, a city and a fintech company.
  - **Random incident:** a new incident on every click.
  - **Live incidents:** built from real detections on this system.
  - **Create from my idea:** type one sentence, for example *"a college during exam week, aggressive attackers stole student data, want 5 lakh, 48 hours"*, and the builder fills in the rest. Amounts in USD, lakh or crore are understood. Saved scenarios stay under *My scenarios*.
- **When you run out of ideas:** suggested replies change with the situation. Click one to put it in the reply box, edit it, then send. You can always type your own statement instead.
  - The **coach** explains each move.
  - The **statement analyser** reads any attacker message. *Analyse attacker's last message* fills it in for you.
- **Scoring:** a live defender score shows good moves and risky disclosures as they happen. The debrief at the end gives a grade, the score breakdown, the tactics faced and next steps, and can be downloaded.
- **AI model (optional):** if Ollama is installed, switch to *AI model* to have a local language model play the attacker for any scenario. It is slower (often 10-60 s per reply on a laptop), which is why the fast engine is the default.

### Demo mode versus the real system

- **Real system (default):** every number comes from the running engine: files you scan, the watched folder, live process and network data from this computer (psutil), and the stored detections in `data\rdp.db`.
- **Demo mode:** generated sample data, clearly marked with a DEMO DATA badge. It is for presenting on a computer where the platform cannot run. You only need it if the backend is not running; the login page offers "Open admin view (demo data)" in that case, and administrators can switch it in Settings.

### What runs where

`start.bat` starts one Python process (`run.py`) that serves the API **and** the already-built dashboard (`frontend/dist`) on the same address. In this standalone mode the platform stores everything in SQLite (`data/rdp.db`), uses in-process event handling instead of Redis, and runs a folder detection worker in the background. Users are stored in `data/users.json` with PBKDF2-SHA256 password hashes; sign-in tokens are HMAC-signed and expire after 12 hours.

To reset everything, stop the platform and delete `data\rdp.db` and `data\users.json` (the default accounts come back on the next start).

### Developer setup and the full distributed stack

For frontend development with hot reload: run `start.bat` (or `python run.py`) for the API, then `cd frontend && npm install && npm run dev` and open <http://127.0.0.1:5173>. Rebuild the bundled dashboard with `npm run build`.

The full multi-process deployment (PostgreSQL, Redis Streams with HMAC-signed events, separate filesystem/process/network monitors and the supervisor) is unchanged:

```bash
cp .env.example .env                      # set RDP_ENVELOPE_HMAC_SECRET
docker compose up -d postgres redis
./scripts/install.sh
set -a && source .env && set +a
.venv/bin/alembic upgrade head
.venv/bin/python -m engine.supervisor start
cd frontend && npm install && npm run dev
```

Set `RDP_AUTH_REQUIRED=1` to turn on sign-in and roles in that setup too. See the [operations guide](docs/operations-guide.md) for every component.

## Alerts

| Setting (Settings page) | Default | Effect |
|---|---|---|
| Alert threshold | 50 (HIGH) | New findings with risk ≥ threshold raise an alert |
| Toast display time | 8 s | Non-critical toasts auto-hide; CRITICAL stays until dismissed |
| Alert sound | on | One tone for HIGH, three for CRITICAL |
| Desktop notifications | off | Browser notifications (asks for permission) |
| Connectivity alerts | on | Alert when the API goes offline or recovers |

Risk bands: 0–24 LOW · 25–49 MEDIUM · 50–74 HIGH · 75–100 CRITICAL. Alerts only notify; they never start a response action. The separate high-risk **Threat Response popup** (risk ≥ 80) still opens the response workflow as before.

## Testing

```bash
# Backend (no Docker required)
.venv/bin/pip install -e ".[dev]"   # or: pip install pytest httpx
.venv/bin/pytest -q

# Frontend: type check, unit tests, production build
cd frontend
npm run typecheck
npm test
npm run build
```

## Configuration and safety defaults

`config/prevention.yaml` ships with `dry_run: true`, `automatic_enforcement: false` and `authorization_required: true`. A high risk score is evidence, not authorization. Response actions require an operator authorization: a signed-in administrator in standalone mode, or `RDP_RESPONSE_TOKEN` entered on the Response & Prevention page in the distributed setup.

Point the filesystem monitor and the standalone folder detector only at directories you are allowed to observe (`config/monitoring.yaml` or `RDP_FS_WATCH_PATH`); the default is the repository-local `data/watch`.

## Limitations

- The risk index is an evidence score. The probability shown beside it is calibrated on real and generated test files, not during live attacks.
- A file must be touched before it can be noticed, and an attack that finishes in about a second is over before it can be stopped. Backups and Windows' own *Controlled folder access* cover that gap.
- Some partly scrambled files are missed (about 1 in 5 in our test), mainly videos and bitmaps without a backup copy.
- Protection is off while the PC is off and before you sign in.
- A decoy only catches an attack that reaches a folder holding one, and someone who edits a decoy by hand sets it off too.
- ML models are trained offline from a labelled CSV you supply; without an artifact, scoring uses rules only.
- Host isolation is not implemented; firewall changes are requests that stay in dry-run by default.
- The program behind an attack cannot always be identified. A guess (*medium confidence*, the busiest disk writer) never pauses or stops anything.
- Stopping a program that runs as another user or as SYSTEM needs `start.bat` run as administrator.
- Alert history and dashboard preferences are stored per browser (localStorage), not on the server.
- `scripts/run-simulation.ps1` expects a `simulations` package that is not included in this archive; use the Live Scanner simulation instead.
- In standalone mode the process and network planes are live psutil readings shown on their pages; automatic risk scoring there comes from the watched folder and scanned files.

## Documentation

- [Operations guide](docs/operations-guide.md): every component, environment variable, packet capture, training and response CLI
- [Frontend ↔ backend integration](docs/frontend-backend-integration.md)
- [Changelog](CHANGELOG.md)
