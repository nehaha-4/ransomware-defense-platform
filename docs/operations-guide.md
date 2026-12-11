# Operations guide (detailed)

Detailed run instructions for each component. For the overview and quick start, see the main [README](../README.md).

## Start backend infrastructure

PostgreSQL and Redis are required for a full local runtime (migrations and a live stream bus). Tests do **not** require Docker; they use SQLite and fakeredis.

```bash
cp .env.example .env
docker compose up -d postgres redis
./scripts/install.sh
set -a && source .env && set +a
.venv/bin/alembic upgrade head
```

API:

```bash
.venv/bin/uvicorn services.api.app.main:app --host 0.0.0.0 --port 8000 --reload
curl -s http://127.0.0.1:8000/health
```

## Negotiation simulator

The Negotiation Simulator is a defender training exercise. A local Ollama model plays a fictional attacker and decides how that attacker replies. The API keeps the session, checks proposed changes to the demand and deadline, and blocks operational content. The model does not encrypt files, contact infrastructure, or send payment. No OpenAI or other external language-model API is used.

This workstation has about 8 GB of RAM. `ollama list` shows only `llama3.2:latest` (about 2 GB). A larger model was not downloaded. The simulator reads the model name from configuration, so a different local model can be selected later without changing the negotiation code.

Install and start Ollama, then install the configured model (`negotiation.model` in `config/default.yaml`, `llama3.2` unless you override it):

```bash
ollama serve
ollama pull llama3.2
```

On Windows PowerShell, install the project into `.venv311` once so `python -m engine.detection` and `python -m engine.response` can import `rdp_common` without `PYTHONPATH`:

```powershell
.\.venv311\Scripts\python.exe -m pip install -e . --no-deps
```

The supported application mode starts the API, the detection worker, and whichever monitors are enabled in `config/monitoring.yaml`. It does not start Redis, PostgreSQL, or the frontend, and it does not stop processes it did not start.

```powershell
$env:RDP_ENVELOPE_HMAC_SECRET = "<your secret>"
.\scripts\run-app.ps1
.\scripts\run-app.ps1 -Stop
```

The dashboard reads persisted `risk_events` from `GET /api/risk/events` and `GET /api/detections`. The engine does not create `incidents` rows. A threat-response case is opened only when a score is at least `popup_min_risk` (50). With the checked-in policy, real host actions stay off because `dry_run` is true, `automatic_enforcement` is false, and `authorization_required` is true.

Authenticated response actions require an `RDP_RESPONSE_TOKEN` set in the API process environment; there is no default token. Keep it server-side and out of source control. Operators enter it in the Response & Prevention page, where it is held in application memory only. Authentication does not override the configured dry-run or enforcement policy.

To open the UI after the API is up:

```powershell
cd frontend
npm install
npm run dev
```

Optional environment overrides (see `.env.example`):

- `RDP_OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`)
- `RDP_OLLAMA_MODEL` (default `llama3.2`)
- `RDP_OLLAMA_TIMEOUT_SECONDS` (default `180`)
- `RDP_OLLAMA_TEMPERATURE` (default `0.4`)
- `RDP_OLLAMA_NUM_CTX` (default `3072`)
- `RDP_OLLAMA_NUM_PREDICT` (default `280`)

Frontend, from `frontend/`:

```bash
npm install
npm run dev
```

Open `http://127.0.0.1:5173/negotiation`. Choose the demo scenario or a stored incident/risk event, start a negotiation, and reply in ordinary language. The first model reply can take one to three minutes on this machine because Llama is running on CPU. Analyze an attacker statement, then end the session for the report.

## Configure the watched directory

Edit `config/monitoring.yaml`:

```yaml
monitoring:
  filesystem:
    enabled: true
    recursive: true
    watch_paths:
      - data/watch
    entropy_chunk_size: 65536
```

Or override a single path with `RDP_FS_WATCH_PATH` (see `.env.example`). Do not point this at `/` or production data you cannot afford to observe; the process is read-only but will stat and read file bytes to compute entropy.

The default path `data/watch` is a repository-local development directory.

## Run the filesystem monitor

Requires Redis, `RDP_ENVELOPE_HMAC_SECRET`, and `monitoring.filesystem.enabled: true`.

```bash
set -a && source .env && set +a
.venv/bin/python -m engine.monitoring.fs
```

The observer publishes signed `FileEvent` envelopes to the `file.events` Redis stream. High entropy is reported as a number on a 0–8 scale; it is **not** a ransomware verdict.

## Run the host process sampler

Requires Redis, `RDP_ENVELOPE_HMAC_SECRET`, and `monitoring.host.enabled: true` in `config/monitoring.yaml`.

```bash
set -a && source .env && set +a
.venv/bin/python -m engine.monitoring.host
```

The sampler reads live processes with psutil and publishes signed `HostEvent` envelopes to `host.events`. It never sends signals, suspends, or kills processes. Fields the OS withholds (for example executable path on AccessDenied) are omitted, not invented. Linux has no process GUID, so `process_guid` is left unset.

Auth and persistence modules in this slice are read-only contracts: login sessions may be listed via `psutil.users()` when that API works; startup-item enumeration is explicitly unavailable rather than faked.

## Run the network sampler

Requires Redis, `RDP_ENVELOPE_HMAC_SECRET`, and `monitoring.network.enabled: true` in `config/monitoring.yaml`. The monitor stays disabled by default.

```bash
set -a && source .env && set +a
.venv/bin/python -m engine.monitoring.net
```

The sampler reads current inet sockets with `psutil.net_connections(kind="inet")` and publishes signed `NetworkEvent` envelopes to `net.events`. It never sends packets, scans ports, opens outbound connections, or changes firewall rules. Missing remote endpoints (for example LISTEN sockets), PIDs, and byte counters are omitted rather than invented. Direction is left unset because psutil does not report inbound vs outbound. The socket sampler does not perform DNS lookups; optional packet capture can decode DNS query headers from observed packets.

### Optional packet capture

The Network Monitoring page also exposes an explicitly started packet-capture component. The checked-in configurations permit operator-started capture (`monitoring.network.packet_capture_enabled: true`); capture does not start automatically. If `RDP_CONFIG_DIR` points to a different configuration directory, enable the same setting in that directory's `monitoring.yaml`. On Windows, packet capture needs Scapy, the Npcap driver, and an API process started with suitable capture permissions. The app does not elevate itself. Install Npcap from its official installer with the driver enabled, then install the optional Python extra:

```powershell
.\.venv311\Scripts\python.exe -m pip install -e ".[packet-capture]"
```

Start the API from an elevated PowerShell session only when you intend to capture; all packet-capture status, metadata, and control endpoints are restricted to loopback API clients. The interface selector labels Npcap devices and preselects the interface used by the active default route when Scapy can identify it. If Scapy, Npcap, an interface, or permission is unavailable, the status reports the cause and the existing psutil socket view remains available. Capture and the bounded local packet view work without an HMAC secret. When an HMAC secret and Redis are configured, metadata can additionally be published as signed events; HMAC verification is unchanged. The capture option does not start automatically.

The capture path parses Ethernet, IPv4/IPv6, TCP/UDP/ICMP, ARP, and unknown Ethernet headers into metadata only, including DNS questions and TLS record-version bytes when their headers are decodable. It never retains packet payloads. Captured metadata is kept in a bounded in-memory view and, when configured, published as signed `PacketEvent` envelopes to the existing `net.events` Redis stream with a 20,000-event approximate stream bound; the detection worker verifies the HMAC and aggregates packet counts and distinct destination ports. Process attribution is best-effort: it requires a unique, recent psutil socket match on protocol and both endpoints; unmatched packets remain unknown and ambiguous matches remain uncertain. Current packet indicators are a configurable packet-rate threshold and TCP destination-port fan-out threshold; they are evidence for review, not proof of malicious activity.

## Run tests

```bash
./scripts/install.sh
.venv/bin/pytest -q
```

Verbose:

```bash
.venv/bin/pytest -vv
```

Tests create harmless files only under pytest `tmp_path` directories, observe the pytest process / a short-lived `sleep` child, and use fakeredis for stream publishing.

## Offline training

Training never starts with the API and never reads Redis, live telemetry, or simulation runs. A labeled CSV must be supplied. Each row needs the numeric `file_*`, `host_*`, and `network_*` columns from `engine.ml.schema.FEATURE_COLUMNS` (`FEATURE_SCHEMA_VERSION` `fv1`) and a `label` of `0` or `1` supplied by the caller. Telemetry is never auto-labeled. Optional metadata columns are `dataset_origin`, `row_id`, and `fixture_note`. Identity fields such as host, PID, and window bounds are not features. If `data/models` has no joblib artifact that loads for this schema, detection stays on the rule scorer and does not invent `p_rf` or `p_xgb`.

The checked-in file `tests/fixtures/ml/TEST_FIXTURE_labeled_window_features.csv` is a **test fixture**, not ransomware telemetry.

```bash
.venv/bin/python -m engine.ml.train \
  --dataset tests/fixtures/ml/TEST_FIXTURE_labeled_window_features.csv \
  --dataset-id test-fixture-labeled-window-features-v1 \
  --origin test_fixture \
  --artifact-dir /tmp/rdp-ml-artifacts
```

Metrics printed by this command are fixture metrics only.

## Detection scoring

Score an explicit FeatureVector JSON file. Live Redis telemetry is not consumed. Recommended actions are advisory strings only.

```bash
.venv/bin/python -m engine.detection --features path/to/TEST_FIXTURE_feature_vector.json
```

`risk` is an uncalibrated 0–100 evidence index, not a ransomware probability. `confidence` is independent of that index.

## Controlled response (Slice 8)

Evaluate a RiskScore JSON fixture. The CLI defaults to dry-run and never starts a background process.

```bash
.venv/bin/python -m engine.response \
  --risk-score tests/fixtures/response/TEST_FIXTURE_risk_score.json \
  --dry-run
```

`--execute` still requires `--authorize` plus `enabled_enforcement_actions` in `config/prevention.yaml`. Host isolation is unavailable and never changes firewall rules. Tests mock process/file execution boundaries.

## Prevention defaults

`config/prevention.yaml` sets `dry_run: true`, `automatic_enforcement: false`, and `authorization_required: true`. High risk does not authorize terminate, quarantine, or isolate.
