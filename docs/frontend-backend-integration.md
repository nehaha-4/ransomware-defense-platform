# Frontend ↔ Backend Integration Plan

Status: integration map; implementation status varies by endpoint.

This document maps frontend features to existing backend sources, describes available data, and proposes safe read-only API endpoints and realtime strategies. All statements are based on repository inspection (engine/, packages/rdp_common/, services/api/app/) as of this commit.

Quick summary

- Existing live endpoint: `GET /health` (services/api/app/main.py)
- Backend components available: filesystem watcher, network sampler, host sampler, entropy measurement, feature assembler, deterministic detection rules, risk scoring pipeline, offline ML training and artifact management, Redis Streams publisher, Postgres persistence for risk events / ml_models / action_audit.
- Runtime ML inference pipeline is _not_ implemented for live scoring in this slice; ML training and artifact saving are offline-only.
- Many telemetry producers are background processes (runners under `engine/monitoring/*/runner.py`) that publish EventEnvelope messages into Redis Streams (configurable stream names).

Methodology

- I inspected implementation modules for monitoring, detection, ML, response, persistence and the service API package. Key files referenced below include code snippets and module locations.

Integration table
| Frontend Feature | Existing Backend Source | Existing Data | Proposed Endpoint | Read-only? | Changes Required |
|---|---:|---|---|---:|---|
| System status / health | `services/api/app/health.py` -> `GET /health` | JSON health payload (app_name, schema_version, prevention_dry_run, config files) | `GET /health` (already exists) | Yes | None |
| Files monitored (recent file events) | Filesystem watcher publishes `EventEnvelope` with `FileEvent` payload on Redis stream `file.events` via `engine.monitoring.fs.watcher` and `engine.bus.RedisStreamBus` | Redis stream entries (signed JSON envelopes). Also `engine.monitoring.fs.observe_path` builds `ObservedFile` and EventEnvelope. | `GET /api/files/events?limit=N` — read last N messages from Redis stream `file.events` and return decoded envelopes (read-only) | Yes (read from Redis) | Add read-only Redis stream reader endpoint in API service; requires access to `AppConfig.redis_url` and `AppConfig.hmac_secret` to verify envelopes. |
| Network activity | `engine.monitoring.net.conn_tracker.NetworkConnectionSampler` publishes `NetworkEvent` envelopes to Redis stream `net.events` (uses psutil for live sockets) | Redis stream entries; `collect_connections()` returns snapshot of system sockets | `GET /api/network/events?limit=N` OR `GET /api/network/snapshot` — either read recent stream events or call `collect_connections()` via a safe adapter (read-only) | Yes (read-only) | Endpoint to read Redis or call `collect_connections()` in API process. Note: calling `collect_connections()` reads OS state (psutil). Use with caution for permission/portability. |
| Entropy monitoring / file entropy | `engine.monitoring.fs.entropy.file_shannon_entropy` and `engine.monitoring.fs.file_features` produce entropy values and FileEvent payloads | entropy float 0–8.0 present in `FileEvent.payload.entropy` | `GET /api/files/events` (includes entropy) or `GET /api/entropy/recent` filtered view | Yes | Same as file events (read stream and return entropy). |
| Threats detected / Risk scoring | `engine.detection.pipeline.evaluate_feature_vector`, `engine.detection.scorer.compute_risk`, `engine.detection.persist.persist_risk_score` | `RiskScore` Pydantic model (rdp_common.schemas.risk) persisted to Postgres `risk_events` via services.api DB models | `GET /api/risk/events?limit=N` — reads recent rows and provides classification, incident status, and ML prediction metadata | Yes (read-only) | Implemented using the existing SQLAlchemy session factory; newest-first reads use the `created_at` index. No scoring logic changes. |
| Recent security events (telemetry) | Redis Streams (file.events, host.events, net.events) | Signed EventEnvelope JSON | `GET /api/events?stream=file.events&limit=50` | Yes | Add API stream reader to decode HMAC and return safe fields. |
| High-risk events / incidents | `services.api.app.db.models.RiskEvent` and `Incident` tables; risk events persisted by detection pipeline when `persist=True` | DB rows with JSON payload (score.model_dump) | `GET /api/incidents`, `GET /api/risk/events` | Yes | DB read endpoints; requires DB connection via `services.api.app.db.session.create_db_engine` and session factory. |
| ML model status | `engine.ml.artifacts` creates joblib artifacts; DB registry table `ml_models` (`services.api.app.db.models.MlModel`) | Artifact metadata rows (artifact_path, checksum, metrics, is_active) | `GET /api/models` (read `ml_models` table) | Yes | DB-read endpoint. If desired, also expose artifact metadata by reading `.meta.json` files (read-only). |
| File monitoring table (file events) | same as Files monitored | FileEvent envelopes with path, operation, entropy, bytes | `GET /api/files/events` | Yes | API stream reader mapped to UI schema. |
| Network monitoring table | same as Network activity | NetworkEvent envelopes | `GET /api/network/events` or snapshot | Yes | API stream reader or psutil snapshot adapter. |
| Audit logs / action audit | `engine.response.audit.persist_decision` persists to `ActionAudit` table (`services.api.app.db.models.ActionAudit`) | DB rows: command_id, host_id, action, dry_run, success, detail, issued_by, created_at | `GET /api/audit` | Yes | DB-read endpoint. |
| Response & prevention status | `rdp_common.settings.ResponseConfig` in loaded config + `ActionAudit` table | `prevention_dry_run` in `GET /health`; action history in DB | `GET /health` (dry-run) and `GET /api/audit` for action history | Yes | None for existing fields; API endpoint to present action history. |
| Negotiation Simulator / LLM | `services/api/app/negotiation/` with local Ollama chat. The model reasons about the conversation and proposes state changes. The API validates bounds and safety. | `NegotiationSession` plus existing `Incident` / `RiskEvent` rows for context | `POST /api/negotiation/sessions`, `POST /api/negotiation/sessions/{id}/messages`, `POST /api/negotiation/analyze`, `POST /api/negotiation/sessions/{id}/end`, `GET /api/negotiation/sessions/{id}`, `GET /api/negotiation/scenarios`, `GET /api/negotiation/ollama` | Yes, dialogue only | Implemented on the existing FastAPI app. Model name comes from `negotiation.model` / `RDP_OLLAMA_MODEL`. |

## Subsystem details (per-component)

### 1) File monitoring

- Location: `engine/monitoring/fs/` (watcher.py, file_features.py, entropy.py, runner.py)
- Key classes/functions: `FilesystemWatcher`, `observe_path()`, `build_file_envelope()`, `file_shannon_entropy()`
- Inputs: OS filesystem events (watchdog), paths to watch from config
- Outputs: `EventEnvelope` with `FileEvent` payload; published to Redis stream via `RedisStreamBus.publish()`
- Sync vs background: Background service (runner) is available (`fs/runner.py`) which starts `FilesystemWatcher` that runs a blocking observer thread; it publishes into Redis incrementally.
- Running by default? Disabled by config unless `monitoring.filesystem.enabled=true` and watch paths set. When enabled, runner publishes to Redis and runs until stopped.
- Safe to expose? Yes — exposing metadata and event envelopes with HMAC verification is safe for read-only dashboards. Avoid exposing raw filesystem content or arbitrary file paths (sanitize UI). Consider filtering sensitive paths.
- Proposed endpoint(s): `GET /api/files/events?limit=N&stream_id_before=...` (read from Redis stream). Alternatively, optionally persist recent events to Postgres for audit/history.
- Frontend consumers: File Monitoring page, Dashboard (counts), Threat Detection (source paths / entropy)

### 2) Network monitoring

- Location: `engine/monitoring/net/` (`conn_tracker.py`, `runner.py`, `flow_features.py`)
- Key functions: `collect_connections()`, `NetworkConnectionSampler.sample_all()`
- Inputs: system socket table via `psutil.net_connections` (read-only)
- Outputs: `ConnectionSnapshot` or `EventEnvelope` wrappers for `NetworkEvent` payloads
- Sync vs background: Runner is designed to run continuously (sampler.sample_all publishes to Redis stream). `collect_connections()` is synchronous and returns a snapshot; `sample_all()` wraps and publishes.
- Running by default? Disabled by config (`monitoring.network.enabled`) otherwise runner must be started.
- Safe to expose? Yes — exposing summarized connection information is acceptable for monitoring; avoid exposing private data unnecessarily.
- Proposed endpoint(s): `GET /api/network/snapshot` (call `collect_connections()`), or `GET /api/network/events` (read Redis stream). Warning: calling `collect_connections()` requires psutil permissions and may behave differently across OS.
- Frontend consumers: Network Monitoring page, Dashboard (counts)

### 3) Entropy calculation

- Location: `engine/monitoring/fs/entropy.py` and integration in `file_features.py`
- Key functions: `shannon_entropy(data)`, `file_shannon_entropy(path)` — returns `EntropyResult` dataclass with fields `entropy`, `byte_count`, `readable`, `error`.
- Inputs: file bytes / path
- Outputs: entropy numeric 0..8 or None, plus readable flag and error
- Sync vs background: synchronous function invoked by watcher when reading files; results appear embedded in `FileEvent` payloads published to streams.
- Safe to expose? Yes — expose numeric entropy only; do not expose file contents.
- Proposed endpoint(s): entropy included in `GET /api/files/events` responses; optionally `GET /api/entropy/recent`.
- Frontend consumers: Dashboard entropy summary, File Monitoring, Threat Detection

### 4) Threat/detection logic

- Location: `engine/detection/` (`pipeline.py`, `rules.py`, `scorer.py`, `correlator.py`, `entropy_gate.py`)
- Key functions: `evaluate_feature_vector(vector, ml=None, publish=False, persist=False)` → returns `RiskScore` (rdp_common.schemas.risk)
- Inputs: `FeatureVector` (from assembled telemetry) and optional `MlEvidence` (p_rf, p_xgb)
- Outputs: `RiskScore` Pydantic model; can be persisted to DB or published to Redis risk stream when `persist=True` or `publish=True`.
- Sync vs background: `evaluate_feature_vector` is synchronous (called per-vector); live detection is not wired to an always-on consumer in this slice (no central detector consuming streams). There is a CLI to score a single FeatureVector file.
- Running by default? Not continuously — no active detector consumer found in this slice. Detection pipeline code exists and can be invoked by services that assemble windows (not currently running continuously here).
- Safe to expose? Yes as read-only persisted risk rows and recommended actions; do not expose unverifiable internal ML provenance without context.
- Proposed endpoint(s): `GET /api/risk/events` (read persisted `risk_events` table); `GET /api/detections` could return last N risk events with structured `RiskScore` payloads.
- Frontend consumers: Threat Detection, Risk Analysis, Dashboard, Response & Prevention

### 5) Random Forest & XGBoost models

- Location: `engine/ml/train/random_forest.py`, `engine/ml/train/xgboost.py`, `engine/ml/artifacts.py`, `engine/ml/train/pipeline.py`
- Key points: Training pipelines, artifact saving and metadata exist. Offline training CLI and unit tests create artifacts and record them into DB (`ml_models` table) via `engine.ml.train.persist.record_training_artifact`.
- Runtime inference: No inference service found that automatically loads artifacts and scores live telemetry. Detection pipeline accepts `MlEvidence` from a caller; no caller performing prediction is present in this slice.
- Safe to expose? Model registry (artifact metadata) is safe to expose read-only. Do NOT expose model internals or attempt to load artifacts for inference without validation.
- Proposed endpoint(s): `GET /api/models` to list `ml_models` DB rows and artifact metadata. Later an inference adapter endpoint could be added to accept a FeatureVector and return `MlEvidence` but that requires careful design and resource controls.
- Frontend consumers: ML Models page, Risk Analysis (when live ML evidence is available)

### 6) LSTM / anomaly detection

- Location: none found. Search of `engine/ml` and training pipelines shows only Random Forest and XGBoost offline trainers.
- Conclusion: LSTM/anomaly detection not present in repository.

### 7) Risk scoring

- Location: `engine/detection/scorer.py`, `engine/detection/pipeline.py`.
- Capabilities: Implements scoring algorithm `risk-v1` and confidence calculation. Produces `RiskScore` objects with contributing signals, recommended actions, and explanation.
- Persistence: `engine/detection/persist.persist_risk_score` writes to Postgres `risk_events` table via `services.api.app.db.models.RiskEvent`.
- Safe to expose? Yes — persisted risk events are appropriate for read-only dashboard endpoints.

### 8) Prevention & response logic

- Location: `engine/response/` (types, audit.py, executor.py, pipeline.py, safeguards.py)
- Capabilities: Advisory action classification (`recommended_actions`), executor abstractions for quarantining files / terminating processes, action audit persistence (`persist_decision`) to Postgres `action_audit` table. Live enforcement is explicitly disabled by default (dry-run) and executors may be stubs/test doubles. Routines refuse destructive actions by default or require authorization.
- Safe to expose? Yes — action audit and prevention status (dry-run flag) are safe for dashboard display. Do NOT implement any UI control that issues destructive actions until enforcement APIs and authorization are explicitly implemented.
- Proposed endpoint(s): `GET /api/prevention/status` (use `AppConfig.response` and `GET /health`), `GET /api/audit` (action history). Write endpoints to trigger actions should be designed carefully and require auth/consent; defer to later phase.

### 9) Audit / logging implementation

- Location: `engine/response/audit.py` and DB model `services.api.app.db.models.ActionAudit`.
- Outputs: `ActionAudit` DB rows via `persist_decision`.
- Frontend consumers: Audit Logs, Response & Prevention action history.

### 10) Negotiation simulator / LLM integration

- Location: `services/api/app/negotiation/` and `frontend/src/pages/NegotiationSimulator.tsx`.
- The defender talks to a local Ollama model over a multi-turn chat. The model interprets the defender's message, chooses the fictional attacker's reaction, and may propose changes to demand, deadline, proof, and escalation.
- The API checks those proposals against exercise bounds, drops operational lines, and stores the session. It does not pick the reply from a phrase list.
- Incident context is read from existing `incidents` and `risk_events` rows. With no selection, the demo scenario is used.
- The model is configured by `negotiation` in `config/default.yaml` and `RDP_OLLAMA_*` environment variables. External LLM APIs are not used.

### 11) Configuration and settings

- Location: `packages/rdp_common/settings.py` and `services/api/app/settings.py` (thin cache). `load_config()` reads YAML files from `config/` and `get_settings()` is cached.
- Frontend usage: `GET /health` returns many fields from `AppConfig`. Additional endpoints can expose configuration-derived status read-only.

### 12) Data models / schemas

- Pydantic schemas in `packages/rdp_common/schemas/` define `EventEnvelope`, `FileEvent`, `NetworkEvent`, `RiskScore`, etc. Database ORM models in `services/api/app/db/models.py` map `RiskEvent`, `ActionAudit`, `MlModel`, `Incident`.
- Use these schemas as contract for API outputs.

### 13) Tests

- Unit tests under `tests/unit/` cover feature assembly, entropy, ML training, DB models, and more (e.g., `test_ml_offline_training.py`, `test_models.py`, `test_detection_scoring.py`). These are valuable for verifying that new API adapters do not break core logic.

### 14) Entry points / background workers

- Runners available (CLI scripts):
  - `engine/monitoring/fs/runner.py` — filesystem watcher publishing file.events
  - `engine/monitoring/net/runner.py` — network sampler publishing net.events
  - `engine/monitoring/host/runner.py` — host sampler publishing host.events
  - `engine/ml/train/__main__.py` — offline training CLI
  - `engine/detection/__main__.py` — score a FeatureVector JSON fixture
  - `engine/response/__main__.py` (exists)
- These are background processes: they publish telemetry to Redis streams, and detection training writes artifacts and DB rows offline.

## Real-time update considerations

- Short-term recommendation: polling REST endpoints (e.g., `GET /api/files/events?limit=50`) on an interval (1–5s) for the dashboard. This is simplest to implement and compatible with the current architecture.
- Medium-term recommendation: Server-Sent Events (SSE) endpoints that read Redis streams (XREAD / XREADGROUP) and push new envelopes to connected clients. SSE endpoints can be implemented in the API service as read-only consumers that forward verified envelope payloads. SSE is simpler than WebSocket for server->client streams.
- Long-term recommendation: WebSocket or a push gateway for multi-client, low-latency streaming (requires more complexity and stateful consumers with Redis consumer groups).

## Security & safety notes

- Always verify HMAC on Redis stream envelopes before trusting payloads (`engine.bus.EnvelopeCodec` and `verify_envelope` available).
- Avoid returning raw file contents or paths that may leak secrets; sanitize or redact sensitive paths.
- Expose only read-only endpoints in the first integration phase. Do not enable any endpoint that triggers enforcement actions until authorization/guardrails are designed.

## Proposed minimal API surface (read-only) to implement in next phase

- `GET /api/health` (exists)
- `GET /api/files/events?limit=N` — read last N entries from Redis `file.events` (verify HMAC). Frontend: File Monitoring, Dashboard.
- `GET /api/network/events?limit=N` or `GET /api/network/snapshot` — stream read or psutil snapshot. Frontend: Network Monitoring.
- `GET /api/risk/events?limit=N` — read latest persisted `risk_events` rows from Postgres. Frontend: Threat Detection, Risk Analysis.
- `GET /api/models` — read `ml_models` DB registry. Frontend: ML Models.
- `GET /api/audit?limit=N` — read `action_audit` table. Frontend: Audit Logs, Response

## Files likely to be modified in the next phase (adapter + routers)

- Add new API router files under `services/api/app/` (no modifications to core engine code):
  - `services/api/app/api_files.py` — Redis read adapter for file events
  - `services/api/app/api_network.py` — network snapshot / stream reader
  - `services/api/app/api_risk.py` — DB read for `risk_events`
  - `services/api/app/api_models.py` — DB read for `ml_models`
  - `services/api/app/api_audit.py` — DB read for `action_audit`
  - `services/api/app/api_ws_or_sse.py` (optional) — SSE adapter reading Redis streams
- Hook routers into `services/api/app/main.py` via `app.include_router(...)` (no change to existing `/health` route).

## Recommendation: phased approach

1. Implement read-only DB-backed endpoints first (`/api/risk/events`, `/api/models`, `/api/audit`) — these do not depend on Redis or running background processes and are simple to secure.
2. Add Redis stream-read endpoints for file/network events (`/api/files/events`) that XREVRANGE or read last N messages and verify HMAC before returning.
3. Add a polling client in the frontend for initial demo. Later add SSE endpoints for live streams.
4. Only after read-only surfaces are stable, consider adding authenticated write endpoints (e.g., to trigger recorded simulation actions) with strict authorization and audit.

## References (key files inspected)

- Monitoring: `engine/monitoring/fs/watcher.py`, `engine/monitoring/fs/file_features.py`, `engine/monitoring/fs/entropy.py`, `engine/monitoring/net/conn_tracker.py`, `engine/monitoring/*/runner.py`
- Detection: `engine/detection/pipeline.py`, `engine/detection/scorer.py`, `engine/detection/rules.py`, `engine/detection/correlator.py`, `engine/detection/entropy_gate.py`
- Features assembly: `engine/features/assembler.py`
- ML training/artifacts: `engine/ml/train/*.py`, `engine/ml/artifacts.py`
- Response/audit: `engine/response/audit.py`, `engine/response/executor.py`, `engine/response/actions.py`
- Bus & streams: `engine/bus.py`
- DB models and sessions: `services/api/app/db/models.py`, `services/api/app/db/session.py`
- Config & schemas: `packages/rdp_common/settings.py`, `packages/rdp_common/schemas/events.py`, `packages/rdp_common/schemas/risk.py`

## Next steps (after your approval)

1. Implement read-only DB endpoints: risk/events, ml/models, audit. Unit-test them.
2. Implement Redis stream-read endpoints for file/network events (with HMAC verification). Add pagination/limit.
3. Add SSE endpoint for `risk.events` or `file.events` if realtime demo required.
4. Wire frontend API client to new endpoints and replace demo data step-by-step.

End of inspection report.
