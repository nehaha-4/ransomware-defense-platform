"""YAML configuration loader for the `config/` directory."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

from rdp_common.enums import SCHEMA_VERSION

CONFIG_FILENAMES = (
    "default.yaml",
    "detection.yaml",
    "prevention.yaml",
    "monitoring.yaml",
    "logging.yaml",
)


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def default_config_dir() -> Path:
    env_dir = os.environ.get("RDP_CONFIG_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return Path(__file__).resolve().parents[2] / "config"


def load_yaml_files(config_dir: Path | None = None) -> tuple[dict[str, Any], list[str]]:
    """Load and merge YAML files. Returns (merged_dict, relative paths loaded)."""

    directory = config_dir or default_config_dir()
    if not directory.is_dir():
        raise FileNotFoundError(f"Config directory not found: {directory}")

    merged: dict[str, Any] = {}
    loaded: list[str] = []
    for name in CONFIG_FILENAMES:
        path = directory / name
        if not path.is_file():
            raise FileNotFoundError(f"Required config file missing: {path}")
        with path.open("r", encoding="utf-8") as handle:
            parsed = yaml.safe_load(handle) or {}
        if not isinstance(parsed, dict):
            raise ValueError(f"Config file must be a mapping: {path}")
        merged = _deep_merge(merged, parsed)
        loaded.append(name)
    return merged, loaded


class StreamNames(BaseModel):
    file_events: str = "file.events"
    host_events: str = "host.events"
    net_events: str = "net.events"
    risk_events: str = "risk.events"
    prevention_commands: str = "prevention.commands"
    response_events: str = "response.events"


class ResponseThresholds(BaseModel):
    medium: int = Field(default=25, ge=0, le=100)
    high: int = Field(default=50, ge=0, le=100)
    critical: int = Field(default=75, ge=0, le=100)


class ResponseConfig(BaseModel):
    """Conservative response policy. High risk is never authorization."""

    dry_run: bool = True
    automatic_enforcement: bool = False
    authorization_required: bool = True
    thresholds: ResponseThresholds = Field(default_factory=ResponseThresholds)
    allowed_actions: list[str] = Field(
        default_factory=lambda: [
            "log_only",
            "investigate_process",
            "review_file_activity",
            "collect_additional_evidence",
            "isolate_host",
            "terminate_process",
            "quarantine_file",
        ]
    )
    enabled_enforcement_actions: list[str] = Field(default_factory=list)
    protected_process_names: list[str] = Field(
        default_factory=lambda: ["systemd", "init", "sshd", "kernel", "kthreadd", "launchd"]
    )
    protected_pids: list[int] = Field(default_factory=lambda: [1])
    protected_paths: list[str] = Field(
        default_factory=lambda: [
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/lib",
            "/lib64",
            "/proc",
            "/root",
            "/sbin",
            "/sys",
            "/usr",
            "/var",
        ]
    )
    quarantine_dir: str = "data/quarantine"
    audit_stream: str = "response.events"
    # Popup and automated response use the same thresholds as risk_band().
    # popup_min_risk is an evidence-index cutoff, not a probability.
    popup_min_risk: int = Field(default=50, ge=0, le=100)
    # Real Windows Defender Firewall changes also require dry_run false,
    # authorization, execute, and block_network in enabled_enforcement_actions.
    firewall_real_mode: bool = False
    recovery_dir: str = "data/recovery"
    max_recovery_bytes: int = Field(default=33_554_432, ge=1)
    max_block_targets: int = Field(default=1, ge=1, le=1)


class EntropyDetectionConfig(BaseModel):
    high_threshold: float = Field(default=7.2, ge=0.0, le=8.0)
    min_samples: int = Field(default=3, ge=1)
    require_file_activity: bool = True


class HighEntropyRuleConfig(BaseModel):
    enabled: bool = True
    points: int = Field(default=25, ge=0, le=100)
    severity: str = "medium"


class HighRenameRuleConfig(BaseModel):
    enabled: bool = True
    rename_rate_per_sec: float = Field(default=2.0, ge=0.0)
    rename_count: int = Field(default=8, ge=0)
    points: int = Field(default=16, ge=0, le=100)
    severity: str = "medium"


class HighWriteRuleConfig(BaseModel):
    enabled: bool = True
    write_bytes_per_sec: float = Field(default=1_048_576, ge=0.0)
    points: int = Field(default=14, ge=0, le=100)
    severity: str = "medium"


class UnusualProcessRuleConfig(BaseModel):
    enabled: bool = True
    cpu_max: float = Field(default=80.0, ge=0.0)
    process_creation_count: int = Field(default=10, ge=0)
    unique_pid_count: int = Field(default=8, ge=0)
    file_handles_max: int = Field(default=500, ge=0)
    points: int = Field(default=16, ge=0, le=100)
    severity: str = "medium"


class UnusualNetworkRuleConfig(BaseModel):
    enabled: bool = True
    connection_count: int = Field(default=40, ge=0)
    unique_remote_endpoint_count: int = Field(default=15, ge=0)
    packet_count: int = Field(default=1000, ge=1)
    packet_port_fanout_count: int = Field(default=20, ge=2)
    points: int = Field(default=14, ge=0, le=100)
    severity: str = "medium"


class DetectionRulesConfig(BaseModel):
    high_entropy: HighEntropyRuleConfig = Field(default_factory=HighEntropyRuleConfig)
    high_rename: HighRenameRuleConfig = Field(default_factory=HighRenameRuleConfig)
    high_write: HighWriteRuleConfig = Field(default_factory=HighWriteRuleConfig)
    unusual_process: UnusualProcessRuleConfig = Field(default_factory=UnusualProcessRuleConfig)
    unusual_network: UnusualNetworkRuleConfig = Field(default_factory=UnusualNetworkRuleConfig)


class CorrelationConfig(BaseModel):
    plane_active_min: float = Field(default=0.01, ge=0.0)
    plane_bonuses: dict[int, int] = Field(default_factory=lambda: {1: 0, 2: 12, 3: 22, 4: 30})


class DetectionScoringConfig(BaseModel):
    min_risk: int = Field(default=0, ge=0, le=100)
    max_risk: int = Field(default=100, ge=0, le=100)
    scoring_version: str = "risk-v1"


class ConfidenceConfig(BaseModel):
    per_triggered_rule: float = Field(default=0.12, ge=0.0)
    per_active_plane: float = Field(default=0.18, ge=0.0)
    ml_present_bonus: float = Field(default=0.10, ge=0.0)
    missing_feature_penalty: float = Field(default=0.08, ge=0.0)
    empty_window: float = Field(default=0.0, ge=0.0)
    min_value: float = Field(default=0.0, ge=0.0, le=1.0)
    max_value: float = Field(default=1.0, ge=0.0, le=1.0)


class AdvisoryActionsConfig(BaseModel):
    none: str = "log_only"
    filesystem: str = "review_file_activity"
    host: str = "investigate_process"
    network: str = "review_network_activity"
    multi_plane: str = "consider_host_containment"


class MlPlaneConfig(BaseModel):
    plane_threshold: float = Field(default=0.5, ge=0.0, le=1.0)
    rf_weight: float = Field(default=20.0, ge=0.0)
    xgb_weight: float = Field(default=20.0, ge=0.0)


class DetectionConfig(BaseModel):
    entropy: EntropyDetectionConfig = Field(default_factory=EntropyDetectionConfig)
    rules: DetectionRulesConfig = Field(default_factory=DetectionRulesConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    scoring: DetectionScoringConfig = Field(default_factory=DetectionScoringConfig)
    confidence: ConfidenceConfig = Field(default_factory=ConfidenceConfig)
    advisory_actions: AdvisoryActionsConfig = Field(default_factory=AdvisoryActionsConfig)
    ml_plane: MlPlaneConfig = Field(default_factory=MlPlaneConfig)


class FilesystemMonitorConfig(BaseModel):
    enabled: bool = False
    recursive: bool = True
    watch_paths: list[str] = Field(default_factory=list)
    entropy_chunk_size: int = Field(default=65536, ge=1)
    entropy_exact_max_bytes: int = Field(default=8_388_608, ge=1)
    entropy_sample_segment_bytes: int = Field(default=262_144, ge=1)
    hash_max_bytes: int = Field(default=1_048_576, ge=0)
    exclude_path_parts: list[str] = Field(
        default_factory=lambda: [
            "data/quarantine",
            "data/recovery",
            "/.git/",
            "/node_modules/",
            "__pycache__",
        ]
    )


class HostMonitorConfig(BaseModel):
    enabled: bool = False
    sample_interval_seconds: float = Field(default=10.0, ge=0.1)
    cpu_interval_seconds: float = Field(default=0.0, ge=0.0)


class NetworkMonitorConfig(BaseModel):
    enabled: bool = False
    sample_interval_seconds: float = Field(default=10.0, ge=0.1)
    # Anomaly rules compare counts inside the retained history. They are evidence, not verdicts.
    baseline_min_observations: int = Field(default=20, ge=1)
    repeated_endpoint_count: int = Field(default=5, ge=2)
    burst_connection_count: int = Field(default=40, ge=1)
    common_ports: list[int] = Field(default_factory=lambda: [53, 80, 123, 443, 587, 993])
    packet_capture_enabled: bool = False
    packet_rate_threshold: int = Field(default=1000, ge=1)
    port_sweep_threshold: int = Field(default=20, ge=2)
    packet_window_seconds: int = Field(default=10, ge=1, le=300)


class RandomForestTrainConfig(BaseModel):
    n_estimators: int = Field(default=64, ge=1)
    max_depth: int | None = Field(default=6)
    min_samples_leaf: int = Field(default=1, ge=1)
    class_weight: str | None = "balanced"


class XGBoostTrainConfig(BaseModel):
    n_estimators: int = Field(default=64, ge=1)
    max_depth: int = Field(default=4, ge=1)
    learning_rate: float = Field(default=0.1, gt=0.0)
    subsample: float = Field(default=1.0, gt=0.0, le=1.0)
    colsample_bytree: float = Field(default=1.0, gt=0.0, le=1.0)


class MlTrainingConfig(BaseModel):
    test_size: float = Field(default=0.3, gt=0.0, lt=1.0)
    random_seed: int = 42
    min_rows: int = Field(default=8, ge=2)
    artifact_dir: str = "data/models"
    random_forest: RandomForestTrainConfig = Field(default_factory=RandomForestTrainConfig)
    xgboost: XGBoostTrainConfig = Field(default_factory=XGBoostTrainConfig)


class MlConfig(BaseModel):
    feature_schema_version: str = "fv1"
    training: MlTrainingConfig = Field(default_factory=MlTrainingConfig)


class MonitoringConfig(BaseModel):
    host_id: str = ""
    filesystem: FilesystemMonitorConfig = Field(default_factory=FilesystemMonitorConfig)
    host: HostMonitorConfig = Field(default_factory=HostMonitorConfig)
    network: NetworkMonitorConfig = Field(default_factory=NetworkMonitorConfig)


class NegotiationConfig(BaseModel):
    """Local Ollama settings for the defensive negotiation simulator."""

    ollama_base_url: str = "http://127.0.0.1:11434"
    model: str = "llama3.2"
    timeout_seconds: float = Field(default=180.0, ge=5.0, le=300.0)
    temperature: float = Field(default=0.4, ge=0.0, le=1.0)
    num_ctx: int = Field(default=2048, ge=1024, le=8192)
    num_predict: int = Field(default=224, ge=64, le=1024)
    analysis_num_predict: int = Field(default=256, ge=64, le=1024)
    keep_alive: str = "30m"


class AppConfig(BaseModel):
    """Typed view of merged YAML plus environment overrides."""

    schema_version: str = SCHEMA_VERSION
    app_name: str = "rdp-api"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    database_url: str = "postgresql+psycopg://rdp:rdp@localhost:5432/rdp"
    redis_url: str = "redis://localhost:6379/0"
    streams: StreamNames = Field(default_factory=StreamNames)
    consumer_group: str = "rdp-engine"
    prevention_dry_run: bool = True
    hmac_secret: str = ""
    loaded_files: list[str] = Field(default_factory=list)
    config_dir: str = ""
    monitoring: MonitoringConfig = Field(default_factory=MonitoringConfig)
    ml: MlConfig = Field(default_factory=MlConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    response: ResponseConfig = Field(default_factory=ResponseConfig)
    negotiation: NegotiationConfig = Field(default_factory=NegotiationConfig)

    @field_validator("prevention_dry_run")
    @classmethod
    def _dry_run_default(cls, value: bool) -> bool:
        return bool(value)

    def stream_for_kind(self, kind: str) -> str:
        mapping = {
            "file": self.streams.file_events,
            "host": self.streams.host_events,
            "network": self.streams.net_events,
            "packet": self.streams.net_events,
        }
        try:
            return mapping[kind]
        except KeyError as exc:
            raise KeyError(f"No Redis stream configured for kind {kind!r}") from exc


def load_config(config_dir: Path | None = None) -> AppConfig:
    """Merge YAML files and apply environment variable overrides."""

    raw, loaded = load_yaml_files(config_dir)
    app = raw.get("app") or {}
    api = raw.get("api") or {}
    database = raw.get("database") or {}
    redis_cfg = raw.get("redis") or {}
    streams = redis_cfg.get("streams") or {}
    prevention = raw.get("prevention") or {}
    envelope = raw.get("envelope") or {}
    monitoring_raw = raw.get("monitoring") or {}
    fs_raw = monitoring_raw.get("filesystem") or {}
    host_raw = monitoring_raw.get("host") or {}
    net_raw = monitoring_raw.get("net") or monitoring_raw.get("network") or {}
    detection_raw = raw.get("detection") or {}
    negotiation_raw = raw.get("negotiation") or {}
    ml_raw = detection_raw.get("ml") or raw.get("ml") or {}
    train_raw = ml_raw.get("training") or {}
    rf_raw = train_raw.get("random_forest") or {}
    xgb_raw = train_raw.get("xgboost") or {}

    hmac_env_name = envelope.get("hmac_secret_env") or "RDP_ENVELOPE_HMAC_SECRET"
    hmac_secret = os.environ.get(hmac_env_name, "")
    watch_paths = [str(p) for p in (fs_raw.get("watch_paths") or [])]
    env_watch = os.environ.get("RDP_FS_WATCH_PATH")
    if env_watch:
        watch_paths = [env_watch]

    directory = config_dir or default_config_dir()
    return AppConfig(
        schema_version=str(app.get("schema_version") or SCHEMA_VERSION),
        app_name=str(app.get("name") or "rdp-api"),
        api_host=str(api.get("host") or "0.0.0.0"),
        api_port=int(api.get("port") or 8000),
        database_url=os.environ.get("DATABASE_URL") or str(database.get("url") or ""),
        redis_url=os.environ.get("REDIS_URL") or str(redis_cfg.get("url") or ""),
        streams=StreamNames(
            file_events=str(streams.get("file_events") or "file.events"),
            host_events=str(streams.get("host_events") or "host.events"),
            net_events=str(streams.get("net_events") or "net.events"),
            risk_events=str(streams.get("risk_events") or "risk.events"),
            prevention_commands=str(streams.get("prevention_commands") or "prevention.commands"),
            response_events=str(streams.get("response_events") or "response.events"),
        ),
        consumer_group=str(redis_cfg.get("consumer_group") or "rdp-engine"),
        prevention_dry_run=bool(prevention.get("dry_run", True)),
        hmac_secret=hmac_secret,
        loaded_files=loaded,
        config_dir=str(directory),
        monitoring=MonitoringConfig(
            host_id=os.environ.get("RDP_MONITOR_HOST_ID") or str(monitoring_raw.get("host_id") or ""),
            filesystem=FilesystemMonitorConfig(
                enabled=bool(fs_raw.get("enabled", False)),
                recursive=bool(fs_raw.get("recursive", True)),
                watch_paths=watch_paths,
                entropy_chunk_size=int(fs_raw.get("entropy_chunk_size") or 65536),
                entropy_exact_max_bytes=int(fs_raw.get("entropy_exact_max_bytes") or 8_388_608),
                entropy_sample_segment_bytes=int(fs_raw.get("entropy_sample_segment_bytes") or 262_144),
                hash_max_bytes=int(fs_raw.get("hash_max_bytes") or 1_048_576),
                exclude_path_parts=list(
                    fs_raw.get("exclude_path_parts")
                    or [
                        "data/quarantine",
                        "data/recovery",
                        "/.git/",
                        "/node_modules/",
                        "__pycache__",
                    ]
                ),
            ),
            host=HostMonitorConfig(
                enabled=bool(host_raw.get("enabled", False)),
                sample_interval_seconds=float(host_raw.get("sample_interval_seconds") or 10.0),
                cpu_interval_seconds=float(host_raw.get("cpu_interval_seconds") or 0.0),
            ),
            network=NetworkMonitorConfig(
                enabled=bool(net_raw.get("enabled", False)),
                sample_interval_seconds=float(net_raw.get("sample_interval_seconds") or 10.0),
                baseline_min_observations=int(net_raw.get("baseline_min_observations") or 20),
                repeated_endpoint_count=int(net_raw.get("repeated_endpoint_count") or 5),
                burst_connection_count=int(net_raw.get("burst_connection_count") or 40),
                common_ports=[int(item) for item in (net_raw.get("common_ports") or [53, 80, 123, 443, 587, 993])],
                packet_capture_enabled=bool(net_raw.get("packet_capture_enabled", False)),
                packet_rate_threshold=int(net_raw.get("packet_rate_threshold") or 1000),
                port_sweep_threshold=int(net_raw.get("port_sweep_threshold") or 20),
                packet_window_seconds=int(net_raw.get("packet_window_seconds") or 10),
            ),
        ),
        ml=MlConfig(
            feature_schema_version=str(ml_raw.get("feature_schema_version") or "fv1"),
            training=MlTrainingConfig(
                test_size=float(train_raw.get("test_size") or 0.3),
                random_seed=int(train_raw.get("random_seed") or 42),
                min_rows=int(train_raw.get("min_rows") or 8),
                artifact_dir=str(train_raw.get("artifact_dir") or "data/models"),
                random_forest=RandomForestTrainConfig(
                    n_estimators=int(rf_raw.get("n_estimators") or 64),
                    max_depth=(None if rf_raw.get("max_depth") in (None, "none") else int(rf_raw.get("max_depth") or 6)),
                    min_samples_leaf=int(rf_raw.get("min_samples_leaf") or 1),
                    class_weight=rf_raw.get("class_weight", "balanced"),
                ),
                xgboost=XGBoostTrainConfig(
                    n_estimators=int(xgb_raw.get("n_estimators") or 64),
                    max_depth=int(xgb_raw.get("max_depth") or 4),
                    learning_rate=float(xgb_raw.get("learning_rate") or 0.1),
                    subsample=float(xgb_raw.get("subsample") or 1.0),
                    colsample_bytree=float(xgb_raw.get("colsample_bytree") or 1.0),
                ),
            ),
        ),
        detection=_detection_from_raw(detection_raw, ml_raw),
        response=_response_from_raw(prevention),
        negotiation=NegotiationConfig(
            ollama_base_url=os.environ.get("RDP_OLLAMA_BASE_URL")
            or str(negotiation_raw.get("ollama_base_url") or "http://127.0.0.1:11434"),
            model=os.environ.get("RDP_OLLAMA_MODEL") or str(negotiation_raw.get("model") or "llama3.2"),
            timeout_seconds=float(
                os.environ.get("RDP_OLLAMA_TIMEOUT_SECONDS") or negotiation_raw.get("timeout_seconds") or 180
            ),
            temperature=float(os.environ.get("RDP_OLLAMA_TEMPERATURE") or negotiation_raw.get("temperature") or 0.4),
            num_ctx=int(os.environ.get("RDP_OLLAMA_NUM_CTX") or negotiation_raw.get("num_ctx") or 2048),
            num_predict=int(os.environ.get("RDP_OLLAMA_NUM_PREDICT") or negotiation_raw.get("num_predict") or 224),
            analysis_num_predict=int(
                os.environ.get("RDP_OLLAMA_ANALYSIS_NUM_PREDICT")
                or negotiation_raw.get("analysis_num_predict")
                or 256
            ),
            keep_alive=os.environ.get("RDP_OLLAMA_KEEP_ALIVE")
            or str(negotiation_raw.get("keep_alive") or "30m"),
        ),
    )


def _detection_from_raw(detection_raw: dict[str, Any], ml_raw: dict[str, Any]) -> DetectionConfig:
    correlation_raw = dict(detection_raw.get("correlation") or {})
    bonuses = correlation_raw.get("plane_bonuses")
    if isinstance(bonuses, dict):
        correlation_raw["plane_bonuses"] = {int(key): int(value) for key, value in bonuses.items()}
    return DetectionConfig.model_validate(
        {
            "entropy": detection_raw.get("entropy") or {},
            "rules": detection_raw.get("rules") or {},
            "correlation": correlation_raw,
            "scoring": detection_raw.get("scoring") or {},
            "confidence": detection_raw.get("confidence") or {},
            "advisory_actions": detection_raw.get("advisory_actions") or {},
            "ml_plane": {
                "plane_threshold": ml_raw.get("plane_threshold", 0.5),
                "rf_weight": ml_raw.get("rf_weight", 20.0),
                "xgb_weight": ml_raw.get("xgb_weight", 20.0),
            },
        }
    )


def _response_from_raw(prevention_raw: dict[str, Any]) -> ResponseConfig:
    thresholds = prevention_raw.get("thresholds") or {}
    payload: dict[str, Any] = {
        "dry_run": bool(prevention_raw.get("dry_run", True)),
        "automatic_enforcement": bool(prevention_raw.get("automatic_enforcement", False)),
        "authorization_required": bool(prevention_raw.get("authorization_required", True)),
        "thresholds": {
            "medium": int(thresholds.get("medium", 25)),
            "high": int(thresholds.get("high", 50)),
            "critical": int(thresholds.get("critical", 75)),
        },
        "quarantine_dir": str(prevention_raw.get("quarantine_dir") or "data/quarantine"),
        "audit_stream": str(prevention_raw.get("audit_stream") or "response.events"),
        "popup_min_risk": int(prevention_raw.get("popup_min_risk", 50)),
        "firewall_real_mode": bool(prevention_raw.get("firewall_real_mode", False)),
        "recovery_dir": str(prevention_raw.get("recovery_dir") or "data/recovery"),
        "max_recovery_bytes": int(prevention_raw.get("max_recovery_bytes", 33_554_432)),
        "max_block_targets": int(prevention_raw.get("max_block_targets", 1)),
    }
    if "allowed_actions" in prevention_raw:
        payload["allowed_actions"] = list(prevention_raw.get("allowed_actions") or [])
    if "enabled_enforcement_actions" in prevention_raw:
        payload["enabled_enforcement_actions"] = list(prevention_raw.get("enabled_enforcement_actions") or [])
    if prevention_raw.get("protected_process_names"):
        payload["protected_process_names"] = list(prevention_raw["protected_process_names"])
    if prevention_raw.get("protected_pids"):
        payload["protected_pids"] = [int(item) for item in prevention_raw["protected_pids"]]
    if prevention_raw.get("protected_paths"):
        payload["protected_paths"] = list(prevention_raw["protected_paths"])
    return ResponseConfig.model_validate(payload)
