"""Create one controlled high-risk RiskScore demonstration fixture."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from engine.bus import RedisStreamBus
from engine.detection.persist import persist_risk_score
from engine.detection.pipeline import evaluate_feature_vector
from engine.features.assembler import (
    FeatureVector,
    FileWindowFeatures,
    HostWindowFeatures,
    NetworkWindowFeatures,
)
from engine.features.windows import WindowName, tumbling_window
from rdp_common.settings import load_config
from services.api.app.db.models import RiskEvent
from services.api.app.db.session import create_db_engine, session_factory

FIXTURE_HOST_ID = "demo-high-risk-fixture-host"
FIXTURE_PROCESS_GUID = "demo-high-risk-fixture-process"


def build_fixture_vector() -> FeatureVector:
    window = tumbling_window(
        datetime.now(timezone.utc),
        WindowName.THIRTY_SECONDS,
    )
    return FeatureVector(
        host_id=FIXTURE_HOST_ID,
        process_guid=FIXTURE_PROCESS_GUID,
        pid=424242,
        grouping_strategy="host_id+process_guid+window",
        window_name=window.name,
        window_start=window.start,
        window_end=window.end,
        window_mode=window.mode,
        event_count=60,
        source_event_ids=(),
        file=FileWindowFeatures(
            event_count=12,
            entropy_mean=7.6,
            entropy_max=7.8,
            entropy_sample_count=12,
            rename_count=12,
            rename_rate_per_sec=2.4,
            write_bytes_total=60 * 1024 * 1024,
            write_bytes_per_sec=2 * 1024 * 1024,
        ),
        host=HostWindowFeatures(
            event_count=12,
            unique_pid_count=8,
            cpu_max=85.0,
            cpu_mean=72.0,
            cpu_sample_count=12,
            memory_max_bytes=512 * 1024 * 1024,
            memory_mean_bytes=256 * 1024 * 1024,
            memory_sample_count=12,
            file_handles_max=600,
            file_handles_mean=420.0,
            file_handles_sample_count=12,
            process_creation_count=10,
            parent_child_pair_count=10,
            parent_child_pairs=tuple((1000 + index, 424242) for index in range(10)),
        ),
        network=NetworkWindowFeatures(
            connection_count=40,
            unique_remote_address_count=20,
            unique_remote_port_count=20,
            unique_remote_endpoint_count=20,
            status_counts={"established": 40},
            protocol_counts={"tcp": 40},
            pid_known_count=40,
            pid_unset_count=0,
            bytes_sent_total=1024 * 1024,
            bytes_recv_total=512 * 1024,
        ),
    )


def main() -> int:
    config = load_config()
    if not config.hmac_secret:
        raise RuntimeError("RDP_ENVELOPE_HMAC_SECRET must be set")

    vector = build_fixture_vector()
    bus = RedisStreamBus.from_config(config)
    engine = create_db_engine(config)
    Session = session_factory(engine)
    with Session() as session:
        score = evaluate_feature_vector(
            vector,
            config=config,
            bus=bus,
            session=session,
            publish=False,
            persist=False,
        )
        score.explanation += " TEST/DEMO FIXTURE ONLY; no host changes were performed."
        score.model_info["fixture"] = "controlled_high_risk_demo"
        _, inserted = persist_risk_score(session, score)
        if inserted:
            bus.publish_risk_score(score)
        session.commit()
        row = session.scalar(select(RiskEvent).where(RiskEvent.id == score.event_id))
        if row is None:
            raise RuntimeError(f"RiskScore was not persisted: {score.event_id}")

    print(json.dumps({
        "event_id": str(score.event_id),
        "risk": score.risk,
        "contributing_signals": score.contributing_signals,
        "signal_details": [item.model_dump(mode="json") for item in score.signal_details],
        "recommended_actions": score.recommended_actions,
        "explanation": score.explanation,
        "persisted": True,
        "inserted": inserted,
        "published_stream": config.streams.risk_events,
        "fixture": score.model_info,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

