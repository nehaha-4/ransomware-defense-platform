"""Run the network connection sampler. Telemetry only; sockets are not modified."""

from __future__ import annotations

import logging
import sys
import time

from engine.bus import RedisStreamBus
from engine.monitoring.net.conn_tracker import NetworkConnectionSampler
from rdp_common.settings import load_config

logger = logging.getLogger(__name__)


def _process_name(pid: int | None) -> str | None:
    """Best-effort process name. A missing or exited PID stays unavailable."""

    if pid is None:
        return None
    try:
        import psutil

        return str(psutil.Process(pid).name())
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    del argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    net_cfg = config.monitoring.network
    if not net_cfg.enabled:
        logger.error(
            "network monitoring is disabled; set monitoring.net.enabled=true "
            "(alias: monitoring.network.enabled) in config/monitoring.yaml"
        )
        return 1
    if not config.hmac_secret:
        logger.error("RDP_ENVELOPE_HMAC_SECRET is required to publish NetworkEvent envelopes")
        return 1

    bus = RedisStreamBus.from_config(config)
    sampler = NetworkConnectionSampler.from_config(config, bus=bus)
    logger.info(
        "sampling inet sockets interval=%ss stream=%s host_id=%s (read-only; no scans or firewall changes)",
        net_cfg.sample_interval_seconds,
        config.streams.net_events,
        sampler.host_id,
    )
    try:
        while True:
            envelopes = sampler.sample_all()
            if config.database_url:
                try:
                    from datetime import timedelta

                    from engine.monitoring.net.history import record_network_envelope
                    from services.api.app.db.session import create_db_engine, session_factory

                    factory = session_factory(create_db_engine(config))
                    interval = timedelta(seconds=config.monitoring.network.sample_interval_seconds)
                    with factory() as session:
                        for envelope in envelopes:
                            try:
                                with session.begin_nested():
                                    record_network_envelope(
                                        session,
                                        envelope,
                                        process_name=_process_name(getattr(envelope.payload, "pid", None)),
                                        min_interval=interval,
                                    )
                            except Exception:
                                logger.exception(
                                    "network observation was not stored for event %s",
                                    envelope.event_id,
                                )
                        session.commit()
                except Exception:
                    logger.exception("network observation history was not stored")
            logger.info("published %s network envelopes", len(envelopes))
            time.sleep(net_cfg.sample_interval_seconds)
    except KeyboardInterrupt:
        logger.info("interrupt received")
    return 0


if __name__ == "__main__":
    sys.exit(main())
