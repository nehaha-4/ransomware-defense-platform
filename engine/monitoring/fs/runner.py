"""Run the filesystem observer against configured watch paths. Telemetry only."""

from __future__ import annotations

import logging
import sys
import time

from engine.bus import RedisStreamBus
from engine.monitoring.fs.watcher import FilesystemWatcher
from rdp_common.settings import load_config

logger = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    del argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    fs = config.monitoring.filesystem
    if not fs.enabled:
        logger.error(
            "filesystem monitoring is disabled; set monitoring.filesystem.enabled=true "
            "in config/monitoring.yaml"
        )
        return 1
    if not fs.watch_paths:
        logger.error("monitoring.filesystem.watch_paths is empty")
        return 1
    if not config.hmac_secret:
        logger.error("RDP_ENVELOPE_HMAC_SECRET is required to publish FileEvent envelopes")
        return 1

    bus = RedisStreamBus.from_config(config)

    def _persist(envelope, observed) -> None:
        if not config.database_url:
            return
        try:
            from engine.monitoring.fs.history import record_file_observation
            from services.api.app.db.session import create_db_engine, session_factory

            factory = session_factory(create_db_engine(config))
            with factory() as session:
                record_file_observation(
                    session,
                    envelope,
                    observed,
                    hash_max_bytes=config.monitoring.filesystem.hash_max_bytes,
                )
                session.commit()
        except Exception:
            logger.exception("file entropy history was not stored for %s", getattr(observed, "path", ""))

    watcher = FilesystemWatcher.from_config(config, bus=bus, on_observed=_persist)
    watcher.start()
    logger.info(
        "observing paths=%s stream=%s host_id=%s (telemetry only; no prevention)",
        watcher.watch_paths,
        config.streams.file_events,
        watcher.host_id,
    )
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        logger.info("interrupt received")
    finally:
        watcher.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
