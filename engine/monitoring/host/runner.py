"""Run the host process sampler. Telemetry only; processes are not modified."""

from __future__ import annotations

import logging
import sys
import time

from engine.bus import RedisStreamBus
from engine.monitoring.host.processes import HostProcessSampler
from rdp_common.settings import load_config

logger = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    del argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = load_config()
    host_cfg = config.monitoring.host
    if not host_cfg.enabled:
        logger.error(
            "host monitoring is disabled; set monitoring.host.enabled=true in config/monitoring.yaml"
        )
        return 1
    if not config.hmac_secret:
        logger.error("RDP_ENVELOPE_HMAC_SECRET is required to publish HostEvent envelopes")
        return 1

    bus = RedisStreamBus.from_config(config)
    sampler = HostProcessSampler.from_config(config, bus=bus)
    logger.info(
        "sampling processes interval=%ss stream=%s host_id=%s (telemetry only; no process control)",
        host_cfg.sample_interval_seconds,
        config.streams.host_events,
        sampler.host_id,
    )
    try:
        while True:
            envelopes = sampler.sample_all()
            logger.info("published %s host process envelopes", len(envelopes))
            time.sleep(host_cfg.sample_interval_seconds)
    except KeyboardInterrupt:
        logger.info("interrupt received")
    return 0


if __name__ == "__main__":
    sys.exit(main())
