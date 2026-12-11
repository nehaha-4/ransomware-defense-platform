"""Build FileEvent / EventEnvelope values from observed filesystem paths.

Process identifiers are omitted unless the caller supplies them. inotify/watchdog
does not report the pid that touched the file, so this module never invents one.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from rdp_common.enums import EventKind, FileOperation
from rdp_common.schemas.events import EventEnvelope, FileEvent
from rdp_common.time import utcnow

from engine.monitoring.fs.entropy import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_EXACT_MAX_BYTES,
    DEFAULT_SAMPLE_SEGMENT_BYTES,
    measure_file_entropy,
)


@dataclass(frozen=True)
class ObservedFile:
    """Facts collected from the local filesystem after a watchdog/inotify event."""

    path: str
    operation: FileOperation
    extension: str | None
    size_bytes: int | None
    bytes_written: int | None
    entropy: float | None
    previous_path: str | None
    readable: bool
    entropy_error: str | None
    pid: int | None
    process_guid: str | None
    measurement_mode: str = "unavailable"
    bytes_measured: int = 0
    sample_layout: str | None = None


def path_extension(path: str | Path) -> str | None:
    suffix = Path(path).suffix
    if not suffix or suffix == ".":
        return None
    return suffix[1:].lower()


def observe_path(
    path: str | Path,
    operation: FileOperation,
    *,
    previous_path: str | None = None,
    bytes_written: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_exact_bytes: int = DEFAULT_EXACT_MAX_BYTES,
    segment_bytes: int = DEFAULT_SAMPLE_SEGMENT_BYTES,
    pid: int | None = None,
    process_guid: str | None = None,
) -> ObservedFile:
    """Stat and (when the file still exists) measure entropy. Does not modify the path."""

    target = Path(path)
    size_bytes: int | None = None
    entropy: float | None = None
    readable = False
    entropy_error: str | None = None

    mode = "unavailable"
    bytes_measured = 0
    sample_layout = None
    if operation is FileOperation.DELETE:
        entropy_error = "file deleted; content not readable"
    else:
        measured = measure_file_entropy(
            target,
            chunk_size=chunk_size,
            max_exact_bytes=max_exact_bytes,
            segment_bytes=segment_bytes,
        )
        size_bytes = measured.file_size
        entropy = measured.entropy
        mode = measured.mode
        bytes_measured = measured.bytes_measured
        sample_layout = measured.sample_layout
        readable = measured.mode in {"exact", "sampled"} and measured.entropy is not None
        entropy_error = measured.error

    return ObservedFile(
        path=str(target),
        operation=operation,
        extension=path_extension(target),
        size_bytes=size_bytes,
        bytes_written=bytes_written,
        entropy=entropy,
        previous_path=previous_path,
        readable=readable,
        entropy_error=entropy_error,
        pid=pid,
        process_guid=process_guid,
        measurement_mode=mode,
        bytes_measured=bytes_measured,
        sample_layout=sample_layout,
    )


def build_file_envelope(
    observed: ObservedFile,
    *,
    host_id: str,
    origin: str | None = None,
    simulation_run_id: str | None = None,
) -> EventEnvelope:
    """Map observed facts onto the shared FileEvent contract."""

    payload = FileEvent(
        path=observed.path,
        operation=observed.operation,
        bytes_written=observed.bytes_written,
        size_bytes=observed.size_bytes,
        entropy=observed.entropy,
        previous_path=observed.previous_path,
        extension=observed.extension,
        pid=observed.pid,
        process_guid=observed.process_guid,
    )
    return EventEnvelope(
        timestamp=utcnow(),
        host_id=host_id,
        process_guid=observed.process_guid,
        kind=EventKind.FILE,
        payload=payload,
        origin=origin,
        simulation_run_id=simulation_run_id,
    )
