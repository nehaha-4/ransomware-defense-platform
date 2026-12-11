"""Linux-first filesystem watcher (watchdog/inotify).

Observes create, write, rename, and delete events and publishes FileEvent
envelopes. This process does not encrypt, delete, or quarantine files.
"""

from __future__ import annotations

import logging
import socket
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from engine.bus import RedisStreamBus
from engine.monitoring.fs.entropy import DEFAULT_CHUNK_SIZE
from engine.monitoring.fs.file_features import build_file_envelope, observe_path
from rdp_common.enums import FileOperation
from rdp_common.schemas.events import EventEnvelope
from rdp_common.settings import AppConfig

logger = logging.getLogger(__name__)

PublishHook = Callable[[EventEnvelope], None]
ObservedHook = Callable[[EventEnvelope, object], None]

_EVENT_TYPE_TO_OPERATION: dict[str, FileOperation] = {
    "created": FileOperation.CREATE,
    "modified": FileOperation.WRITE,
    "deleted": FileOperation.DELETE,
    "moved": FileOperation.RENAME,
}


class FilesystemWatcher:
    """Watch local directories and emit FileEvent envelopes."""

    def __init__(
        self,
        watch_paths: Sequence[Path | str],
        *,
        host_id: str,
        bus: RedisStreamBus | None = None,
        recursive: bool = True,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        on_envelope: PublishHook | None = None,
        on_observed: ObservedHook | None = None,
        exclude_parts: Sequence[str] | None = None,
        max_exact_bytes: int = 8 * 1024 * 1024,
        segment_bytes: int = 256 * 1024,
        origin: str | None = None,
        simulation_run_id: str | None = None,
    ) -> None:
        paths = [_normalize_watch_path(path) for path in watch_paths]
        if not paths:
            raise ValueError("watch_paths must not be empty")
        for path in paths:
            # Treat any drive root (Windows) or '/' (POSIX) as filesystem root
            if path == Path(path.anchor):
                raise ValueError("refusing to watch filesystem root /")
        self._watch_paths = paths
        self._host_id = host_id
        self._bus = bus
        self._recursive = recursive
        self._chunk_size = chunk_size
        self._on_envelope = on_envelope
        self._on_observed = on_observed
        self._exclude_parts = [item.lower() for item in (exclude_parts or []) if item]
        self._max_exact_bytes = max_exact_bytes
        self._segment_bytes = segment_bytes
        self._origin = origin
        self._simulation_run_id = simulation_run_id
        self._last_sizes: dict[str, int] = {}
        self._recent_signatures: dict[tuple[str, str, int | None, float | None], float] = {}
        self._observer = Observer()
        self._started = False

    @classmethod
    def from_config(
        cls,
        config: AppConfig,
        *,
        bus: RedisStreamBus | None = None,
        on_envelope: PublishHook | None = None,
        on_observed: ObservedHook | None = None,
        base_dir: Path | None = None,
    ) -> FilesystemWatcher:
        fs = config.monitoring.filesystem
        root = base_dir or Path(config.config_dir).resolve().parent
        resolved: list[Path] = []
        for raw in fs.watch_paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = (root / candidate).resolve()
            resolved.append(candidate)
        host_id = config.monitoring.host_id.strip() or socket.gethostname()
        return cls(
            resolved,
            host_id=host_id,
            bus=bus,
            recursive=fs.recursive,
            chunk_size=fs.entropy_chunk_size,
            on_envelope=on_envelope,
            on_observed=on_observed,
            exclude_parts=fs.exclude_path_parts,
            max_exact_bytes=fs.entropy_exact_max_bytes,
            segment_bytes=fs.entropy_sample_segment_bytes,
        )

    @property
    def watch_paths(self) -> list[Path]:
        return list(self._watch_paths)

    @property
    def host_id(self) -> str:
        return self._host_id

    def start(self) -> None:
        if self._started:
            return
        handler = _ForwardingHandler(self)
        for path in self._watch_paths:
            path.mkdir(parents=True, exist_ok=True)
            self._observer.schedule(handler, str(path), recursive=self._recursive)
        self._observer.start()
        self._started = True
        logger.info(
            "filesystem watcher started paths=%s recursive=%s", self._watch_paths, self._recursive
        )

    def stop(self) -> None:
        if not self._started:
            return
        self._observer.stop()
        self._observer.join(timeout=5)
        self._started = False
        logger.info("filesystem watcher stopped")

    def handle_fs_event(
        self,
        operation: FileOperation,
        path: str,
        *,
        previous_path: str | None = None,
    ) -> EventEnvelope | None:
        """Process one already-normalized filesystem event (also used by tests)."""

        bytes_written = None

        if operation is FileOperation.WRITE:
            try:
                current_size = Path(path).stat().st_size
                previous_size = self._last_sizes.get(str(Path(path).resolve()))

                if previous_size is not None:
                    bytes_written = max(0, current_size - previous_size)

                self._last_sizes[str(Path(path).resolve())] = current_size
            except OSError:
                bytes_written = None

        elif operation is FileOperation.CREATE:
            try:
                current_size = Path(path).stat().st_size
                self._last_sizes[str(Path(path).resolve())] = current_size
                bytes_written = current_size
            except OSError:
                bytes_written = None

        elif operation is FileOperation.DELETE:
            self._last_sizes.pop(str(Path(path).resolve()), None)

        elif operation is FileOperation.RENAME:
            if previous_path is not None:
                old_key = str(Path(previous_path).resolve())
                previous_size = self._last_sizes.pop(old_key, None)
            else:
                previous_size = None

            try:
                current_size = Path(path).stat().st_size
                self._last_sizes[str(Path(path).resolve())] = current_size
            except OSError:
                current_size = None

            if current_size is not None and previous_size is not None:
                bytes_written = max(0, current_size - previous_size)

        if _path_excluded(path, self._exclude_parts) or (
            previous_path is not None and _path_excluded(previous_path, self._exclude_parts)
        ):
            logger.info("skipped excluded path=%s", path)
            return None
        observed = observe_path(
            path,
            operation,
            previous_path=previous_path,
            bytes_written=bytes_written,
            chunk_size=self._chunk_size,
            max_exact_bytes=self._max_exact_bytes,
            segment_bytes=self._segment_bytes,
        )
        if self._is_duplicate(path, operation, observed.size_bytes, observed.entropy):
            logger.info("skipped duplicate filesystem event path=%s operation=%s", path, operation.value)
            return None
        envelope = build_file_envelope(
            observed,
            host_id=self._host_id,
            origin=self._origin,
            simulation_run_id=self._simulation_run_id,
        )
        if self._on_observed is not None:
            self._on_observed(envelope, observed)
        if self._on_envelope is not None:
            self._on_envelope(envelope)
        if self._bus is not None:
            self._bus.publish(envelope)
        return envelope

    def _is_duplicate(
        self,
        path: str,
        operation: FileOperation,
        size_bytes: int | None,
        entropy: float | None,
    ) -> bool:
        """Ignore a repeated notification of the same path, operation, size, and entropy.

        Windows directory notifications often deliver the same write more than once.
        A different size or entropy is kept, so a real modification still updates.
        """

        signature = (
            str(path).replace("\\", "/").lower(),
            operation.value,
            size_bytes,
            None if entropy is None else round(float(entropy), 5),
        )
        now = time.monotonic()
        previous = self._recent_signatures.get(signature)
        self._recent_signatures[signature] = now
        if len(self._recent_signatures) > 4000:
            cutoff = now - 5.0
            self._recent_signatures = {
                key: stamp for key, stamp in self._recent_signatures.items() if stamp >= cutoff
            }
        return previous is not None and now - previous < 1.0


class _ForwardingHandler(FileSystemEventHandler):
    def __init__(self, watcher: FilesystemWatcher) -> None:
        super().__init__()
        self._watcher = watcher

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        operation = _EVENT_TYPE_TO_OPERATION.get(event.event_type)
        if operation is None:
            return
        path = event.dest_path if operation is FileOperation.RENAME else event.src_path
        previous = event.src_path if operation is FileOperation.RENAME else None
        try:
            self._watcher.handle_fs_event(operation, path, previous_path=previous)
        except Exception:
            logger.exception(
                "failed to handle filesystem event type=%s path=%s", event.event_type, path
            )


def _path_excluded(path: str, parts: list[str]) -> bool:
    if not parts:
        return False
    normalized = str(path).replace("\\", "/").lower()
    return any(part in normalized for part in parts)


def _normalize_watch_path(path: Path | str) -> Path:
    return Path(path).expanduser().resolve()
