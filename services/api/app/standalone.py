"""Standalone (one-click) runtime.

When ``RDP_STANDALONE=1`` (set by ``run.py`` / ``start.bat``) the API runs as
a single self-contained process:

* PostgreSQL is replaced by a local SQLite file (``data/rdp.db``) whose tables
  are created automatically;
* Redis is not needed: telemetry pages are served from live ``psutil``
  snapshots and from the database;
* a background detection worker scans the watch folder every few seconds,
  stores every file observation (File Entropy page), turns new suspicious files
  into persisted ``RiskScore`` rows (Dashboard, Threat Detection, Audit Logs,
  alerts) and opens a dry-run threat-response case for high-risk findings
  (Response & Prevention page).

The full distributed mode (PostgreSQL + Redis + separate sensors and worker)
is unchanged and still documented in docs/operations-guide.md.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

import psutil

logger = logging.getLogger("rdp.standalone")

SCAN_INTERVAL_SECONDS = float(os.environ.get("RDP_SCAN_INTERVAL", "3"))
FINDING_MIN_RISK = 25

SIGNAL_NAMES = {
    "high_entropy": "high_entropy_file_activity",
    "header_scrambled": "scrambled_file_content",
    "partly_scrambled": "scrambled_file_content",
    "overwritten_blocks": "scrambled_file_content",
    "appended_extension": "ransomware_extension_rename",
    "ransom_extension": "ransomware_extension_rename",
    "magic_mismatch": "file_type_mismatch",
    "binary_in_text": "file_type_mismatch",
    "ransom_note_name": "ransom_note_detected",
    "ransom_note_text": "ransom_note_detected",
    "entropy_burst": "mass_encryption_burst",
}


def is_standalone() -> bool:
    return os.environ.get("RDP_STANDALONE", "") == "1"


def host_id() -> str:
    return os.environ.get("RDP_MONITOR_HOST_ID") or socket.gethostname() or "localhost"


def init_database() -> None:
    """Create all tables (SQLite in standalone mode). Safe to call repeatedly."""
    from services.api.app.db import models  # noqa: F401  (register tables)
    from services.api.app.db.base import Base
    from services.api.app.db.session import create_db_engine
    from services.api.app.settings import get_settings

    settings = get_settings()
    if settings.database_url.startswith("sqlite:///"):
        Path(settings.database_url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    engine = create_db_engine(settings)
    Base.metadata.create_all(engine)
    engine.dispose()


# --------------------------------------------------------------------------- live telemetry

class _Snapshot:
    """Serve a recent copy of an expensive system read at once, refreshing it in the background.

    Listing every process or connection takes a second or more on a busy Windows PC. The dashboard asks
    for these every few seconds, so it gets the copy from the last few seconds instead of waiting.
    """

    def __init__(self, produce, ttl: float) -> None:
        self._produce = produce
        self._ttl = ttl
        self._value: list[dict[str, object]] | None = None
        self._at = 0.0
        self._lock = threading.Lock()
        self._refreshing = False

    def _refresh(self) -> None:
        try:
            value = self._produce()
            with self._lock:
                self._value, self._at = value, time.monotonic()
        finally:
            self._refreshing = False

    def get(self) -> list[dict[str, object]]:
        if self._value is None:  # first call: nothing cached yet
            with self._lock:
                if self._value is None:
                    self._value, self._at = self._produce(), time.monotonic()
            return self._value
        if time.monotonic() - self._at > self._ttl and not self._refreshing:
            self._refreshing = True
            threading.Thread(target=self._refresh, name="rdp-snapshot-refresh", daemon=True).start()
        return self._value


def live_host_events(limit: int = 50) -> list[dict[str, object]]:
    """Top processes by memory from psutil (read-only), from a snapshot at most a few seconds old."""
    return _HOST_SNAPSHOT.get()[:limit]


def live_network_events(limit: int = 50) -> list[dict[str, object]]:
    """Current connections (read-only), from a snapshot at most a few seconds old."""
    return _NETWORK_SNAPSHOT.get()[:limit]


def _read_host_events() -> list[dict[str, object]]:
    now = datetime.now(timezone.utc).isoformat()
    rows = []
    for proc in psutil.process_iter(["pid", "name", "ppid", "cpu_percent", "memory_info", "create_time", "exe"]):
        try:
            info = proc.info
            handles = None
            try:
                handles = proc.num_handles() if hasattr(proc, "num_handles") else proc.num_fds()
            except (psutil.Error, OSError):
                handles = None
            memory = info.get("memory_info")
            created = info.get("create_time")
            rows.append({
                "id": f"{info['pid']}-{int(created or 0)}",
                "pid": info["pid"],
                "process_guid": None,
                "name": info.get("name"),
                "image_path": info.get("exe"),
                "parent_pid": info.get("ppid"),
                "parent_guid": None,
                "cpu_percent": info.get("cpu_percent"),
                "memory_bytes": getattr(memory, "rss", None),
                "file_handles": handles,
                "create_time": datetime.fromtimestamp(created, timezone.utc).isoformat() if created else None,
                "timestamp": now,
            })
        except (psutil.Error, OSError):
            continue
    rows.sort(key=lambda row: (row["memory_bytes"] or 0), reverse=True)
    return rows[:200]


def _read_network_events() -> list[dict[str, object]]:
    from engine.monitoring.net.conn_tracker import collect_connections

    snapshot = collect_connections()
    items = []
    for index, conn in enumerate(snapshot.connections):
        if not conn.remote_addr:
            continue
        items.append({
            "id": f"live-{index}",
            "timestamp": conn.observed_at.isoformat(),
            "src_ip": conn.local_addr,
            "dst_ip": conn.remote_addr,
            "port": conn.remote_port,
            "protocol": conn.protocol.upper(),
            "bytes": 0,
            "status": conn.status or "",
            "pid": conn.pid,
        })
    return items[:200]


_HOST_SNAPSHOT = _Snapshot(_read_host_events, ttl=4.0)
_NETWORK_SNAPSHOT = _Snapshot(_read_network_events, ttl=4.0)


def warm_snapshots() -> None:
    """Read processes and connections once in the background at start-up, so the first dashboard load is instant."""
    def run() -> None:
        for snap in (_HOST_SNAPSHOT, _NETWORK_SNAPSHOT):
            try:
                snap.get()
            except Exception:
                logger.exception("could not pre-load a system snapshot")

    threading.Thread(target=run, name="rdp-warm-snapshots", daemon=True).start()


def stored_file_events(limit: int = 50) -> list[dict[str, object]]:
    from sqlalchemy import select

    from services.api.app.db.models import FileEntropyEvent
    from services.api.app.db.session import create_db_engine, session_factory
    from services.api.app.settings import get_settings

    engine = create_db_engine(get_settings())
    try:
        with session_factory(engine)() as session:
            rows = session.scalars(select(FileEntropyEvent).order_by(FileEntropyEvent.observed_at.desc()).limit(limit)).all()
            return [{
                "filename": Path(row.path).name,
                "path": row.path,
                "event": row.operation,
                "entropy": row.entropy_after,
                "size": row.size_after,
                "timestamp": row.observed_at.isoformat() if row.observed_at else "",
                "risk": "high" if (row.entropy_after or 0) >= 7.5 else "low",
                "action": "observed",
            } for row in rows]
    finally:
        engine.dispose()


# --------------------------------------------------------------------------- detection worker

def _not_released(files: list[dict[str, object]]) -> list[dict[str, object]]:
    """Leave out files an administrator already released (same path and content), so a restore is not flagged again."""
    try:
        from services.api.app.protection import PROTECTION

        return [f for f in files if int(f.get("risk") or 0) < FINDING_MIN_RISK or PROTECTION._released_match(f) is None]  # type: ignore[arg-type]
    except Exception:
        logger.exception("released-file check failed")
        return files


class FolderDetectionWorker:
    """Scan the watch folder periodically and persist observations and findings."""

    def __init__(self, interval: float = SCAN_INTERVAL_SECONDS) -> None:
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._known: dict[str, dict[str, object]] = {}
        self._reported: set[str] = set()
        self.last_cycle: float | None = None
        self.last_error: str | None = None
        self.findings = 0
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="rdp-folder-detector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def status(self) -> dict[str, object]:
        from services.api.app.api_scanner import watch_root

        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "watch_folder": str(watch_root()),
            "interval_seconds": self.interval,
            "last_cycle": datetime.fromtimestamp(self.last_cycle, timezone.utc).isoformat() if self.last_cycle else None,
            "files_tracked": len(self._known),
            "findings_recorded": self.findings,
            "last_error": self.last_error,
        }

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.run_once()
                self.last_error = None
            except Exception as exc:  # keep the worker alive; surface the error in status()
                logger.exception("standalone detection cycle failed")
                self.last_error = f"{type(exc).__name__}: {exc}"
            self._stop.wait(self.interval)

    def run_once(self) -> list[UUID]:
        from engine.scanner import scan_folder
        from services.api.app.api_scanner import watch_root
        from services.api.app.db.session import create_db_engine, session_factory
        from services.api.app.settings import get_settings

        root = watch_root()
        root.mkdir(parents=True, exist_ok=True)
        report = scan_folder(root)
        self.last_cycle = time.time()
        files: list[dict[str, object]] = list(report.get("files", []))  # type: ignore[arg-type]
        burst = bool(report.get("summary", {}).get("burst_detected"))  # type: ignore[union-attr]
        return self._process(files, burst, source="watch folder", feed_kind="watch")

    def record_upload(self, result: dict[str, object], uploader: str | None = None) -> UUID | None:
        """Feed a Live Scanner upload into the same pipeline as the watch folder.

        Every upload is stored as a file observation (so it appears on File Entropy);
        a suspicious one also becomes a risk event, an operator alert and, at high
        risk, a dry-run response case, exactly like a file dropped into data/watch.
        """
        item = dict(result)
        item["path"] = f"upload://{uploader or 'anonymous'}/{result.get('name')}"
        item["relative_path"] = f"{result.get('name')} (uploaded by {uploader or 'anonymous'})"
        item["modified_at"] = time.time()
        created = self._process([item], False, source=f"Live Scanner upload by {uploader or 'anonymous'}", feed_kind="upload")
        return created[0] if created else None

    def record_baseline(self, files: list[dict[str, object]]) -> int:
        """Store observations only (no findings): the start-up picture of the watched folders."""
        from services.api.app.db.session import create_db_engine, session_factory
        from services.api.app.settings import get_settings

        engine = create_db_engine(get_settings())
        try:
            with self._lock, session_factory(engine)() as session:
                recorded = self._record_observations(session, files)
                session.commit()
                return len(recorded)
        finally:
            engine.dispose()

    def record_score(self, score, files: list[dict[str, object]]):
        """Persist a ready-made RiskScore (for example from the process command rules)."""
        from engine.detection.persist import persist_risk_score
        from services.api.app.db.session import create_db_engine, session_factory
        from services.api.app.settings import get_settings

        settings = get_settings()
        engine = create_db_engine(settings)
        try:
            make_session = session_factory(engine)
            with self._lock, make_session() as session:
                _row, new = persist_risk_score(session, score)
                session.commit()
                if not new:
                    return None
                self.findings += 1
                self._open_case(settings, make_session, score, files)
                try:
                    from services.api.app.notify import NOTIFIER

                    NOTIFIER.threat(risk=score.risk, title=score.explanation or "Suspicious activity",
                                    details=[d.evidence for d in score.signal_details][:3] + [f"Computer: {score.host_id}"],
                                    action="recorded; review it on the dashboard", link="/detection")
                except Exception:
                    logger.exception("alert notification failed")
                return score.event_id
        finally:
            engine.dispose()

    def _process(self, files: list[dict[str, object]], burst: bool, *, source: str, feed_kind: str | None = None) -> list[UUID]:
        from services.api.app.db.session import create_db_engine, session_factory
        from services.api.app.settings import get_settings

        settings = get_settings()
        engine = create_db_engine(settings)
        created: list[UUID] = []
        try:
            make_session = session_factory(engine)
            with self._lock, make_session() as session:
                new_items = self._record_observations(session, files)
                session.commit()
                scoring = _not_released(files)
                fresh = [f for f in scoring if int(f["risk"]) >= FINDING_MIN_RISK and str(f["id"]) not in self._reported]  # type: ignore[arg-type]
                score = self._finding(scoring, burst, source=source) if scoring else None
                if score is not None:
                    from engine.detection.persist import persist_risk_score

                    _row, new = persist_risk_score(session, score)
                    session.commit()
                    if new:
                        created.append(score.event_id)
                        self.findings += 1
                        logger.warning("finding recorded source=%s risk=%s signals=%s", source, score.risk, score.contributing_signals)
                        self._open_case(settings, make_session, score, files)
        finally:
            engine.dispose()
        event_id = str(created[0]) if created else None
        self._respond(fresh, event_id, source)
        if feed_kind:
            self._feed(new_items, feed_kind, event_id)
        return created

    def _feed(self, items: list[dict[str, object]], kind: str, event_id: str | None) -> None:
        try:
            from services.api.app.live_monitor import LIVE

            for item in items:
                LIVE.note(item, kind=kind, folder=str(item.get("root") or ""),
                          risk_event_id=event_id if int(item.get("risk") or 0) >= FINDING_MIN_RISK else None)  # type: ignore[arg-type]
        except Exception:
            logger.exception("live feed update failed")

    def _respond(self, fresh: list[dict[str, object]], event_id: str | None, source: str) -> None:
        """Hand every newly flagged file to the automatic response engine."""
        if not fresh:
            return
        decisions: list[str] = []
        try:
            from services.api.app.protection import PROTECTION, STATE_WORDS

            for item in fresh:
                entry = PROTECTION.handle_detection(item, event_id, source)
                if entry:
                    decisions.append(f"{entry['name']}: {STATE_WORDS.get(entry['state'], entry['state'])}")
        except Exception:
            logger.exception("automatic response failed")
        top = max(int(item.get("risk") or 0) for item in fresh)  # type: ignore[arg-type]
        try:
            from services.api.app.notify import NOTIFIER

            names = ", ".join(str(item.get("name")) for item in fresh[:5]) + (f" and {len(fresh) - 5} more" if len(fresh) > 5 else "")
            details = [f"Files: {names}", f"Source: {source}", f"Computer: {host_id()}"]
            writer = next((item.get("process") for item in fresh if item.get("process")), None)
            if isinstance(writer, dict):
                details.append(f"Program: {writer.get('name')} (PID {writer.get('pid')})")
            NOTIFIER.threat(risk=top, title="Suspected ransomware activity", details=details,
                            action="; ".join(decisions[:5]) or "recorded for review")
        except Exception:
            logger.exception("alert notification failed")

    def _record_observations(self, session, files: list[dict[str, object]]) -> list[dict[str, object]]:
        from services.api.app.db.models import FileEntropyEvent

        recorded: list[dict[str, object]] = []
        for item in files:
            path = str(item.get("path") or item.get("name"))
            file_id = str(item["id"])
            previous = self._known.get(path)
            if previous is not None and previous["id"] == file_id:
                continue
            event_id = uuid5(NAMESPACE_URL, f"rdp-file:{file_id}")
            if session.query(FileEntropyEvent).filter_by(event_id=event_id).first() is not None:
                self._known[path] = item
                continue
            before = previous.get("entropy") if previous else None
            after = item.get("entropy")
            mtime = item.get("modified_at")
            session.add(FileEntropyEvent(
                event_id=event_id,
                host_id=host_id(),
                path=path,
                previous_path=None,
                operation="write" if previous else "create",
                extension=str(item.get("extension") or "") or None,
                size_before=previous.get("size") if previous else None,  # type: ignore[arg-type]
                size_after=item.get("size"),  # type: ignore[arg-type]
                entropy_before=before,  # type: ignore[arg-type]
                entropy_after=after,  # type: ignore[arg-type]
                entropy_delta=(after - before) if isinstance(after, float) and isinstance(before, float) else None,
                measurement_mode=str(item.get("entropy_mode") or "exact"),
                bytes_measured=int(item.get("size") or 0),
                sensor="standalone-scanner",
                observed_at=datetime.fromtimestamp(float(mtime), timezone.utc) if mtime else datetime.now(timezone.utc),
            ))
            self._known[path] = item
            recorded.append(item)
        return recorded

    def _finding(self, files: list[dict[str, object]], burst: bool, *, source: str = "watch folder"):
        from rdp_common.schemas.risk import ContributingSignal, RiskScore

        fresh = [f for f in files if int(f["risk"]) >= FINDING_MIN_RISK and str(f["id"]) not in self._reported]  # type: ignore[arg-type]
        for item in fresh:
            self._reported.add(str(item["id"]))
        if not fresh:
            return None
        # Group the indicators of all new suspicious files into one explainable score.
        grouped: dict[str, dict[str, object]] = {}
        for item in fresh:
            for indicator in item.get("indicators", []):  # type: ignore[union-attr]
                name = SIGNAL_NAMES.get(indicator["id"])
                if not name:
                    continue
                entry = grouped.setdefault(name, {"points": 0, "files": [], "evidence": indicator["evidence"], "title": indicator["title"]})
                entry["points"] = max(int(entry["points"]), int(indicator["points"]))
                entry["files"].append(item.get("relative_path") or item.get("name"))  # type: ignore[union-attr]
        if not grouped:
            return None
        risk = min(100, max(int(f["risk"]) for f in fresh) + (10 if len(fresh) >= 3 else 0))  # type: ignore[arg-type]
        details = [
            ContributingSignal(
                signal=name,
                source="filesystem",
                evidence=f"{entry['title']}: {len(entry['files'])} file(s), e.g. {entry['files'][0]}. {entry['evidence']}",  # type: ignore[index]
                weight=float(entry["points"]),  # type: ignore[arg-type]
                details={"files": entry["files"][:20], "file_count": len(entry["files"])},  # type: ignore[index]
            )
            for name, entry in sorted(grouped.items(), key=lambda kv: -int(kv[1]["points"]))  # type: ignore[arg-type]
        ]
        confidence = min(0.95, 0.45 + 0.1 * len(details) + (0.15 if burst else 0.0))
        actions = ["Review recently modified files and take a snapshot of the watched directory"]
        if risk >= 50:
            actions.insert(0, "Isolate the affected host and identify the writing process")
        if "ransom_note_detected" in grouped:
            actions.append("Preserve the ransom note as evidence; do not contact the attacker")
        signature = ",".join(sorted(str(f["id"]) for f in fresh))
        writer = next((f.get("process") for f in sorted(fresh, key=lambda f: -int(f["risk"])) if f.get("process")), None)  # type: ignore[arg-type]
        model_info = {"scorer": "standalone-folder-detector", "source": source}
        process_guid = None
        if isinstance(writer, dict) and writer.get("pid"):
            from services.api.app.live_monitor import _writer_info

            model_info.update(_writer_info(writer, "live attribution"))
            process_guid = f"{writer['pid']}:{writer.get('create_time')}"
            actions.insert(0, f"Stop {writer.get('name')} (PID {writer['pid']}): {writer.get('method', 'attributed')} as the writer")
        return RiskScore(
            event_id=uuid5(NAMESPACE_URL, f"rdp-finding:{signature}"),
            host_id=host_id(),
            risk=risk,
            confidence=round(confidence, 2),
            contributing_signals=[d.signal for d in details],
            signal_details=details,
            recommended_actions=actions,
            explanation=(
                f"Standalone detector ({source}): {len(fresh)} new suspicious file(s)"
                + (" during a mass-encryption burst" if burst else "") + "."
            ),
            model_info=model_info,
            process_guid=process_guid,
        )

    def _open_case(self, settings, make_session, score, files: list[dict[str, object]]) -> None:
        if score.risk < settings.response.popup_min_risk:
            return
        try:
            from engine.response.center import open_threat_response
            from engine.response.evidence import FileObservation, ResponseEvidence

            flagged = [f for f in files if str(f["id"]) in self._reported][:25]
            evidence = ResponseEvidence(files=[
                FileObservation(path=str(f.get("path") or f.get("name")), entropy=f.get("entropy"), operation="write",  # type: ignore[arg-type]
                                extension=str(f.get("extension") or "") or None)
                for f in flagged
            ])
            with make_session() as session:
                open_threat_response(score, evidence, config=settings.response, session=session, authorized=False, execute=False)
        except Exception:
            logger.exception("could not open a response case for %s", score.event_id)


WORKER = FolderDetectionWorker()
