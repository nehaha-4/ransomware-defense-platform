"""Backup and one-click recovery for the watched folders.

* Versioned, content-addressed store in data/backups/objects (each distinct file
  content is stored once, named by its SHA-256).
* Snapshots: a full pass over the watched folders, at start-up, every few hours
  and on demand ("Back up now"). Unchanged files are not copied again.
* Continuous protection: live protection backs up every clean file the moment it
  is created or changed, so the last good version exists before ransomware
  touches it.
* Only clean files are backed up (rule and ML risk below 50), so an encrypted
  file never replaces a good copy.
* Recovery maps a ransomware file back to its original (report.pdf.locked ->
  report.pdf), finds the newest clean version and restores it, verifying the hash.
* A second copy on a USB drive or in a cloud folder is optional, see
  external_backup.py. Recovery falls back to it if the local copy is damaged.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_FILES_PER_FOLDER = 3000
# Pause between files during a snapshot so the web server stays responsive.
# The first snapshot waits until the start-up scan has had time to finish.
FIRST_SNAPSHOT_DELAY_SECONDS = 45
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
KEEP_SNAPSHOTS = 20
VERSIONS_PER_FILE = 10
SNAPSHOT_INTERVAL_SECONDS = 6 * 3600
CLEAN_RISK = 50


def _data_dir() -> Path:
    return Path(os.environ.get("RDP_DATA_DIR", Path(__file__).resolve().parents[3] / "data"))


def _norm(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def original_name(name: str) -> str:
    """report.pdf.locked -> report.pdf ; photo.jpg.id-1A2B.[mail].akira -> photo.jpg"""
    from engine.scanner import COMPRESSED_EXTENSIONS, MAGIC, TEXT_EXTENSIONS, _is_ransom_extension

    known = COMPRESSED_EXTENSIONS | TEXT_EXTENSIONS | set(MAGIC) | {".doc", ".xls", ".ppt", ".odp", ".rtf"}
    path = Path(name)
    stripped = name
    while path.suffix and (_is_ransom_extension(path.suffix.lower()) or path.suffix.lower() not in known) and len(path.suffixes) > 1:
        stripped = path.stem
        path = Path(stripped)
    return stripped


class BackupManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._index: dict[str, Any] | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.running_snapshot = False
        self.last_error: str | None = None

    # ------------------------------------------------------------------ storage
    @property
    def root(self) -> Path:
        path = _data_dir() / "backups"
        (path / "objects").mkdir(parents=True, exist_ok=True)
        (path / "snapshots").mkdir(parents=True, exist_ok=True)
        return path

    def _index_file(self) -> Path:
        return self.root / "index.json"

    def _load(self) -> dict[str, Any]:
        if self._index is None:
            try:
                self._index = json.loads(self._index_file().read_text(encoding="utf-8"))
            except (OSError, ValueError):
                self._index = {"files": {}, "total_bytes": 0}
        return self._index

    def _save(self) -> None:
        tmp = self._index_file().with_suffix(".tmp")
        tmp.write_text(json.dumps(self._load()), encoding="utf-8")
        os.replace(tmp, self._index_file())

    def save(self) -> None:
        with self._lock:
            self._save()

    def reset_cache(self) -> None:
        with self._lock:
            self._index = None

    def _object(self, sha: str) -> Path:
        return self.root / "objects" / sha[:2] / sha

    def _available(self, sha: str) -> bool:
        from services.api.app.external_backup import EXTERNAL

        return self._object(sha).is_file() or EXTERNAL.has(sha)

    def _intact_copy(self, sha: str) -> Path | None:
        """The stored content for `sha`, checked: the local copy first, then the external one."""
        from services.api.app.external_backup import EXTERNAL

        local = self._object(sha)
        try:
            if local.is_file() and _sha256(local) == sha:
                return local
        except OSError:
            pass
        return EXTERNAL.find(sha)

    # ------------------------------------------------------------------ backing up
    def backup_file(self, path: Path, *, risk: int | None = None, reason: str = "live", save: bool = True) -> dict[str, Any] | None:
        """Store a clean version of `path` (skips unchanged, risky, huge or vanished files)."""
        try:
            if path.is_symlink() or not path.is_file():
                return None
            stat = path.stat()
        except OSError:
            return None
        if stat.st_size > MAX_FILE_BYTES:
            return None
        if risk is None:
            from engine.scanner import scan_path

            result = scan_path(path)
            risk = result.risk if result else 100
        if risk >= CLEAN_RISK:
            return None
        key = _norm(path)
        with self._lock:
            index = self._load()
            versions = index["files"].setdefault(key, {"path": str(path), "versions": []})["versions"]
            if versions and versions[-1]["size"] == stat.st_size and abs(versions[-1]["mtime"] - stat.st_mtime) < 0.001:
                return versions[-1]
            if index.get("total_bytes", 0) + stat.st_size > MAX_TOTAL_BYTES:
                self.last_error = "Backup storage limit (2 GB) reached; older snapshots must be pruned."
                return None
        try:
            sha = _sha256(path)
            target = self._object(sha)
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                tmp = target.with_suffix(".part")
                shutil.copy2(path, tmp)
                if _sha256(tmp) != sha:  # file changed while copying
                    tmp.unlink(missing_ok=True)
                    return None
                os.replace(tmp, target)
                added = stat.st_size
            else:
                added = 0
        except OSError as exc:
            logger.debug("backup of %s failed: %s", path, exc)
            return None
        version = {"sha256": sha, "size": stat.st_size, "mtime": stat.st_mtime, "backed_up_at": time.time(), "reason": reason}
        with self._lock:
            index = self._load()
            entry = index["files"].setdefault(key, {"path": str(path), "versions": []})
            if entry["versions"] and entry["versions"][-1]["sha256"] == sha:
                entry["versions"][-1].update(mtime=stat.st_mtime)
            else:
                entry["versions"].append(version)
                entry["versions"] = entry["versions"][-VERSIONS_PER_FILE:]
            index["total_bytes"] = index.get("total_bytes", 0) + added
            if save:
                self._save()
        return version

    def _unchanged(self, path: Path) -> dict[str, Any] | None:
        """The stored version of `path` if the file's size and modification time are the same as then."""
        try:
            stat = path.stat()
        except OSError:
            return None
        with self._lock:
            entry = self._load()["files"].get(_norm(path))
        if not entry or not entry["versions"]:
            return None
        last = entry["versions"][-1]
        return last if last["size"] == stat.st_size and abs(last["mtime"] - stat.st_mtime) < 0.001 else None

    def snapshot(self, folders: list[str], *, reason: str = "manual") -> dict[str, Any]:
        from engine.scanner import scan_path
        from services.api.app.canary import CANARY
        from services.api.app.live_monitor import LIVE, is_ignored

        started = time.time()
        self.running_snapshot = True
        files: list[dict[str, Any]] = []
        skipped = 0
        pending = 0
        try:
            for folder in folders:
                count = 0
                for dirpath, dirnames, filenames in os.walk(folder):
                    dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in {"node_modules", "__pycache__", "$RECYCLE.BIN"}]
                    for filename in filenames:
                        if count >= MAX_FILES_PER_FOLDER:
                            break
                        path = Path(dirpath) / filename
                        if is_ignored(path) or CANARY.is_decoy(path):
                            continue
                        count += 1
                        if reason == "scheduled" and self._stop.is_set():  # platform shutting down
                            break
                        unchanged = self._unchanged(path)
                        if unchanged:  # already backed up and not modified since: no need to read it again
                            files.append({"path": str(path), "sha256": unchanged["sha256"], "size": unchanged["size"]})
                            continue
                        try:
                            result = scan_path(path) if path.is_file() and path.stat().st_size <= MAX_FILE_BYTES else None
                        except OSError:
                            result = None
                        if result is None or result.risk >= CLEAN_RISK:
                            skipped += 1
                            continue
                        version = self.backup_file(path, risk=result.risk, reason=reason, save=False)
                        if version:
                            files.append({"path": str(path), "sha256": version["sha256"], "size": version["size"]})
                        pending += 1
                        if pending >= 200:
                            with self._lock:
                                self._save()
                            pending = 0
                        LIVE.step_aside()
        finally:
            with self._lock:
                self._save()
            self.running_snapshot = False
        snap = {"id": time.strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:4], "created_at": started, "finished_at": time.time(),
                "reason": reason, "folders": folders, "file_count": len(files), "bytes": sum(f["size"] for f in files),
                "skipped_risky": skipped, "files": files}
        (self.root / "snapshots" / f"{snap['id']}.json").write_text(json.dumps(snap), encoding="utf-8")
        self._prune()
        return {k: v for k, v in snap.items() if k != "files"}

    def _prune(self) -> None:
        snaps = sorted((self.root / "snapshots").glob("*.json"))
        for old in snaps[:-KEEP_SNAPSHOTS]:
            old.unlink(missing_ok=True)
        with self._lock:
            index = self._load()
            referenced = {v["sha256"] for entry in index["files"].values() for v in entry["versions"]}
            total = 0
            for obj in (self.root / "objects").glob("*/*"):
                if obj.suffix == ".part":
                    continue
                if obj.name not in referenced:
                    obj.unlink(missing_ok=True)
                else:
                    total += obj.stat().st_size
            index["total_bytes"] = total
            self._save()

    # ------------------------------------------------------------------ scheduling
    def start(self, folders_provider) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            self._stop.wait(FIRST_SNAPSHOT_DELAY_SECONDS)
            while not self._stop.is_set():
                try:
                    self.snapshot(folders_provider(), reason="scheduled")
                except Exception as exc:  # keep the scheduler alive
                    self.last_error = str(exc)
                    logger.exception("scheduled backup failed")
                self._stop.wait(SNAPSHOT_INTERVAL_SECONDS)

        self._thread = threading.Thread(target=loop, name="rdp-backup", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------ queries
    def snapshots(self, limit: int = 20) -> list[dict[str, Any]]:
        out = []
        for path in sorted((self.root / "snapshots").glob("*.json"), reverse=True)[:limit]:
            try:
                snap = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            snap.pop("files", None)
            out.append(snap)
        return out

    def status(self) -> dict[str, Any]:
        with self._lock:
            index = self._load()
            files = index["files"]
            versions = sum(len(entry["versions"]) for entry in files.values())
            last_live = max((v["backed_up_at"] for entry in files.values() for v in entry["versions"]), default=None)
            total = index.get("total_bytes", 0)
        snaps = self.snapshots(10)
        return {"files_protected": len(files), "versions": versions, "total_bytes": total, "limit_bytes": MAX_TOTAL_BYTES,
                "last_backup_at": last_live, "last_snapshot": snaps[0] if snaps else None, "snapshots": snaps,
                "running": self.running_snapshot, "scheduler": bool(self._thread and self._thread.is_alive()),
                "interval_hours": SNAPSHOT_INTERVAL_SECONDS / 3600, "error": self.last_error, "location": str(self.root)}

    def files(self, query: str = "", limit: int = 100) -> list[dict[str, Any]]:
        q = query.lower().strip()
        with self._lock:
            entries = list(self._load()["files"].values())
        out = []
        for entry in entries:
            if q and q not in entry["path"].lower():
                continue
            latest = entry["versions"][-1]
            out.append({"path": entry["path"], "name": Path(entry["path"]).name, "versions": len(entry["versions"]),
                        "latest_at": latest["backed_up_at"], "size": latest["size"], "exists": Path(entry["path"]).exists(),
                        "history": [{"sha256": v["sha256"], "size": v["size"], "at": v["backed_up_at"], "reason": v.get("reason")}
                                    for v in reversed(entry["versions"])]})
        out.sort(key=lambda item: item["latest_at"], reverse=True)
        return out[:limit]

    def clean_copy_path(self, path: Path) -> Path | None:
        """The stored content of the newest clean version of this file, if it is on this PC."""
        found = self.find_clean_copy(str(path))
        stored = self._object(found["sha256"]) if found else None
        return stored if stored and stored.is_file() else None

    def find_clean_copy(self, damaged_path: str) -> dict[str, Any] | None:
        """The newest clean version of the file that `damaged_path` was before ransomware touched it."""
        damaged = Path(damaged_path)
        candidates = [damaged.with_name(original_name(damaged.name)), damaged]
        with self._lock:
            files = self._load()["files"]
            for candidate in candidates:
                entry = files.get(_norm(candidate))
                if entry and entry["versions"]:
                    version = entry["versions"][-1]
                    if self._available(version["sha256"]):
                        return {"original_path": entry["path"], **version}
        return None

    # ------------------------------------------------------------------ recovery
    def restore(self, original_path: str, sha256: str | None = None, *, replace_damaged: bool = True) -> dict[str, Any]:
        with self._lock:
            entry = self._load()["files"].get(_norm(original_path))
        if not entry:
            return {"status": "failed", "detail": "No backup exists for this file."}
        version = next((v for v in reversed(entry["versions"]) if not sha256 or v["sha256"] == sha256), None)
        if version is None:
            return {"status": "failed", "detail": "That backup version was not found."}
        source = self._intact_copy(version["sha256"])
        if source is None:
            return {"status": "failed", "detail": "The stored copy is missing or damaged. If you have an external copy, connect it and try again."}
        origin = "backup" if source == self._object(version["sha256"]) else "external copy"
        target = Path(entry["path"])
        if target.exists():
            try:
                if _sha256(target) == version["sha256"]:
                    return {"status": "not_needed", "detail": f"{target.name} is already the clean version.", "path": str(target)}
            except OSError:
                pass
            from engine.scanner import scan_path

            current = scan_path(target)
            damaged = current is not None and current.risk >= CLEAN_RISK
            if not (damaged and replace_damaged):
                target = target.with_name(f"{target.stem} (recovered){target.suffix}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".rdp-restore")
            shutil.copy2(source, tmp)
            os.replace(tmp, target)
            if _sha256(target) != version["sha256"]:
                return {"status": "failed", "detail": "The restored file's hash does not match the backup."}
        except OSError as exc:
            return {"status": "failed", "detail": f"Could not write the file: {exc}"}
        try:
            os.utime(target, (time.time(), version["mtime"]))
        except OSError:
            pass
        return {"status": "succeeded", "path": str(target), "sha256": version["sha256"],
                "detail": f"Restored {target.name} from the {origin} of {time.strftime('%d %b %H:%M', time.localtime(version['backed_up_at']))} (SHA-256 verified)."}

    def recover_for(self, damaged_path: str) -> dict[str, Any]:
        copy = self.find_clean_copy(damaged_path)
        if copy is None:
            return {"status": "not_available", "detail": f"No clean backup of {original_name(Path(damaged_path).name)} exists (it was never seen before the attack)."}
        return self.restore(copy["original_path"], copy["sha256"])


BACKUP = BackupManager()
