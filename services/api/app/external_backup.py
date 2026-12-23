"""Second copy of the clean backups on a USB drive or in a cloud-synced folder.

The backups in data/backups are on the same disk as the originals, so
ransomware that reaches the whole disk, or a broken disk, takes both. Here an
administrator picks one more place: a USB drive, or a folder that OneDrive,
Google Drive or Dropbox uploads by itself. The platform never signs in to any
cloud service; it only writes files into the folder.

* Everything goes into one sub-folder, ``RDP-Backups``, with the same layout as
  the local store (objects named by SHA-256, plus index.json).
* Only missing objects are copied, each one is hash-checked before and after
  the copy, and nothing outside ``RDP-Backups`` is touched.
* The list on the drive is merged, never replaced, so an empty or reinstalled
  PC cannot wipe it.
* ``rdp-backup-id.json`` marks the drive. If another drive gets the same letter
  the marker is missing and nothing is written.
* While the drive is unplugged the copy waits, and catches up when it is back.
* Recovery uses the external copy by itself when the local one is missing or
  damaged; "Load list from this copy" brings back a lost local store.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from services.api.app.backup import BACKUP, VERSIONS_PER_FILE, BackupManager, _data_dir, _sha256

logger = logging.getLogger("rdp.external_backup")

FOLDER_NAME = "RDP-Backups"
MARKER = "rdp-backup-id.json"
CHECK_SECONDS = 60.0
KEEP_FREE_BYTES = 200 * 1024 * 1024
PAUSE_SECONDS = 0.002
CLOUD_WORDS = {"onedrive": "OneDrive", "google drive": "Google Drive", "my drive": "Google Drive", "googledrive": "Google Drive",
               "dropbox": "Dropbox", "icloud": "iCloud Drive"}


def _inside(path: str, folder: str) -> bool:
    a, b = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(folder))
    return a == b or a.startswith(b.rstrip("\\/") + os.sep)


def cloud_name(path: str) -> str | None:
    lowered = path.lower().replace("\\", "/")
    return next((label for word, label in CLOUD_WORDS.items() if any(part.startswith(word) for part in lowered.split("/"))), None)


def _removable(path: str) -> bool:
    if os.name == "nt":
        try:
            import ctypes

            return ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(path)[0] + "\\") == 2  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            return False
    return path.startswith(("/media/", "/run/media/", "/Volumes/"))


def _same_disk(path: str) -> bool:
    try:
        return os.stat(path).st_dev == os.stat(_data_dir()).st_dev
    except OSError:
        return False


def kind_of(path: str) -> str:
    return cloud_name(path) or ("USB drive" if _removable(path) else "This PC's own disk" if _same_disk(path) else "Another drive")


def suggestions() -> list[dict[str, Any]]:
    """Removable drives and cloud folders that exist on this PC right now."""
    import psutil

    found: list[str] = []
    home = Path.home()
    for raw in (os.environ.get("OneDrive"), os.environ.get("OneDriveConsumer"), os.environ.get("OneDriveCommercial"),
                home / "OneDrive", home / "Google Drive", home / "My Drive", home / "Dropbox"):
        if raw and Path(raw).is_dir():
            found.append(str(Path(raw)))
    try:
        for part in psutil.disk_partitions(all=False):
            if "cdrom" in part.opts or not part.fstype:
                continue
            if _removable(part.mountpoint):
                found.append(part.mountpoint)
            elif os.name == "nt" and Path(part.mountpoint, "My Drive").is_dir():
                found.append(str(Path(part.mountpoint, "My Drive")))
    except OSError:
        pass
    out, seen = [], set()
    for path in found:
        key = os.path.normcase(os.path.abspath(path))
        if key in seen or problem_with(path):
            continue
        seen.add(key)
        out.append({"path": path, "kind": kind_of(path), "free_bytes": _free(path)})
    return out


def _free(path: str | Path) -> int | None:
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


def problem_with(raw: str) -> str | None:
    """Why this folder cannot hold the second copy, or None."""
    from services.api.app.live_monitor import LIVE, SYSTEM_ROOTS

    text = raw.strip().strip('"')
    if not text or not Path(text).is_absolute():
        return "Use a full path such as E:\\ or C:\\Users\\you\\OneDrive."
    if not Path(text).is_dir():
        return f"{text} was not found. Plug the drive in, or check the path."
    norm = str(Path(text).resolve()).replace("\\", "/").rstrip("/").lower()
    if any(norm == root or norm.startswith(root + "/") for root in SYSTEM_ROOTS):
        return "System folders cannot be used."
    if _inside(text, str(_data_dir())):
        return "That is the platform's own data folder. Pick a different drive or a cloud folder."
    for folder in LIVE.monitored_roots():
        if _inside(text, folder):
            return f"{text} is inside {folder}, which live protection watches. Pick the main OneDrive or Google Drive folder, or a USB drive."
    return None


class ExternalBackup:
    def __init__(self, store: BackupManager = BACKUP) -> None:
        self.store = store
        self._lock = threading.RLock()  # settings
        self._work = threading.Lock()  # one copy, check or import at a time
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._synced: tuple[str, int] | None = None
        self.job: dict[str, Any] | None = None
        self.last_error: str | None = None

    # ---------------------------------------------------------------- settings
    def _file(self) -> Path:
        return _data_dir() / "external_backup.json"

    def config(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self._file().read_text(encoding="utf-8"))
            return data if isinstance(data, dict) and data.get("path") and data.get("id") else None
        except (OSError, ValueError):
            return None

    def _save_config(self, config: dict[str, Any]) -> None:
        path = self._file()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(config, indent=1), encoding="utf-8")
        os.replace(tmp, path)

    def choose(self, raw: str) -> dict[str, Any]:
        problem = problem_with(raw)
        if problem:
            raise ValueError(problem)
        base = Path(raw.strip().strip('"'))
        root = base / FOLDER_NAME
        with self._lock:
            try:
                (root / "objects").mkdir(parents=True, exist_ok=True)
                marker = root / MARKER
                try:
                    ident = str(json.loads(marker.read_text(encoding="utf-8"))["id"])  # a copy made earlier: keep using it
                except (OSError, ValueError, KeyError, TypeError):
                    ident = uuid4().hex
                    marker.write_text(json.dumps({"id": ident, "about": "Clean backups made by the Ransomware Defense Platform. Do not rename."}), encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"Cannot write to {base}: {exc.strerror or exc}") from exc
            self._save_config({"path": str(base), "id": ident, "chosen_at": time.time(), "last_copy_at": None, "last_check": None})
            self._synced, self.last_error = None, None
        self._wake.set()
        return self.status()

    def forget(self) -> dict[str, Any]:
        """Stop copying. The files already on the drive stay there."""
        with self._lock:
            self._file().unlink(missing_ok=True)
            self._synced, self.last_error = None, None
        return self.status()

    def _root(self, config: dict[str, Any] | None = None) -> Path | None:
        """The RDP-Backups folder, only when the right drive is connected."""
        config = config or self.config()
        if not config:
            return None
        root = Path(config["path"]) / FOLDER_NAME
        try:
            return root if json.loads((root / MARKER).read_text(encoding="utf-8")).get("id") == config["id"] else None
        except (OSError, ValueError, AttributeError):
            return None

    @staticmethod
    def _object(root: Path, sha: str) -> Path:
        return root / "objects" / sha[:2] / sha

    @staticmethod
    def _index(root: Path) -> dict[str, Any]:
        """The list on the drive. A missing file is an empty list; an unreadable one is an error, so it is never overwritten."""
        path = root / "index.json"
        if not path.exists():
            return {"files": {}}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            data = None
        if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
            raise ValueError(f"The backup list on the external copy ({path}) is damaged, so nothing was changed there.")
        return data

    @staticmethod
    def _merge(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
        files: dict[str, Any] = {}
        for source in (first, second):
            for key, entry in source.items():
                merged = files.setdefault(key, {"path": entry["path"], "versions": []})
                known = {v["sha256"] for v in merged["versions"]}
                merged["versions"] += [dict(v) for v in entry["versions"] if v["sha256"] not in known]
        for entry in files.values():
            entry["versions"].sort(key=lambda v: v["backed_up_at"])
            entry["versions"] = entry["versions"][-VERSIONS_PER_FILE:]
        return files

    def _local_files(self) -> dict[str, Any]:
        with self.store._lock:
            return json.loads(json.dumps(self.store._load()["files"]))

    def _copy(self, source: Path, target: Path, sha: str) -> bool:
        """Copy one object, checking its hash on both sides. False if the source itself is damaged."""
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".part")
        try:
            shutil.copyfile(source, tmp)
            if _sha256(tmp) != sha:
                if _sha256(source) != sha:
                    return False
                raise OSError("a copied file did not match its original; the drive may be faulty")
            os.replace(tmp, target)
            return True
        finally:
            tmp.unlink(missing_ok=True)

    # ---------------------------------------------------------------- jobs
    def _begin(self, name: str, total: int) -> None:
        self.job = {"name": name, "done": 0, "total": total, "bytes": 0, "started_at": time.time()}

    def copy_now(self) -> dict[str, Any]:
        config = self.config()
        if not config:
            raise ValueError("Choose a USB drive or cloud folder first.")
        root = self._root(config)
        if root is None:
            raise ValueError(f"{config['path']} is not connected, or it is a different drive.")
        if not self._work.acquire(blocking=False):
            raise ValueError("A copy or check is already running.")
        try:
            local = self._local_files()
            stamp = self._stamp()
            had_list = (root / "index.json").exists()
            files = self._merge(self._index(root)["files"], local)
            wanted = {v["sha256"]: v["size"] for entry in files.values() for v in entry["versions"]}
            missing = [sha for sha, size in wanted.items() if not self._present(self._object(root, sha), size)]
            missing = [sha for sha in missing if self.store._object(sha).is_file()]
            needed = sum(wanted[sha] for sha in missing)
            free = _free(root)
            if free is not None and needed + KEEP_FREE_BYTES > free:
                raise ValueError(f"Not enough space on {config['path']}: {needed // 2**20} MB needed, {free // 2**20} MB free.")
            self._begin("copy", len(missing))
            damaged = 0
            for sha in missing:
                if self._stop.is_set():
                    raise ValueError("The platform is shutting down; the copy continues next time.")
                if self._copy(self.store._object(sha), self._object(root, sha), sha):
                    self.job["bytes"] += wanted[sha]  # type: ignore[index]
                else:
                    damaged += 1
                self.job["done"] += 1  # type: ignore[index]
                time.sleep(PAUSE_SECONDS)
            tmp = root / "index.json.part"
            tmp.write_text(json.dumps({"files": files, "written_at": time.time()}), encoding="utf-8")
            os.replace(tmp, root / "index.json")
            if had_list:  # without the old list we cannot tell which stored files still matter
                self._tidy(root, set(wanted))
            copied, size = len(missing) - damaged, int(self.job["bytes"])  # type: ignore[index]
            result = {"copied": copied, "bytes": size, "files": len(files), "damaged_locally": damaged}
            with self._lock:
                current = self.config()
                if current and current["id"] == config["id"]:
                    self._save_config({**current, "last_copy_at": time.time(), "last_result": result})
                self._synced, self.last_error = (config["id"], stamp), None
            return result
        except (OSError, KeyError, TypeError) as exc:
            raise ValueError(f"The copy stopped: {exc}") from exc
        finally:
            self.job = None
            self._work.release()

    @staticmethod
    def _present(path: Path, size: int) -> bool:
        try:
            return path.stat().st_size == size
        except OSError:
            return False

    @staticmethod
    def _tidy(root: Path, wanted: set[str]) -> None:
        """Drop versions older than the newest ten per file, which no list mentions any more. Only our own hash-named files."""
        for obj in (root / "objects").glob("*/*"):
            if len(obj.name) == 64 and obj.name not in wanted:
                obj.unlink(missing_ok=True)

    def check(self) -> dict[str, Any]:
        """Read every stored file back and compare its hash."""
        root = self._root()
        if root is None:
            raise ValueError("The external copy is not connected.")
        if not self._work.acquire(blocking=False):
            raise ValueError("A copy or check is already running.")
        try:
            shas = sorted({v["sha256"] for entry in self._index(root)["files"].values() for v in entry["versions"]})
            self._begin("check", len(shas))
            good = damaged = missing = 0
            for sha in shas:
                if self._stop.is_set():
                    raise ValueError("The platform is shutting down.")
                path = self._object(root, sha)
                if not path.is_file():
                    missing += 1
                elif _sha256(path) == sha:
                    good += 1
                else:
                    damaged += 1
                    if self.store._object(sha).is_file():
                        path.unlink(missing_ok=True)  # the next copy writes a good one from this PC
                self.job["done"] += 1  # type: ignore[index]
                time.sleep(PAUSE_SECONDS)
            result = {"at": time.time(), "good": good, "damaged": damaged, "missing": missing}
            with self._lock:
                config = self.config()
                if config:
                    self._save_config({**config, "last_check": result})
                if damaged or missing:
                    self._synced = None
            return result
        except (OSError, KeyError, TypeError) as exc:
            raise ValueError(f"The check stopped: {exc}") from exc
        finally:
            self.job = None
            self._work.release()

    def load_list(self) -> dict[str, Any]:
        """Bring backups that exist only on the external copy back into the local store (new or repaired PC)."""
        root = self._root()
        if root is None:
            raise ValueError("The external copy is not connected.")
        if not self._work.acquire(blocking=False):
            raise ValueError("A copy or check is already running.")
        try:
            external = self._index(root)["files"]
            before = self._local_files()
            wanted = {v["sha256"]: v["size"] for entry in external.values() for v in entry["versions"]}
            missing = [sha for sha, size in wanted.items() if not self._present(self.store._object(sha), size) and self._object(root, sha).is_file()]
            free = _free(self.store.root)
            needed = sum(wanted[sha] for sha in missing)
            if free is not None and needed + KEEP_FREE_BYTES > free:
                raise ValueError(f"Not enough space on this PC: {needed // 2**20} MB needed, {free // 2**20} MB free.")
            self._begin("load", len(missing))
            for sha in missing:
                self._copy(self._object(root, sha), self.store._object(sha), sha)
                self.job["done"] += 1  # type: ignore[index]
            available = {key: {**entry, "versions": [v for v in entry["versions"] if self.store._object(v["sha256"]).is_file()]} for key, entry in external.items()}
            with self.store._lock:
                index = self.store._load()
                index["files"] = self._merge({k: e for k, e in available.items() if e["versions"]}, index["files"])
                index["total_bytes"] = sum(p.stat().st_size for p in (self.store.root / "objects").glob("*/*") if p.suffix != ".part")
                self.store._save()
                added = len(set(index["files"]) - set(before))
            return {"files_added": added, "copied": len(missing)}
        except (OSError, KeyError, TypeError) as exc:
            raise ValueError(f"Loading stopped: {exc}") from exc
        finally:
            self.job = None
            self._work.release()

    def find(self, sha: str) -> Path | None:
        """The external object for recovery, if the drive is connected and the file is intact."""
        root = self._root()
        if root is None:
            return None
        path = self._object(root, sha)
        try:
            return path if path.is_file() and _sha256(path) == sha else None
        except OSError:
            return None

    def has(self, sha: str) -> bool:
        root = self._root()
        return root is not None and self._object(root, sha).is_file()

    # ---------------------------------------------------------------- background copy
    def _stamp(self) -> int:
        try:
            return self.store._index_file().stat().st_mtime_ns
        except OSError:
            return 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            while not self._stop.is_set():
                self._wake.wait(CHECK_SECONDS)
                self._wake.clear()
                if self._stop.is_set():
                    break
                config = self.config()
                if not config or self.store.running_snapshot or self._synced == (config["id"], self._stamp()) or self._root(config) is None:
                    continue
                try:
                    self.copy_now()
                except ValueError as exc:
                    self.last_error = str(exc)
                except Exception as exc:
                    self.last_error = str(exc)
                    logger.exception("external copy failed")

        self._thread = threading.Thread(target=loop, name="rdp-external-backup", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def status(self) -> dict[str, Any]:
        config = self.config()
        with self.store._lock:
            local_bytes = self.store._load().get("total_bytes", 0)
        base = {"configured": config is not None, "local_bytes": local_bytes, "job": dict(self.job) if self.job else None, "error": self.last_error}
        if not config:
            return {**base, "connected": False, "path": None, "kind": None}
        root = self._root(config)
        return {**base, "path": config["path"], "folder": str(Path(config["path"]) / FOLDER_NAME), "connected": root is not None,
                "kind": kind_of(config["path"]) if root else cloud_name(config["path"]) or "Drive", "same_disk": root is not None and _same_disk(str(root)),
                "cloud": cloud_name(config["path"]) is not None, "free_bytes": _free(root) if root else None,
                "last_copy_at": config.get("last_copy_at"), "last_result": config.get("last_result"), "last_check": config.get("last_check"),
                "up_to_date": self._synced == (config["id"], self._stamp())}


EXTERNAL = ExternalBackup()
