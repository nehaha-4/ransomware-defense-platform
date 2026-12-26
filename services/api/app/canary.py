"""Decoy ("canary") files: tripwires that nobody should ever touch.

An administrator places a few ordinary-looking documents in the watched folders
from the Live Protection page. No person or program has a reason to change them,
so any change, rename or deletion is strong evidence that something is working
through the folder file by file, which is what ransomware does.

* Nothing is placed until an administrator presses the button, an existing file
  is never overwritten, and "Remove" takes the decoys away again.
* The names sort first and last in the folder, because ransomware usually works
  through a folder in name order.
* A decoy trips when its SHA-256 changes, or when it is renamed or deleted.
  Opening or copying it does nothing.
* A trip becomes a critical detection (alert, response case, live feed). A
  changed decoy also goes through the normal automatic response, and the program
  that did it is stopped under the same rule as for every other file: automatic
  mode and high-confidence identification only.
* The folder watcher reports changes at once; a check of every decoy each few
  seconds catches anything the watcher missed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4


logger = logging.getLogger("rdp.canary")

SWEEP_SECONDS = 5.0
# A program that saves a file safely deletes and re-creates it; wait this long before calling a file missing.
MISSING_GRACE_SECONDS = 0.7
SOURCE = "Decoy file"
_FOOTER = "\n\nThis is a decoy file placed by the Ransomware Defense Platform. Changing or deleting it raises an alert.\n"

DECOYS: list[tuple[str, str]] = [
    ("!_Account_Details.txt", "Account details\n===============\n\n" + "".join(f"Account {i}: see the branch office for the current number.\n" for i in range(1, 25))),
    ("0_Salary_List_2026.csv", "employee,department,month,status\n" + "".join(f"Employee {i},Department {i % 5 + 1},2026-{i % 12 + 1:02d},paid\n" for i in range(1, 41))),
    ("zz_Family_Documents_List.txt", "Family documents\n================\n\n" + "".join(f"{i}. Document {i}, kept in folder {i % 6 + 1}\n" for i in range(1, 31))),
]


def _data_dir() -> Path:
    return Path(os.environ.get("RDP_DATA_DIR", Path(__file__).resolve().parents[3] / "data"))


def _key(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _content(text: str) -> bytes:
    return (text + _FOOTER).encode("utf-8")


class CanaryManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, dict[str, Any]] | None = None
        self._events: queue.Queue[tuple[str, str | None]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.last_check: float | None = None

    # ---------------------------------------------------------------- storage
    def _file(self) -> Path:
        return _data_dir() / "canaries.json"

    def _load(self) -> dict[str, dict[str, Any]]:
        if self._items is None:
            try:
                rows = json.loads(self._file().read_text(encoding="utf-8"))
                self._items = {_key(row["path"]): row for row in rows}
            except (OSError, ValueError, KeyError, TypeError):
                self._items = {}
        return self._items

    def _save(self) -> None:
        path = self._file()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(list(self._load().values()), indent=1), encoding="utf-8")
        os.replace(tmp, path)

    def reset_cache(self) -> None:
        with self._lock:
            self._items = None

    def is_decoy(self, path: str | Path) -> bool:
        with self._lock:
            items = self._load()
            return bool(items) and _key(path) in items

    def is_decoy_copy(self, path: str | Path) -> bool:
        """A decoy, or what an attack made of one (name.txt.locked). These are re-armed, not recovered from a backup."""
        from services.api.app.backup import original_name

        path = Path(path)
        return self.is_decoy(path) or self.is_decoy(path.with_name(original_name(path.name)))

    # ---------------------------------------------------------------- admin actions
    def place(self, folders: list[str]) -> dict[str, Any]:
        """Put the decoys in every folder and arm them (also re-arms decoys that were tripped)."""
        placed, skipped = 0, []
        with self._lock:
            items = self._load()
            for folder in folders:
                for name, text in DECOYS:
                    path = Path(folder) / name
                    known = _key(path) in items
                    data = _content(text)
                    try:
                        if path.exists():
                            if path.read_bytes() != data:
                                if not known:  # somebody's own file: leave it alone
                                    skipped.append(f"{path}: a different file with this name already exists.")
                                    continue
                                self._set_aside(path)
                                path.write_bytes(data)
                        else:
                            path.write_bytes(data)
                    except OSError as exc:
                        skipped.append(f"{path}: {exc}")
                        continue
                    items[_key(path)] = {"path": str(path), "folder": str(folder), "name": name, "sha256": hashlib.sha256(data).hexdigest(),
                                         "placed_at": time.time(), "state": "armed", "tripped_at": None, "what": None}
                    placed += 1
            self._save()
        return {"placed": placed, "skipped": skipped, **self.status()}

    def remove(self) -> dict[str, Any]:
        """Delete the unchanged decoys and stop watching them. Changed ones are kept in the platform's data folder."""
        kept = []
        with self._lock:
            items = self._load()
            for key, item in list(items.items()):
                path = Path(item["path"])
                try:
                    if path.is_file():
                        if hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]:
                            path.unlink()
                        else:
                            self._set_aside(path)
                except OSError as exc:
                    kept.append(f"{path}: {exc}")
                    continue
                del items[key]
            self._save()
        return {"skipped": kept, **self.status()}

    @staticmethod
    def _set_aside(path: Path) -> None:
        """A changed decoy may hold evidence, so it is moved, never deleted."""
        import shutil

        target = _data_dir() / "quarantine" / f"decoy-{int(time.time())}-{uuid4().hex[:6]}__{path.name}"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(target))

    def status(self) -> dict[str, Any]:
        with self._lock:
            items = sorted((dict(item) for item in self._load().values()), key=lambda item: item["path"])
        counts = {"armed": 0, "tripped": 0}
        for item in items:
            item.pop("sha256", None)
            item["available"] = Path(item["folder"]).is_dir()
            counts[item["state"]] = counts.get(item["state"], 0) + 1
        return {"items": items, "counts": counts, "per_folder": len(DECOYS), "last_check": self.last_check,
                "running": bool(self._thread and self._thread.is_alive())}

    # ---------------------------------------------------------------- watching
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="rdp-canary", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def notify(self, path: str, moved_to: str | None = None) -> None:
        """Called by the folder watcher for every event; only decoys are queued."""
        if self.is_decoy(path):
            self._events.put((path, moved_to))

    def _loop(self) -> None:
        next_sweep = 0.0
        while not self._stop.is_set():
            moved: dict[str, str] = {}
            touched = False
            try:
                path, target = self._events.get(timeout=0.5)
                for _ in range(200):  # take what is already waiting, so one attack gives one alert
                    touched = True
                    if target:
                        moved[_key(path)] = target
                    path, target = self._events.get(timeout=0.15)
            except queue.Empty:
                pass
            if not touched and time.time() < next_sweep:
                continue
            next_sweep = time.time() + SWEEP_SECONDS
            try:
                self.check(moved)
            except Exception:  # keep watching
                logger.exception("decoy check failed")

    def _problem(self, item: dict[str, Any]) -> str | None:
        """'changed', 'missing', or None when the decoy is intact or cannot be judged right now."""
        path = Path(item["path"])
        try:
            return None if hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"] else "changed"
        except FileNotFoundError:
            return "missing" if Path(item["folder"]).is_dir() else None  # folder gone: unplugged drive, not an attack
        except OSError:
            return None  # locked by another program; the next check decides

    def check(self, moved: dict[str, str] | None = None) -> list[dict[str, Any]]:
        """Compare every armed decoy with what was placed; report all newly tripped ones as one detection."""
        moved = moved or {}
        with self._lock:
            armed = [item for item in self._load().values() if item["state"] == "armed"]
            suspects = [item for item in armed if self._problem(item)]
        self.last_check = time.time()
        if not suspects:
            return []
        time.sleep(MISSING_GRACE_SECONDS)
        tripped = []
        with self._lock:
            items = self._load()
            for item in suspects:
                problem = self._problem(item)
                current = items.get(_key(item["path"]))
                if not problem or current is None or current["state"] != "armed":
                    continue
                target = moved.get(_key(item["path"])) or (self._renamed_copy(item) if problem == "missing" else None)
                current["what"] = ("content changed" if problem == "changed" else f"renamed to {Path(target).name}" if target else "deleted")
                current["state"], current["tripped_at"] = "tripped", time.time()
                tripped.append({**current, "problem": problem})
            if tripped:
                self._save()
        if tripped:
            self._report(tripped)
        return tripped

    @staticmethod
    def _renamed_copy(item: dict[str, Any]) -> str | None:
        """name.txt -> name.txt.locked in the same folder, the usual ransomware renaming."""
        try:
            return next((str(p) for p in Path(item["folder"]).iterdir() if p.name != item["name"] and p.name.startswith(item["name"] + ".")), None)
        except OSError:
            return None

    # ---------------------------------------------------------------- reporting
    def _report(self, tripped: list[dict[str, Any]]) -> None:
        from rdp_common.schemas.risk import ContributingSignal, RiskScore
        from services.api.app import standalone
        from services.api.app.live_monitor import ACTIVITY, LIVE, _writer_info
        from services.api.app.protection import AUTO_STOP_RISK, PAUSED, PROTECTION, stop_process

        writer = LIVE.identify_writer([item["path"] for item in tripped])
        action = None
        if writer and writer.get("confidence") == "strong" and PROTECTION.mode == "automatic":
            action = PAUSED.pause(writer, "It changed a decoy file.")  # before the slower work below: every second counts
        listed = "; ".join(f"{item['name']} ({item['what']})" for item in tripped[:6])
        actions = ["Check the watched folders for other changed files and disconnect the computer from the network if there are any",
                   "If you changed the decoy yourself, press \"Re-arm decoys\" on Live Protection"]
        info = {"scorer": "decoy-files", "source": SOURCE}
        if writer:
            info.update(_writer_info(writer, "live attribution"))
            actions.insert(0, f"Stop {writer['name']} (PID {writer['pid']}): {writer['method']} when the decoy was touched")
        score = RiskScore(
            host_id=standalone.host_id(), risk=100, confidence=0.95,
            process_guid=f"{writer['pid']}:{writer['create_time']}" if writer else None,
            contributing_signals=["decoy_file_touched"],
            signal_details=[ContributingSignal(
                signal="decoy_file_touched", source="filesystem", weight=100.0,
                evidence=f"{len(tripped)} decoy file(s) that nobody should touch were changed: {listed}.",
                details={"files": [item["path"] for item in tripped], "file_count": len(tripped)})],
            recommended_actions=actions,
            explanation=f"Decoy tripwire: {listed}.",
            model_info=info,
        )
        rows = [{
            "id": f"canary:{uuid4()}", "path": item["path"], "name": item["name"], "relative_path": item["name"], "operation": "decoy touched", "process_action": action,
            "risk": 100, "severity": "critical", "verdict": "Decoy file touched", "entropy": None, "process": writer,
            "indicators": [{"id": "decoy_file", "title": f"Decoy file {item['what']}", "evidence": "Nobody should touch this file", "points": 100}],
        } for item in tripped]
        event_id = None
        standalone.WORKER._reported.update(row["id"] for row in rows)  # so the response case lists these files
        try:
            created = standalone.WORKER.record_score(score, files=rows)
            event_id = str(created) if created else None
        except Exception:
            logger.exception("could not record the decoy alert")
        ACTIVITY.add(0, len(rows))
        LIVE.threats += len(rows)
        handled = False
        for item, row in zip(tripped, rows):
            if item["problem"] == "changed":  # still on disk: the normal automatic response takes over
                try:
                    handled = PROTECTION.handle_detection(row, event_id, SOURCE) is not None or handled
                except Exception:
                    logger.exception("automatic response to the decoy failed")
        if writer and PROTECTION.mode == "automatic" and score.risk >= AUTO_STOP_RISK:
            if writer.get("confidence") == "high" and not handled:
                logger.warning("decoy tripwire: %s", stop_process(writer)["detail"])
        for item, row in zip(tripped, rows):
            LIVE._add_feed(row, kind="decoy", folder=item["folder"], risk_event_id=event_id)
        logger.warning("decoy files tripped: %s", listed)


CANARY = CanaryManager()
