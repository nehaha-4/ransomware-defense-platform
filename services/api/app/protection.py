"""Automatic threat response, quarantine vault and the administrator's threat queue.

Every suspicious file found by live protection, the watch folder or an
on-demand scan is handed to ``ProtectionManager.handle_detection``. The
decision engine picks an action and records its reasons:

* risk 75-100 (critical)  -> **quarantine**: the file is moved into the
  quarantine vault (``data/quarantine``) with a SHA-256 manifest, so it can no
  longer be opened from its folder and can be restored byte-for-byte;
* risk 50-74 (high)       -> **hold for review**: the file stays where it is and
  waits in the administrator's queue;
* risk 25-49 (medium)     -> **monitor**: logged, no action;
* compressed/media files whose only finding is "high entropy, normal for this
  type" -> **release** (benign).

If the writing process was caught holding the damaged file and the risk is at
least 90, automatic mode also stops that process (never a protected system
process, never the platform itself). If it was only recognised by its pattern of
writing (live_monitor.py, "strong" confidence) it is paused instead: the attack
halts at once, and if the guess was wrong the administrator presses Resume and the
program carries on where it was.

Protection modes: ``automatic`` (default), ``manual`` (everything 50+ is held
for the administrator) and ``simulate`` (decisions are shown, nothing is
moved or stopped).

Administrators can override any decision from the Live Protection page:
hold, release (restores a quarantined file), quarantine now, or delete the
threat permanently.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import stat
import threading
import time
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

import psutil

logger = logging.getLogger("rdp.protection")

Mode = Literal["automatic", "manual", "simulate"]
MODES = ("automatic", "manual", "simulate")
OWN_CODE_FOLDERS = ("engine", "services", "packages", "frontend", "config", "scripts", "alembic", "tests")
OWN_CODE_SUFFIXES = {".py", ".js", ".mjs", ".ts", ".tsx", ".css", ".html", ".json", ".gz", ".yaml", ".ps1", ".sh"}
STATE_WORDS = {"quarantined": "quarantined automatically", "would_quarantine": "would be quarantined (simulation)",
               "held": "held for administrator review", "monitoring": "being monitored", "released": "released as safe",
               "logged": "logged", "deleted": "deleted"}
QUARANTINE_RISK = 75
HOLD_RISK = 50
MONITOR_RISK = 25
MAX_ITEMS = 1000


def _data_dir() -> Path:
    configured = os.environ.get("RDP_DATA_DIR")
    return Path(configured) if configured else Path(__file__).resolve().parents[3] / "data"


def _now() -> float:
    return time.time()


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _norm(path: str | Path) -> str:
    return str(path).replace("\\", "/").rstrip("/").lower()


def is_protected_process(pid: int, name: str | None) -> str | None:
    """Return a reason when the process must never be stopped."""
    from services.api.app.live_monitor import PROTECTED_PROCESS_NAMES

    if pid in (0, 1, 4):
        return "it is a core operating-system process"
    own = {os.getpid(), os.getppid()}
    try:
        own.update(p.pid for p in psutil.Process(os.getpid()).parents())
    except psutil.Error:
        pass
    if pid in own:
        return "it is the Ransomware Defense Platform itself (or the window that started it)"
    if (name or "").lower() in PROTECTED_PROCESS_NAMES:
        return f"{name} is a protected Windows or system process"
    return None


def stop_process(proc_info: dict[str, Any]) -> dict[str, Any]:
    """Terminate exactly the process identified by PID and creation time."""
    pid = int(proc_info.get("pid") or 0)
    name = str(proc_info.get("name") or "?")
    expected = float(proc_info.get("create_time") or 0.0)
    label = f"{name} (PID {pid})"
    if not pid:
        return {"status": "not_needed", "detail": "No writing process was identified, so there is nothing to stop."}
    reason = is_protected_process(pid, name)
    if reason:
        return {"status": "refused", "detail": f"{label} was not stopped because {reason}."}
    try:
        proc = psutil.Process(pid)
        if expected and abs(proc.create_time() - expected) > 1.0:
            return {"status": "not_needed", "detail": f"{label} has already exited (the PID now belongs to a different program, which was left alone)."}
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        return {"status": "succeeded", "detail": f"Stopped {label}. Verified: the process is no longer running."}
    except psutil.NoSuchProcess:
        return {"status": "not_needed", "detail": f"{label} had already finished, so it is no longer running."}
    except psutil.AccessDenied:
        return {"status": "failed", "detail": f"Windows refused to stop {label}. Run start.bat as administrator (right-click, Run as administrator) to allow it."}
    except psutil.Error as exc:
        return {"status": "failed", "detail": f"Could not stop {label}: {exc}"}


def _identified(proc_info: dict[str, Any]) -> tuple[psutil.Process | None, dict[str, Any] | None]:
    """The exact process meant (PID and creation time), or the reason there is nothing to act on."""
    pid = int(proc_info.get("pid") or 0)
    label = f"{proc_info.get('name') or '?'} (PID {pid})"
    if not pid:
        return None, {"status": "not_needed", "detail": "No writing process was identified."}
    reason = is_protected_process(pid, str(proc_info.get("name") or ""))
    if reason:
        return None, {"status": "refused", "detail": f"{label} was left alone because {reason}."}
    try:
        proc = psutil.Process(pid)
        expected = float(proc_info.get("create_time") or 0.0)
        if expected and abs(proc.create_time() - expected) > 1.0:
            return None, {"status": "not_needed", "detail": f"{label} has already exited."}
        return proc, None
    except psutil.Error:
        return None, {"status": "not_needed", "detail": f"{label} has already exited."}


class PausedPrograms:
    """Programs this platform froze, kept on disk so they can still be resumed after a restart."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    @staticmethod
    def _file() -> Path:
        return _data_dir() / "paused.json"

    def _read(self) -> list[dict[str, Any]]:
        try:
            rows = json.loads(self._file().read_text(encoding="utf-8"))
            return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
        except (OSError, ValueError):
            return []

    def _write(self, rows: list[dict[str, Any]]) -> None:
        self._file().parent.mkdir(parents=True, exist_ok=True)
        self._file().write_text(json.dumps(rows, indent=1), encoding="utf-8")

    def items(self) -> list[dict[str, Any]]:
        """The programs that are still frozen; ones that ended meanwhile are forgotten."""
        with self._lock:
            rows = self._read()
            alive = [row for row in rows if _identified(row)[0] is not None]
            if len(alive) != len(rows):
                self._write(alive)
            return alive

    def pause(self, proc_info: dict[str, Any], reason: str = "") -> dict[str, Any]:
        """Freeze a program without closing it. Nothing is lost if the suspicion was wrong."""
        proc, problem = _identified(proc_info)
        if proc is None:
            return problem or {}
        label = f"{proc_info.get('name')} (PID {proc_info.get('pid')})"
        row = {k: proc_info.get(k) for k in ("pid", "name", "exe", "create_time", "method")} | {"paused_at": _now(), "reason": reason}
        with self._lock:
            self._write([r for r in self._read() if r.get("pid") != row["pid"]] + [row])  # first, so it can always be undone
        try:
            proc.suspend()
        except (psutil.Error, OSError) as exc:
            self._forget(row)
            return {"status": "failed", "detail": f"Could not pause {label}: {exc or type(exc).__name__}. Running start.bat as administrator allows it."}
        return {"status": "paused", "detail": f"Paused {label}: it is frozen and cannot change more files. An administrator can resume or stop it."}

    def _forget(self, row: dict[str, Any]) -> None:
        with self._lock:
            self._write([r for r in self._read() if (r.get("pid"), r.get("create_time")) != (row.get("pid"), row.get("create_time"))])

    def decide(self, pid: int, action: str) -> dict[str, Any]:
        """``resume`` (and trust the program until it is closed) or ``stop``."""
        row = next((r for r in self.items() if r.get("pid") == pid), None)
        if row is None:
            raise LookupError("this program is not paused (any more)")
        if action == "resume":
            from services.api.app.live_monitor import LIVE

            proc, problem = _identified(row)
            if proc is None:
                raise LookupError((problem or {}).get("detail", "the program has exited"))
            LIVE.trust_process(row)
            try:
                proc.resume()
            except (psutil.Error, OSError) as exc:
                raise ValueError(f"Could not resume {row.get('name')}: {exc or type(exc).__name__}") from exc
            result = {"status": "resumed", "detail": f"{row.get('name')} (PID {pid}) is running again."}
        else:
            result = stop_process(row)
            if result["status"] in {"failed", "refused"}:
                raise ValueError(result["detail"])
        self._forget(row)
        PROTECTION.process_changed(row, result)
        return result


PAUSED = PausedPrograms()


class ProtectionManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._items: list[dict[str, Any]] | None = None

    # ---------------------------------------------------------------- storage
    @property
    def vault(self) -> Path:
        path = _data_dir() / "quarantine"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _store(self) -> Path:
        return _data_dir() / "threats.json"

    def _settings(self) -> Path:
        return _data_dir() / "protection.json"

    def _load(self) -> list[dict[str, Any]]:
        if self._items is None:
            try:
                data = json.loads(self._store().read_text(encoding="utf-8"))
                self._items = data if isinstance(data, list) else []
            except (OSError, ValueError):
                self._items = []
        return self._items

    def _save(self) -> None:
        items = self._load()[:MAX_ITEMS]
        self._items = items
        path = self._store()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, indent=1), encoding="utf-8")
        os.replace(tmp, path)

    def reset_cache(self) -> None:
        with self._lock:
            self._items = None

    @property
    def mode(self) -> Mode:
        try:
            value = json.loads(self._settings().read_text(encoding="utf-8")).get("mode")
            if value in MODES:
                return value  # type: ignore[return-value]
        except (OSError, ValueError):
            pass
        return "automatic"

    def set_mode(self, mode: Mode) -> Mode:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {', '.join(MODES)}")
        path = self._settings()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"mode": mode}), encoding="utf-8")
        return mode

    # ---------------------------------------------------------------- decisions
    def decide(self, item: dict[str, Any], mode: Mode | None = None) -> tuple[str, list[str]]:
        mode = mode or self.mode
        risk = int(item.get("risk") or 0)
        ids = [ind.get("id") for ind in item.get("indicators", [])]
        titles = [ind.get("title") for ind in item.get("indicators", []) if ind.get("title")]
        reasons = [f"Risk {risk}/100 from: {', '.join(titles) or 'no indicators'}."]
        if not item.get("path") or str(item.get("path")).startswith("upload://"):
            return "logged", reasons + ["The file was uploaded and analysed in memory; there is nothing on disk to quarantine."]
        if ids and set(ids) <= {"high_entropy_expected"}:
            return "released", reasons + ["Only finding is high entropy, which is normal for compressed or media files. Released as benign."]
        if risk >= QUARANTINE_RISK:
            if mode == "manual":
                return "held", reasons + ["Critical, but protection is in manual review mode, so it waits for an administrator."]
            reasons.append(f"Risk is at or above {QUARANTINE_RISK} (critical): isolate the file so it cannot be opened or spread.")
            return ("would_quarantine" if mode == "simulate" else "quarantined"), reasons
        if risk >= HOLD_RISK:
            return "held", reasons + [f"Risk {HOLD_RISK}-{QUARANTINE_RISK - 1} (high) is suspicious but not certain: held for administrator review."]
        if risk >= MONITOR_RISK:
            return "monitoring", reasons + ["Medium risk: logged and watched. No action needed unless more evidence appears."]
        return "released", reasons + ["Low risk: no ransomware indicators that need action."]

    def handle_detection(self, item: dict[str, Any], risk_event_id: str | None, source: str) -> dict[str, Any] | None:
        risk = int(item.get("risk") or 0)
        if risk < MONITOR_RISK:
            return None
        from services.api.app.live_monitor import file_probability

        released = self._released_match(item)
        if released is not None:
            return released
        mode = self.mode
        action, reasons = self.decide(item, mode)
        entry = {
            "id": uuid4().hex[:12],
            "created_at": _now(),
            "updated_at": _now(),
            "source": source,
            "path": item.get("path"),
            "name": item.get("name"),
            "relative_path": item.get("relative_path") or item.get("name"),
            "risk": risk,
            "severity": item.get("severity"),
            "verdict": item.get("verdict"),
            "entropy": item.get("entropy"),
            "indicators": [ind.get("title") for ind in item.get("indicators", [])],
            "process": item.get("process"),
            "ml": item.get("ml"),
            "probability": None if any(ind.get("id") == "decoy_file" for ind in item.get("indicators", [])) else file_probability(risk),
            "risk_event_id": risk_event_id,
            "state": action,
            "decision": {"action": action, "by": "automatic", "mode": mode, "reasons": reasons, "at": _now()},
            "quarantine": None,
            "process_action": None,
            "history": [],
        }
        if action == "quarantined":
            result = self._quarantine(entry)
            if result["status"] != "succeeded":
                entry["state"] = "held"
                entry["decision"]["reasons"].append(f"Quarantine was not possible ({result['detail']}), so the file is held for review instead.")
        if item.get("process_action"):  # live protection already dealt with the program
            entry["process_action"] = item["process_action"]
            entry["decision"]["reasons"].append(item["process_action"]["detail"])
        self._history(entry, "automatic", entry["state"], " ".join(entry["decision"]["reasons"]))
        with self._lock:
            self._load().insert(0, entry)
            self._save()
        logger.warning("protection decision %s for %s (risk %s)", entry["state"], entry["path"], risk)
        return entry

    def _released_match(self, item: dict[str, Any]) -> dict[str, Any] | None:
        """An administrator already released this exact file (same path and SHA-256): do not flag it again."""
        raw = item.get("path")
        if not raw or str(raw).startswith("upload://"):
            return None
        norm = _norm(raw)
        with self._lock:
            candidates = [t for t in self._load() if t.get("state") == "released" and t.get("released_copy")
                          and _norm(t["released_copy"]["path"]) == norm]
        if not candidates:
            return None
        try:
            digest = sha256_of(Path(raw))
        except OSError:
            return None
        return next((t for t in candidates if t["released_copy"].get("sha256") == digest), None)

    # ---------------------------------------------------------------- quarantine
    def _allowed(self, path: Path) -> str | None:
        from services.api.app.api_scanner import watch_root
        from services.api.app.live_monitor import LIVE

        roots = [_norm(f) for f in LIVE.config.get("folders", [])] + [_norm(watch_root())]
        norm = _norm(path)
        if not any(norm == r or norm.startswith(r + "/") for r in roots):
            return "the file is outside the monitored folders"
        if self._own_program_file(path):
            return "this file belongs to the Ransomware Defense Platform, which needs it to start"
        return None

    @staticmethod
    def _own_program_file(path: Path) -> bool:
        """The platform's own code. Moving it away would stop the platform from starting again."""
        root = _norm(Path(__file__).resolve().parents[3])
        norm = _norm(path)
        return path.suffix.lower() in OWN_CODE_SUFFIXES and any(norm.startswith(f"{root}/{folder}/") for folder in OWN_CODE_FOLDERS) \
            or norm in {f"{root}/{name}" for name in ("run.py", "start.bat", "stop.bat", "start.sh", "pyproject.toml")}

    def _quarantine(self, entry: dict[str, Any]) -> dict[str, Any]:
        raw = entry.get("path")
        if not raw or str(raw).startswith("upload://"):
            return {"status": "not_needed", "detail": "uploaded file; nothing on disk"}
        path = Path(raw)
        problem = self._allowed(path)
        if problem:
            return {"status": "refused", "detail": problem}
        try:
            if path.is_symlink() or not path.is_file():
                return {"status": "not_needed", "detail": "the file is no longer there"}
            digest = sha256_of(path)
            size = path.stat().st_size
            target = self.vault / f"{entry['id']}__{path.name}.quarantine"
            shutil.move(str(path), str(target))
            try:
                target.chmod(stat.S_IREAD)
            except OSError:
                pass
            if path.exists() or sha256_of(target) != digest:
                return {"status": "failed", "detail": "the move could not be verified"}
        except PermissionError:
            return {"status": "failed", "detail": "the file is open in another program or access was denied"}
        except OSError as exc:
            return {"status": "failed", "detail": str(exc)}
        entry["quarantine"] = {"vault_path": str(target), "sha256": digest, "size": size, "at": _now()}
        entry["state"] = "quarantined"
        return {"status": "succeeded", "detail": f"Moved to the quarantine vault; SHA-256 {digest[:16]}… verified."}

    def _restore(self, entry: dict[str, Any]) -> dict[str, Any]:
        q = entry.get("quarantine") or {}
        source = Path(q.get("vault_path") or "")
        if not source.is_file():
            return {"status": "failed", "detail": "the quarantined copy is missing"}
        original = Path(entry["path"])
        target = original
        if target.exists():
            target = original.with_name(f"{original.stem} (restored){original.suffix}")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            source.chmod(stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass
        shutil.move(str(source), str(target))
        if sha256_of(target) != q.get("sha256"):
            return {"status": "failed", "detail": "restored file hash does not match"}
        entry["quarantine"] = None
        entry["released_copy"] = {"path": str(target), "sha256": q.get("sha256")}
        return {"status": "succeeded", "detail": f"Restored to {target} (hash verified)."}

    # ---------------------------------------------------------------- admin overrides
    def act(self, threat_id: str, action: str, user: str) -> dict[str, Any]:
        with self._lock:
            entry = next((item for item in self._load() if item["id"] == threat_id), None)
            if entry is None:
                raise LookupError("unknown threat")
            if entry["state"] == "deleted":
                raise ValueError("This threat was already deleted.")
            if action == "hold":
                entry["state"] = "held" if not entry.get("quarantine") else "quarantined"
                note = "Held for further review." + (" It stays in quarantine." if entry.get("quarantine") else "")
            elif action == "quarantine":
                if entry.get("quarantine"):
                    note = "Already in quarantine."
                else:
                    result = self._quarantine(entry)
                    if result["status"] != "succeeded":
                        raise ValueError(f"Quarantine failed: {result['detail']}.")
                    note = result["detail"]
            elif action == "release":
                if entry.get("quarantine"):
                    result = self._restore(entry)
                    if result["status"] != "succeeded":
                        raise ValueError(f"Restore failed: {result['detail']}.")
                    note = f"Marked safe. {result['detail']}"
                else:
                    note = "Marked safe; the file was left in place."
                    current = Path(entry["path"] or "")
                    if current.is_file():
                        entry["released_copy"] = {"path": str(current), "sha256": sha256_of(current)}
                entry["state"] = "released"
            elif action == "delete":
                q = entry.get("quarantine")
                if q:
                    target = Path(q["vault_path"])
                else:
                    target = Path(entry["path"] or "")
                    problem = self._allowed(target)
                    if problem:
                        raise ValueError(f"Delete refused: {problem}.")
                try:
                    if target.exists():
                        target.chmod(stat.S_IREAD | stat.S_IWRITE)
                        target.unlink()
                except OSError as exc:
                    raise ValueError(f"Delete failed: {exc}") from exc
                entry["quarantine"] = None
                entry["state"] = "deleted"
                note = "Threat removed: the file was permanently deleted."
            elif action == "recover":
                from services.api.app.backup import BACKUP

                prefix = ""
                if not entry.get("quarantine") and entry["state"] != "deleted" and Path(entry["path"] or "").is_file():
                    moved = self._quarantine(entry)
                    if moved["status"] == "succeeded":
                        prefix = "Damaged file moved to quarantine first. "
                result = BACKUP.recover_for(entry["path"] or "")
                entry["recovery"] = {**result, "at": _now()}
                if result["status"] not in {"succeeded", "not_needed"}:
                    raise ValueError(result["detail"])
                note = prefix + result["detail"]
            elif action == "stop_process":
                if not entry.get("process"):
                    raise ValueError("No writing process was identified for this threat.")
                entry["process_action"] = stop_process(entry["process"])
                note = entry["process_action"]["detail"]
            else:
                raise ValueError("action must be hold, release, quarantine, delete, recover or stop_process")
            entry["updated_at"] = _now()
            entry["decision"] = {**entry["decision"], "override": {"action": action, "by": user, "at": _now()}}
            self._history(entry, user, action, note)
            self._save()
            return entry

    def process_changed(self, proc: dict[str, Any], result: dict[str, Any]) -> None:
        """Show the new state of a program on every file it damaged."""
        with self._lock:
            for entry in self._load():
                other = entry.get("process") or {}
                if entry.get("process_action") and (other.get("pid"), other.get("create_time")) == (proc.get("pid"), proc.get("create_time")):
                    entry["process_action"] = dict(result)
            self._save()

    @staticmethod
    def _history(entry: dict[str, Any], by: str, action: str, note: str) -> None:
        entry.setdefault("history", []).append({"at": _now(), "by": by, "action": action, "note": note})

    def queue(self, state: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            items = self._load()
            if state:
                items = [item for item in items if item["state"] == state]
            return items[:limit]

    def counts(self) -> dict[str, int]:
        with self._lock:
            counts: dict[str, int] = {}
            for item in self._load():
                counts[item["state"]] = counts.get(item["state"], 0) + 1
            return counts

    def for_risk_event(self, risk_event_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return [item for item in self._load() if item.get("risk_event_id") == risk_event_id]

    def find_by_path(self, path: str) -> dict[str, Any] | None:
        with self._lock:
            return next((item for item in self._load() if item.get("path") == path and item["state"] != "deleted"), None)


PROTECTION = ProtectionManager()


# --------------------------------------------------------------------------- operator containment

def contain_case(session, case_id, *, operator: str) -> dict[str, Any]:
    """"Stop Suspicious Activity" in standalone mode: stop the writer, quarantine the files, report clearly."""
    from rdp_common.time import utcnow
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from engine.response.center import case_to_dict
    from services.api.app.db.models import RiskEvent, ThreatResponseAction, ThreatResponseCase

    case = session.scalar(select(ThreatResponseCase).options(selectinload(ThreatResponseCase.actions)).where(ThreatResponseCase.id == case_id))
    if case is None:
        raise LookupError("response case not found")
    if case.risk < HOLD_RISK:
        raise ValueError("containment is available for high and critical incidents (risk 50 or more)")
    previous = (case.summary or {}).get("containment") or {}
    if previous.get("status") in {"contained", "partially_contained", "simulated"}:
        return case_to_dict(case)
    risk_row = session.get(RiskEvent, case.risk_event_id)
    payload = dict((risk_row.payload if risk_row is not None else None) or {})
    info = dict(payload.get("model_info") or {})
    mode = PROTECTION.mode
    started = utcnow()
    results: list[dict[str, Any]] = []

    # 1. The process that wrote the files.
    if info.get("writer_pid"):
        proc = {"pid": int(info["writer_pid"]), "name": info.get("writer_name"), "create_time": float(info.get("writer_create_time") or 0)}
        if "guess" in str(info.get("writer_attribution") or ""):
            outcome = {"status": "not_needed", "detail": f"No program was stopped: {proc['name']} (PID {proc['pid']}) was only the busiest program at that moment, not proven to be the cause."}
        elif mode == "simulate":
            outcome = {"status": "simulated", "detail": f"Simulation mode: {proc['name']} (PID {proc['pid']}) would be stopped."}
        else:
            outcome = stop_process(proc)
        outcome["detail"] += f" Attribution: {info.get('writer_attribution', 'live sampler')}."
        process_attribution = f"Writer process: {proc['name']} (PID {proc['pid']}), identified by {info.get('writer_attribution', 'the live process sampler')}."
    else:
        outcome = {"status": "not_needed", "detail": "No process is still writing these files (they were written and closed), so there is nothing running to stop."}
        process_attribution = "No running writer process was linked to this incident."
    results.append({"action": "stop_process", **outcome, "verification": "verified" if outcome["status"] in {"succeeded", "not_needed"} else outcome["status"]})

    # 2. The files themselves.
    evidence_files = [f.get("path") for f in ((case.summary or {}).get("evidence") or {}).get("files") or [] if f.get("path")]
    threats = PROTECTION.for_risk_event(str(case.risk_event_id))
    known = {t.get("path") for t in threats}
    for path in evidence_files:
        if path in known:
            continue
        existing = PROTECTION.find_by_path(str(path))
        if existing is not None:
            known.add(path)
            threats.append(existing)
            continue
        if Path(str(path)).is_file():
            known.add(path)
            entry = PROTECTION.handle_detection({"path": path, "name": Path(str(path)).name, "risk": case.risk, "severity": case.severity,
                                                 "indicators": [{"id": "case", "title": "Part of a confirmed incident"}]},
                                                str(case.risk_event_id), "operator containment")
            if entry:
                threats.append(entry)
    file_results = []
    seen_ids: set[str] = set()
    for threat in threats:
        if threat["id"] in seen_ids:
            continue
        seen_ids.add(threat["id"])
        if threat["state"] == "released":
            file_results.append(("not_needed", f"{threat['name']}: an administrator marked it safe earlier, so it was left in place."))
            continue
        if threat["state"] in {"quarantined", "deleted"}:
            file_results.append(("succeeded", f"{threat['name']}: already {threat['state']}."))
            continue
        if str(threat.get("path") or "").startswith("upload://"):
            file_results.append(("not_needed", f"{threat['name']}: uploaded file, nothing on disk."))
            continue
        if mode == "simulate":
            file_results.append(("simulated", f"{threat['name']}: would be quarantined (simulation mode)."))
            continue
        try:
            updated = PROTECTION.act(threat["id"], "quarantine", operator)
            file_results.append(("succeeded", f"{updated['name']}: moved to the quarantine vault (hash verified)."))
        except ValueError as exc:
            missing = "no longer there" in str(exc)
            file_results.append(("not_needed" if missing else "failed", f"{threat['name']}: {exc}"))
    if not file_results:
        file_results.append(("not_needed", "No file on disk is linked to this incident."))
    statuses = {status for status, _ in file_results}
    file_status = "failed" if statuses == {"failed"} else "partial" if "failed" in statuses else "simulated" if "simulated" in statuses else "succeeded" if "succeeded" in statuses else "not_needed"
    results.append({"action": "quarantine_files", "status": file_status, "verification": "verified" if file_status == "succeeded" else file_status,
                    "detail": " ".join(detail for _, detail in file_results)})

    # 3. Clean copies from the backup.
    if mode == "simulate":
        results.append({"action": "restore_clean_copies", "status": "simulated", "verification": "simulated",
                        "detail": "Simulation mode: clean copies would be restored from the backup."})
    else:
        from services.api.app.backup import BACKUP
        from services.api.app.canary import CANARY

        restored, missing, failed = [], [], []
        for threat in threats:
            if threat["state"] not in {"quarantined", "deleted"} or str(threat.get("path") or "").startswith("upload://") or CANARY.is_decoy_copy(threat["path"]):
                continue
            outcome = BACKUP.recover_for(threat["path"])
            if outcome["status"] in {"succeeded", "not_needed"}:
                restored.append(Path(outcome.get("path") or threat["path"]).name)
                threat_entry = next((t for t in PROTECTION.queue(None, 1000) if t["id"] == threat["id"]), None)
                if threat_entry is not None:
                    with PROTECTION._lock:
                        threat_entry["recovery"] = {**outcome, "at": _now()}
                        PROTECTION._history(threat_entry, operator, "recover", outcome["detail"])
                        PROTECTION._save()
            elif outcome["status"] == "not_available":
                missing.append(Path(threat["path"]).name)
            else:
                failed.append(f"{Path(threat['path']).name}: {outcome['detail']}")
        parts = []
        if restored:
            parts.append(f"Restored clean copies: {', '.join(restored[:8])}.")
        if missing:
            parts.append(f"No earlier clean copy for: {', '.join(missing[:8])} (they were not seen before the attack).")
        if failed:
            parts.append("Failed: " + "; ".join(failed[:4]))
        status = "failed" if failed and not restored else "partial" if failed else "succeeded" if restored else "not_needed"
        results.append({"action": "restore_clean_copies", "status": status, "verification": "hash verified" if restored else status,
                        "detail": " ".join(parts) or "No affected files needed restoring."})

    # 4. Network.
    endpoints = ((case.summary or {}).get("evidence") or {}).get("network") or []
    if endpoints:
        targets = ", ".join(sorted({str(e.get("remote_ip")) for e in endpoints if e.get("remote_ip")}))
        results.append({"action": "network_block", "status": "recorded", "verification": "manual",
                        "detail": f"Block request recorded for {targets}. Applying Windows Firewall rules needs administrator rights and firewall_real_mode in config/prevention.yaml."})
    else:
        results.append({"action": "network_block", "status": "not_needed", "verification": "not_applicable",
                        "detail": "No suspicious outbound connection is linked to this incident."})

    all_status = [r["status"] for r in results]
    if mode == "simulate":
        status = "simulated"
    elif "failed" in all_status or "partial" in all_status or "refused" in all_status:
        status = "partially_contained" if any(s == "succeeded" for s in all_status) else "failed"
    else:
        status = "contained"
    completed = utcnow()
    verification = (
        {"status": "verified", "detail": "Flagged files are no longer in their folders and live protection keeps watching for new activity."}
        if status == "contained" else {"status": "unverified", "detail": "Some steps did not complete; see each step below."}
    )
    containment = {"status": status, "all_clear": status == "contained", "requested_at": started.isoformat(), "completed_at": completed.isoformat(),
                   "requested_by": operator, "mode": mode, "process_attribution": process_attribution,
                   "file_activity_verification": verification, "actions": results}
    summary = dict(case.summary or {})
    summary["containment"] = containment
    case.summary = summary
    case.status = status
    case.mode = "simulation" if mode == "simulate" else "real"
    case.manual_review = status != "contained"
    case.updated_at = completed
    case.actions.append(ThreatResponseAction(
        id=uuid4(), case_id=case.id, action_type="containment_request", rule_id="CONTAIN-02",
        status="succeeded" if status == "contained" else status, mode=case.mode,
        reason=f"Confirmed by administrator {operator}.", evidence_references=[f"risk_event:{case.risk_event_id}"],
        started_at=started, completed_at=completed, verification_status=verification["status"],
        result_summary={"contained": "Threat contained: writer stopped or already gone, files quarantined.",
                        "partially_contained": "Partly contained; see the steps that did not complete.",
                        "simulated": "Simulation only: nothing was moved or stopped.",
                        "failed": "Containment did not complete."}[status],
        explanation={"containment": containment},
    ))
    session.commit()
    return case_to_dict(case)
