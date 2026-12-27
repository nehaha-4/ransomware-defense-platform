"""Real-time protection for folders on this PC (standalone mode).

* A ``watchdog`` observer watches the configured folders (by default Desktop,
  Documents and Downloads of the signed-in Windows user) recursively. Every
  file that is created, changed or renamed is scanned within about a second,
  and at once when many files change together
  (entropy, file signature, ransomware extensions, ransom-note names and
  wording) and appears in the live feed.
* Every observation is stored (File Entropy page); suspicious files become risk
  events, operator alerts and response cases through the same pipeline as the
  watch folder. Five or more encrypted-looking writes within two minutes add a
  mass-encryption burst signal.
* A process sampler measures per-process disk writes (faster during a rush of
  changes) so a suspicious file can be attributed to the program that wrote it:
  high confidence when it had the file open, strong when its writing pattern fits
  several damaged files, medium when it was only the busiest writer. In automatic
  mode a high or strong one is paused after three damaged files until an
  administrator decides. No program is closed automatically, and a medium one is
  never touched.
* The sampler also checks new processes for classic ransomware preparation
  commands (deleting shadow copies or backups, disabling recovery or Defender).

Nothing here modifies files; protection.py decides about quarantine.
"""

from __future__ import annotations

import bisect
import json
import logging
import os
import queue
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from uuid import uuid4

import psutil

logger = logging.getLogger("rdp.live")

FEED_SIZE = 500
BASELINE_FILES = 300
# Background scans pause briefly between files so the web server always answers quickly.
BACKGROUND_PAUSE_SECONDS = 0.01
BASELINE_DELAY_SECONDS = 3.0
# A file is checked once it has been quiet for DEBOUNCE_SECONDS, and after MAX_WAIT_SECONDS even if it is still
# changing. While many files change at once (an attack, or a big copy) the pause is shorter.
DEBOUNCE_SECONDS = 0.6
RUSH_DEBOUNCE_SECONDS = 0.15
MAX_WAIT_SECONDS = 2.0
RUSH_FILES = 5  # different files changed within RUSH_WINDOW_SECONDS
RUSH_WINDOW_SECONDS = 3.0
BATCH_FILES = 12
FIRST_LOOK_FILES = 4  # at the start of a rush: a quick first verdict matters more than throughput
# Deciding which program is behind an attack.
ATTACK_WINDOW_SECONDS = 20
ATTACK_MIN_FILES = 3
STRONG_SHARE = 0.6
RUNNER_UP_SHARE = 0.25
ENOUGH_WRITTEN = 0.5  # share of the changed files' size that the suspected program must have written itself
TOO_MUCH_WRITTEN = 4.0  # a program that wrote far more than that was busy with something else
FAST_SAMPLE_SECONDS = 0.4
BURST_WINDOW_SECONDS = 120
BURST_MIN_FILES = 5
MAX_LIVE_BYTES = 1024 * 1024 * 1024
IGNORED_NAMES = {"desktop.ini", "thumbs.db", ".ds_store", ".gitkeep"}
IGNORED_SUFFIXES = (".tmp", ".crdownload", ".part", ".partial", ".download", ".swp", ".lock", ".lnk", "~")
IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "appdata", "$recycle.bin", ".cache", ".trash",
                "rdp-backups"}  # the platform's own second copy (external_backup.py)
SYSTEM_ROOTS = [
    "c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata",
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var",
    "/system", "/library",
]
PROTECTED_PROCESS_NAMES = {
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe",
    "searchindexer.exe", "onedrive.exe", "onedrive.sync.service.exe", "systemd", "init", "kthreadd", "launchd", "sshd", "kernel_task",
}

# Commands that ransomware runs before encrypting, to stop victims from recovering.
SUSPICIOUS_COMMANDS: list[tuple[re.Pattern[str], str, str, int]] = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I), "backup_destruction_command", "Deletes Volume Shadow Copies (Windows restore points)", 70),
    (re.compile(r"wmic(\.exe)?\s+shadowcopy\s+delete", re.I), "backup_destruction_command", "Deletes shadow copies through WMIC", 70),
    (re.compile(r"win32_shadowcopy.*(delete|remove)|(delete|remove).*win32_shadowcopy", re.I), "backup_destruction_command", "Deletes shadow copies through PowerShell", 70),
    (re.compile(r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)", re.I), "backup_destruction_command", "Deletes the Windows Backup catalog", 65),
    (re.compile(r"bcdedit(\.exe)?.*recoveryenabled\s+(no|off)", re.I), "recovery_disabled_command", "Disables Windows automatic recovery", 55),
    (re.compile(r"bcdedit(\.exe)?.*bootstatuspolicy\s+ignoreallfailures", re.I), "recovery_disabled_command", "Hides boot failures to stop recovery mode", 50),
    (re.compile(r"set-mppreference.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection)\s+\$?true", re.I), "defense_evasion_command", "Turns off Microsoft Defender protection", 60),
    (re.compile(r"(net(\.exe)?|sc(\.exe)?)\s+stop\s+\"?(vss|sql\w*|veeam\w*|backup\w*|msexchange\w*)", re.I), "service_stop_command", "Stops backup or database services before encryption", 40),
    (re.compile(r"cipher(\.exe)?\s+/w", re.I), "free_space_wipe_command", "Wipes free disk space so deleted files cannot be recovered", 40),
]


def _data_dir() -> Path:
    configured = os.environ.get("RDP_DATA_DIR")
    return Path(configured) if configured else Path(__file__).resolve().parents[3] / "data"


def _config_file() -> Path:
    return _data_dir() / "monitoring.json"


def default_folders() -> list[str]:
    home = Path.home()
    candidates = [home / "Desktop", home / "Documents", home / "Downloads",
                  home / "OneDrive" / "Desktop", home / "OneDrive" / "Documents"]
    seen: list[str] = []
    for item in candidates:
        try:
            if item.is_dir() and str(item.resolve()) not in seen:
                seen.append(str(item.resolve()))
        except OSError:
            continue
    return seen


def _norm(path: str | Path) -> str:
    return str(path).replace("\\", "/").rstrip("/").lower()


def validate_folder(raw: str) -> tuple[str | None, str | None]:
    """Return (resolved path, None) or (None, reason)."""
    text = raw.strip().strip('"')
    if not text:
        return None, "Empty path."
    path = Path(os.path.expandvars(os.path.expanduser(text)))
    if not path.is_absolute():
        return None, f"{text}: use a full path such as C:\\Users\\you\\Documents."
    try:
        resolved = path.resolve()
    except OSError:
        return None, f"{text}: cannot be resolved."
    if not resolved.is_dir():
        return None, f"{text}: folder does not exist."
    if len(resolved.parts) <= 1:
        return None, f"{text}: a whole drive is too broad. Pick a folder."
    norm = _norm(resolved)
    for root in SYSTEM_ROOTS:
        if norm == root or norm.startswith(root + "/"):
            return None, f"{text}: system folders are not monitored."
    return str(resolved), None


def load_config() -> dict[str, Any]:
    try:
        data = json.loads(_config_file().read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("folders"), list):
            return {"folders": [str(f) for f in data["folders"]], "enabled": bool(data.get("enabled", True))}
    except (OSError, ValueError):
        pass
    return {"folders": default_folders(), "enabled": True}


def save_config(config: dict[str, Any]) -> None:
    path = _config_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")


def file_condition(risk: int) -> str:
    """Plain-language verdict used by the Audit Logs: safe / suspicious / ransomware."""
    return "ransomware" if risk >= 75 else "suspicious" if risk >= 25 else "safe"


class FileCheckLog:
    """Every file the protection engine checked, kept in data/file_checks.jsonl (newest 5,000).

    Unlike the in-memory live feed this survives a restart, so the Audit Logs can
    show the full history of real file checks on this PC with each file's condition.
    """

    KEEP = 5000

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: deque[dict[str, Any]] | None = None
        self._pending: list[dict[str, Any]] = []
        self._saved = 0.0

    def _file(self) -> Path:
        return _data_dir() / "file_checks.jsonl"

    def _load(self) -> deque[dict[str, Any]]:
        if self._items is None:
            items: deque[dict[str, Any]] = deque(maxlen=self.KEEP)
            try:
                with self._file().open(encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if line:
                            try:
                                items.append(json.loads(line))
                            except ValueError:
                                continue
            except OSError:
                pass
            self._items = items
        return self._items

    def add(self, entry: dict[str, Any]) -> None:
        record = {
            "id": entry["id"], "at": entry["at"], "kind": entry["kind"], "operation": entry["operation"],
            "path": entry["path"], "name": entry["name"], "folder": entry["folder"],
            "risk": entry["risk"], "severity": entry["severity"], "condition": file_condition(entry["risk"]),
            "probability": entry.get("probability"),
            "verdict": entry["verdict"], "entropy": entry["entropy"], "indicators": entry["indicators"],
            "process": entry["process"], "risk_event_id": entry["risk_event_id"], "ml": entry["ml"],
            "response": entry["response"],
        }
        with self._lock:
            self._load().append(record)
            self._pending.append(record)
            if len(self._pending) >= 25 or time.time() - self._saved > 3:
                self._flush()

    def _flush(self) -> None:
        if not self._pending:
            return
        try:
            path = self._file()
            path.parent.mkdir(parents=True, exist_ok=True)
            items = self._load()
            # Rewrite (trim) now and then, otherwise just append.
            if path.exists() and path.stat().st_size > 6 * 1024 * 1024:
                path.write_text("".join(json.dumps(item, default=str) + "\n" for item in items), encoding="utf-8")
            else:
                with path.open("a", encoding="utf-8") as handle:
                    for item in self._pending:
                        handle.write(json.dumps(item, default=str) + "\n")
            self._pending = []
            self._saved = time.time()
        except OSError:
            logger.exception("could not save the file-check log")

    def flush(self) -> None:
        with self._lock:
            self._flush()

    def query(self, limit: int = 200, condition: str | None = None, search: str = "") -> dict[str, Any]:
        with self._lock:
            self._flush()
            items = list(self._load())
        counts = {"safe": 0, "suspicious": 0, "ransomware": 0}
        for item in items:
            counts[item.get("condition") or file_condition(int(item.get("risk") or 0))] += 1
        needle = search.lower().strip()
        out: list[dict[str, Any]] = []
        for item in reversed(items):
            if condition and item.get("condition") != condition:
                continue
            if needle and needle not in f"{item.get('name')} {item.get('path')}".lower():
                continue
            out.append(item)
            if len(out) >= limit:
                break
        return {"items": out, "counts": counts, "total": len(items)}


FILE_CHECKS = FileCheckLog()


class ActivityLog:
    """Files checked and threats found per hour, kept for 8 days in data/activity.json (feeds the graphs)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, list[int]] | None = None
        self._saved = 0.0

    def _file(self) -> Path:
        return _data_dir() / "activity.json"

    def _load(self) -> dict[str, list[int]]:
        if self._data is None:
            try:
                self._data = {k: list(v) for k, v in json.loads(self._file().read_text(encoding="utf-8")).items()}
            except (OSError, ValueError, AttributeError):
                self._data = {}
        return self._data

    def add(self, files: int = 0, threats: int = 0, at: float | None = None) -> None:
        hour = str(int((at or time.time()) // 3600 * 3600))
        with self._lock:
            data = self._load()
            bucket = data.setdefault(hour, [0, 0])
            bucket[0] += files
            bucket[1] += threats
            cutoff = time.time() - 8 * 86400
            for key in [k for k in data if int(k) < cutoff]:
                del data[key]
            if time.time() - self._saved > 10:
                self.save()

    def save(self) -> None:
        try:
            path = self._file()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(self._load()), encoding="utf-8")
            self._saved = time.time()
        except OSError:
            pass

    def reset(self) -> None:
        with self._lock:
            self._data = None

    def series(self) -> dict[str, Any]:
        now = time.time()
        end = int(now // 3600 * 3600)
        with self._lock:
            data = dict(self._load())
        hours = [{"start": end - (23 - i) * 3600, "files": data.get(str(end - (23 - i) * 3600), [0, 0])[0],
                  "threats": data.get(str(end - (23 - i) * 3600), [0, 0])[1]} for i in range(24)]
        days: dict[str, list[int]] = {}
        for key, (files, threats) in data.items():
            day = time.strftime("%Y-%m-%d", time.localtime(int(key)))
            totals = days.setdefault(day, [0, 0])
            totals[0] += files
            totals[1] += threats
        day_list = []
        for i in range(6, -1, -1):
            day = time.strftime("%Y-%m-%d", time.localtime(now - i * 86400))
            files, threats = days.get(day, [0, 0])
            day_list.append({"day": day, "files": files, "threats": threats})
        return {"hours": hours, "days": day_list, "total_files": sum(v[0] for v in data.values())}


ACTIVITY = ActivityLog()


def is_ignored(path: Path) -> bool:
    name = path.name.lower()
    if name in IGNORED_NAMES or name.startswith("~$") or name.startswith(".~lock") or name.endswith(IGNORED_SUFFIXES):
        return True
    parts = {part.lower() for part in path.parts}
    if parts & IGNORED_DIRS:
        return True
    data = _norm(_data_dir())
    norm = _norm(path)
    # The platform's own data (database, quarantine, recovery copies) is never re-scanned.
    return norm.startswith(data + "/") and not norm.startswith(data + "/watch/")


# --------------------------------------------------------------------------- process sampler

class ProcessSampler:
    """Per-process disk-write rates and suspicious command detection."""

    def __init__(self, interval: float = 2.0, on_command=None) -> None:
        self.interval = interval
        self.on_command = on_command
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: dict[int, tuple[float, int]] = {}
        self._seen: set[tuple[int, float]] = set()
        self._names: dict[tuple[int, float], tuple[str, str | None]] = {}
        self.recent: deque[dict[str, Any]] = deque(maxlen=400)
        self.processes = 0
        self.sample_ms: float | None = None
        self.last_sample: float | None = None
        self.commands_flagged = 0
        self.flagged: dict[int, dict[str, Any]] = {}  # pid -> last ransomware-style command it ran
        self._own = {os.getpid(), os.getppid()}
        self._wake = threading.Event()
        self._hurry_until = 0.0
        self._sample_lock = threading.Lock()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="rdp-process-sampler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _loop(self) -> None:
        first = True
        while not self._stop.is_set():
            try:
                self.sample(check_commands=not first)
            except Exception:  # keep sampling
                logger.exception("process sample failed")
            first = False
            self._wake.clear()
            self._wake.wait(FAST_SAMPLE_SECONDS if time.time() < self._hurry_until else self.interval)

    def hurry(self, seconds: float = 15.0) -> None:
        """Measure more often for a while: many files are changing."""
        calm = time.time() >= self._hurry_until
        self._hurry_until = time.time() + seconds
        if calm:
            self._wake.set()

    def sample(self, *, check_commands: bool = True) -> None:
        with self._sample_lock:
            self._sample(check_commands)

    def _sample(self, check_commands: bool) -> None:
        from services.api.app.process_io import snapshot

        started = time.time()
        rows = snapshot()
        now = time.time()
        current: dict[int, tuple[float, int]] = {}
        for pid, created, name, written in rows:
            key = (pid, round(created, 2))
            if key not in self._seen:
                self._seen.add(key)
                if check_commands:
                    try:
                        self.check_process(psutil.Process(pid))
                    except psutil.Error:  # it has ended already
                        pass
            if written < 0:
                continue
            current[pid] = (created, written)
            previous = self._last.get(pid)
            if pid in self._own:
                continue
            if previous and previous[0] == created:
                delta = written - previous[1]
            elif self.last_sample is not None and created >= self.last_sample - 1:
                delta = written  # started since the last sample: everything it wrote is new
            else:
                delta = 0
            if delta > 0:
                if key not in self._names:  # slow on Windows, so only for programs that write, and only once
                    proc = _safe(lambda: psutil.Process(pid))
                    self._names[key] = (name or _safe(lambda: proc.name()) or "?", _safe(lambda: proc.exe()))
                label, exe = self._names[key]
                self.recent.append({"at": now, "pid": pid, "name": label, "exe": exe, "create_time": created, "bytes": delta})
        self._last = current
        if len(self._seen) > 20000:
            self._seen = {(pid, round(c, 2)) for pid, (c, _w) in current.items()}
            self._names = {key: value for key, value in self._names.items() if key in self._seen}
        self.processes = len(rows)
        self.sample_ms = round((time.time() - started) * 1000, 1)
        self.last_sample = now

    def check_process(self, proc: psutil.Process) -> dict[str, Any] | None:
        try:
            cmdline = " ".join(proc.cmdline())
            name = proc.name()
            created = proc.create_time()
        except (psutil.Error, OSError):
            return None
        return self.check_command(proc.pid, name, cmdline, created, proc_exe=_safe(lambda: proc.exe()))

    def check_command(self, pid: int, name: str, cmdline: str, created: float, proc_exe: str | None = None) -> dict[str, Any] | None:
        for pattern, signal, title, points in SUSPICIOUS_COMMANDS:
            if pattern.search(cmdline):
                self.commands_flagged += 1
                hit = {"pid": pid, "name": name, "exe": proc_exe, "create_time": created, "cmdline": cmdline[:500],
                       "signal": signal, "title": title, "points": points}
                self.flagged[pid] = {**hit, "at": time.time()}
                if len(self.flagged) > 500:
                    self.flagged.pop(next(iter(self.flagged)))
                if self.on_command:
                    try:
                        self.on_command(hit)
                    except Exception:
                        logger.exception("command alert failed")
                return hit
        return None

    def write_rates(self, seconds: float = 10.0) -> dict[int, int]:
        """Bytes written per process in the last `seconds` (from the samples above)."""
        cutoff = time.time() - seconds
        totals: dict[int, int] = {}
        for item in list(self.recent):
            if item["at"] >= cutoff:
                totals[item["pid"]] = totals.get(item["pid"], 0) + int(item["bytes"])
        return totals

    def attribute(self, path: str, at: float | None = None, *, touched: list[str] | None = None) -> dict[str, Any] | None:
        """The process that wrote `path` around time `at`, with how sure we are.

        * high:   it was caught with the file open and wrote enough to have changed it;
        * strong: several files (`touched`) changed and either only this program has files of the folder open,
          or its writing fits: most of all writing, about as much as the changed files hold, active each time;
        * medium: it was simply the busiest writer at that moment, which can be wrong.

        Windows itself (Explorer unpacking a zip, OneDrive syncing) is never blamed, but it is counted: when it
        could have written the files, nobody else is suspected. Installed programs such as browsers write all the
        time, so for them the writing pattern alone is never enough."""
        at = at or time.time()
        totals: dict[int, dict[str, Any]] = {}
        window = [item for item in list(self.recent) if at - 8 <= item["at"] <= at + 4 and item["pid"] not in self._own]
        for item in window:
            entry = totals.setdefault(item["pid"], {**item, "bytes": 0, "looks": 0})
            entry["bytes"] += item["bytes"]
            entry["looks"] += 1
        everyone = sorted(totals.values(), key=lambda entry: -entry["bytes"])
        system = [entry for entry in everyone if (entry["name"] or "").lower() in PROTECTED_PROCESS_NAMES]
        ranked = [entry for entry in everyone if entry not in system]
        if not ranked:
            return None

        def answer(entry: dict[str, Any], method: str, confidence: str) -> dict[str, Any]:
            return {"pid": entry["pid"], "name": entry["name"], "exe": entry.get("exe"), "create_time": entry["create_time"],
                    "method": method, "confidence": confidence}

        candidates = [entry["pid"] for entry in ranked[:8] + system[:4]]
        holders = _holders([path], candidates)
        held = [entry for entry in ranked if entry["pid"] in holders]
        if len(holders) == 1 and len(held) == 1 and held[0]["bytes"] >= ENOUGH_WRITTEN * (_safe(lambda: os.path.getsize(path)) or 0):
            return answer(held[0], "open file handle", "high")
        best = ranked[0]
        total = sum(entry["bytes"] for entry in everyone)
        share = best["bytes"] / total
        guess = answer(best, f"busiest disk writer at that moment ({best['bytes'] // 1024} KB, {share * 100:.0f}% of all writing); this is a guess", "medium")
        files = len(set(touched or []))
        if files < ATTACK_MIN_FILES:
            return guess
        changed = _changed_bytes(touched or [], at - 10)
        if any(entry["bytes"] >= ENOUGH_WRITTEN * changed for entry in system):
            return guess
        runner_up = max((entry["bytes"] for entry in everyone if entry is not best), default=0) / total
        looks = len({item["at"] for item in window})
        if share >= STRONG_SHARE and runner_up <= RUNNER_UP_SHARE and best["looks"] >= max(1, looks * 0.5) \
                and ENOUGH_WRITTEN * changed <= best["bytes"] <= TOO_MUCH_WRITTEN * changed and not _installed(best.get("exe")):
            return answer(best, f"writing pattern: {share * 100:.0f}% of all disk writing while {files} files were changed", "strong")
        # Which program is at work in this folder?
        neighbours = _neighbours(path)
        seen: set[int] = set()
        deadline = time.time() + 0.3
        while time.time() < deadline:  # the whole time: a second program with files open here means we cannot tell
            seen |= _holders(neighbours, candidates)
            time.sleep(0.005)
        inside = [entry for entry in ranked if entry["pid"] in seen]
        if len(seen) == 1 and inside and inside[0]["bytes"] >= max(65536, 0.1 * total):
            return answer(inside[0], f"has files of this folder open while {files} files were changed", "strong")
        return guess


def _installed(exe: str | None) -> bool:
    """Installed for the whole computer: only an administrator can put a program there."""
    folder = (exe or "").replace("\\", "/").lower()
    return any(folder.startswith(root + "/") for root in ("c:/windows", "c:/program files", "c:/program files (x86)"))


def _changed_bytes(paths: list[str], since: float, limit: int = 400) -> float:
    """Total size of the files that were written since then; infinite when that cannot be told."""
    sizes = []
    for path in paths[:limit]:
        try:
            info = os.stat(path)
        except OSError:  # the old name of a renamed file
            continue
        if info.st_mtime >= since:
            sizes.append(info.st_size)
    return sum(sizes) * max(1.0, len(paths) / limit) if sizes else float("inf")


def _neighbours(path: str, limit: int = 100) -> list[str]:
    """Files next to this one in the folder, mostly the following ones: an attack goes through a folder in order."""
    try:
        with os.scandir(Path(path).parent) as entries:
            names = sorted(entry.path for entry in entries if entry.is_file())
    except OSError:
        return []
    start = max(0, bisect.bisect_left(names, path) - 10)
    return names[start:start + limit]


def _holders(paths: list[str], candidates: list[int]) -> set[int]:
    """Process IDs that have one of these files open right now."""
    if os.name == "nt":
        found = _restart_manager(paths)
        if found is not None:
            return found
    wanted = {_norm(p) for p in paths}
    holders = set()
    for pid in candidates:
        try:
            if any(_norm(handle.path) in wanted for handle in psutil.Process(pid).open_files()):
                holders.add(pid)
        except (psutil.Error, OSError):
            continue
    return holders


def _restart_manager(paths: list[str]) -> set[int] | None:
    """Ask the Windows Restart Manager who uses these files (quick, needs no administrator rights)."""
    try:
        import ctypes
        from ctypes import wintypes

        class Unique(ctypes.Structure):
            _fields_ = [("pid", wintypes.DWORD), ("start", wintypes.FILETIME)]

        class Info(ctypes.Structure):
            _fields_ = [("process", Unique), ("app", wintypes.WCHAR * 256), ("service", wintypes.WCHAR * 64),
                        ("kind", ctypes.c_int), ("status", wintypes.ULONG), ("session", wintypes.DWORD), ("restartable", wintypes.BOOL)]

        api = ctypes.WinDLL("rstrtmgr")
        session = wintypes.DWORD(0)
        key = ctypes.create_unicode_buffer(33)
        if api.RmStartSession(ctypes.byref(session), 0, key):
            return None
        try:
            names = (wintypes.LPCWSTR * len(paths))(*paths)
            if api.RmRegisterResources(session, len(paths), names, 0, None, 0, None):
                return None
            needed, count, reasons = wintypes.UINT(0), wintypes.UINT(32), wintypes.DWORD(0)
            rows = (Info * 32)()
            code = api.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), rows, ctypes.byref(reasons))
            return {rows[i].process.pid for i in range(count.value)} if code == 0 else None
        finally:
            api.RmEndSession(session)
    except (AttributeError, OSError, ValueError):
        return None


def _safe(getter):
    try:
        return getter()
    except Exception:
        return None


CONFIDENCE_ORDER = {"medium": 0, "strong": 1, "high": 2}


def _is_scrambled(item: dict[str, Any]) -> bool:
    from engine.scanner import ENCRYPTED_CONTENT_IDS

    return any(ind["id"] in ENCRYPTED_CONTENT_IDS or ind["id"] == "overwritten_blocks" for ind in item["indicators"])


def _compare_with_backup(path: Path, item: dict[str, Any]) -> None:
    """Use the last clean copy as a witness: was this file healthy before, and what changed?

    Catches scrambling inside formats that have no checksums (video, bitmap pictures), and makes a verdict on a
    damaged file certain when the previous version was fine."""
    from engine.scanner import COMPRESSED_EXTENSIONS, MAGIC, OTHER_KNOWN_EXTENSIONS, TEXT_EXTENSIONS, effective_extension
    from engine.structure import check_path, scrambled_since
    from services.api.app.backup import BACKUP

    known = (COMPRESSED_EXTENSIONS | TEXT_EXTENSIONS | set(MAGIC) | OTHER_KNOWN_EXTENSIONS) - {".bin", ".dat", ".db", ".sqlite", ".iso", ".pst", ".ost", ".mdb", ".accdb"}
    risk = int(item["risk"])
    if risk >= 75 or effective_extension(path.name)[0] not in known:
        return
    try:
        before = BACKUP.clean_copy_path(path)
        if before is None:
            return
        points, evidence = 0, ""
        if any(ind["id"] == "partly_scrambled" for ind in item["indicators"]):
            if check_path(before, text=effective_extension(path.name)[0] in TEXT_EXTENSIONS).state != "broken":
                points, evidence = 30, "The last backup of this file is healthy; this version is damaged inside"
        else:
            changed, total = scrambled_since(before, path)
            if changed:
                points, evidence = 60, f"{changed} of {total} blocks were overwritten with random data since the last backup"
    except OSError:
        return
    if points:
        item["indicators"] = list(item["indicators"]) + [{"id": "overwritten_blocks", "title": "Healthy before, scrambled now", "evidence": evidence, "points": points}]
        item["risk"] = min(100, risk + points)
        item["severity"] = _severity(int(item["risk"]))
        item["verdict"] = "Likely ransomware activity" if int(item["risk"]) >= 75 else "Suspicious: investigate"


# --------------------------------------------------------------------------- live monitor

class LiveMonitor:
    def __init__(self) -> None:
        self.feed: deque[dict[str, Any]] = deque(maxlen=FEED_SIZE)
        self.sampler = ProcessSampler(on_command=self._command_alert)
        self._observer = None
        self._queue: queue.Queue[tuple[str, str]] = queue.Queue()
        self._pending: dict[str, tuple[float, float, str]] = {}  # path -> first change, last change, what happened
        self._changes: deque[tuple[float, str]] = deque(maxlen=2000)
        self._damage: deque[tuple[float, str]] = deque(maxlen=2000)
        self._checking = False
        self._handled: dict[tuple[Any, Any], dict[str, Any]] = {}
        self._trusted: set[tuple[Any, Any]] = set()
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._burst: deque[float] = deque()
        self.config = load_config()
        self.watching: list[str] = []
        self.errors: dict[str, str] = {}
        self.events_seen = 0
        self.files_scanned = 0
        self.threats = 0
        self.last_event_at: float | None = None
        self.started_at: float | None = None
        self.baseline: dict[str, Any] = {"running": False, "files": 0, "flagged": 0}
        self.backed_up = 0

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> None:
        self._stop.clear()
        self.sampler.start()
        if not self._worker or not self._worker.is_alive():
            self._worker = threading.Thread(target=self._work, name="rdp-live-monitor", daemon=True)
            self._worker.start()
        self._start_observer()
        self.started_at = time.time()
        threading.Thread(target=self.baseline_scan, args=(BASELINE_DELAY_SECONDS,), name="rdp-baseline", daemon=True).start()

    def monitored_roots(self) -> list[str]:
        return [f for f in self.config.get("folders", []) if Path(f).is_dir()] + [str(_watch_root())]

    def baseline_scan(self, delay: float = 0.0) -> dict[str, int]:
        """At start-up: record the current state of every watched folder (entropy history for the graphs,
        clean backups) and catch threats that arrived while the platform was off."""
        from engine.scanner import scan_folder
        from services.api.app.canary import CANARY
        from services.api.app.protection import PROTECTION
        from services.api.app.standalone import WORKER

        self.baseline = {"running": True, "files": 0, "flagged": 0, "started_at": time.time()}
        try:
            # Let the dashboard's first requests finish before the disk work starts.
            if delay and self._stop.wait(delay):
                return self.baseline
            for folder in self.monitored_roots():
                if self._stop.is_set():
                    break
                report = scan_folder(Path(folder), limit=BASELINE_FILES, pause=self.step_aside)
                files = [f for f in report.get("files", []) if not is_ignored(Path(str(f.get("path") or ""))) and not CANARY.is_decoy(str(f.get("path") or ""))]
                self.files_scanned += len(files)
                self.baseline["files"] += len(files)
                ACTIVITY.add(len(files), sum(1 for f in files if int(f["risk"]) >= 50))
                try:
                    WORKER.record_baseline(files)
                except Exception:
                    logger.exception("baseline observations failed")
                flagged = [f for f in files if int(f["risk"]) >= 50 and not PROTECTION.find_by_path(str(f.get("path")))]
                for item in flagged:
                    item["id"] = f"baseline:{uuid4()}"
                    item["operation"] = "found at start-up"
                    item["relative_path"] = _relative(str(item.get("path") or item["name"]), folder)
                if flagged:
                    created = self._record(flagged, source=f"Start-up scan of {folder}")
                    self.baseline["flagged"] += len(flagged)
                    for item in flagged:
                        self._add_feed(item, kind="scan", folder=folder, risk_event_id=created.get(item["id"]))
        finally:
            self.baseline["running"] = False
            self.baseline["finished_at"] = time.time()
        return self.baseline

    def stop(self) -> None:
        self._stop.set()
        self.sampler.stop()
        self._stop_observer()
        ACTIVITY.save()
        FILE_CHECKS.flush()

    def _start_observer(self) -> None:
        self._stop_observer()
        self.watching, self.errors = [], {}
        if not self.config.get("enabled", True):
            return
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            self.errors["watchdog"] = "The watchdog package is not installed."
            return
        from services.api.app.canary import CANARY

        monitor = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event):  # noqa: N802
                if not event.is_directory:
                    CANARY.notify(event.src_path)
                    monitor.enqueue(event.src_path, "created")

            def on_modified(self, event):  # noqa: N802
                if not event.is_directory:
                    CANARY.notify(event.src_path)
                    monitor.enqueue(event.src_path, "modified")

            def on_moved(self, event):  # noqa: N802
                if not event.is_directory:
                    CANARY.notify(event.src_path, event.dest_path)
                    monitor.enqueue(event.dest_path, "renamed")

            def on_deleted(self, event):  # noqa: N802
                if not event.is_directory:
                    CANARY.notify(event.src_path)

        observer = Observer()
        handler = Handler()
        for folder in self.config.get("folders", []):
            if not Path(folder).is_dir():
                self.errors[folder] = "Folder not found"
                continue
            try:
                observer.schedule(handler, folder, recursive=True)
                self.watching.append(folder)
            except Exception as exc:  # permission problems etc.
                self.errors[folder] = str(exc)
        observer.daemon = True
        observer.start()
        self._observer = observer
        logger.info("live protection watching %s", self.watching)

    def _stop_observer(self) -> None:
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                logger.exception("observer stop failed")
            self._observer = None

    def set_folders(self, folders: list[str], enabled: bool = True) -> dict[str, Any]:
        self.config = {"folders": folders, "enabled": enabled}
        save_config(self.config)
        self._start_observer()
        return self.status()

    # ---------------------------------------------------------------- events
    def enqueue(self, path: str, op: str) -> None:
        self.events_seen += 1
        self._changes.append((time.time(), path))
        self._queue.put((path, op))

    def step_aside(self) -> None:
        """Called by start-up scans and backups between two files: wait while live files need checking."""
        time.sleep(BACKGROUND_PAUSE_SECONDS)
        until = time.time() + 30
        while (self._pending or self._checking) and time.time() < until and not self._stop.is_set():
            time.sleep(0.1)

    def _touched(self, seconds: float) -> list[str]:
        """Different files changed in the last `seconds`."""
        cutoff = time.time() - seconds
        return list({path for at, path in list(self._changes) if at >= cutoff})

    def _take_events(self) -> None:
        """Move everything that is waiting into the list of files to check."""
        try:
            path, op = self._queue.get(timeout=0.1)
            for _ in range(5000):
                now = time.time()
                first, _last, before = self._pending.get(path, (now, now, op))
                self._pending[path] = (first, now, "renamed" if before == "renamed" else op)
                path, op = self._queue.get_nowait()
        except queue.Empty:
            pass

    def _due(self) -> list[tuple[str, str, bool]]:
        """Files to check now: (path, what happened, still changing). Renamed files first, then the oldest."""
        now = time.time()
        rush = len(self._pending) >= RUSH_FILES or len(self._touched(RUSH_WINDOW_SECONDS)) >= RUSH_FILES
        if rush:
            self.sampler.hurry()
        pause = RUSH_DEBOUNCE_SECONDS if rush else DEBOUNCE_SECONDS
        ready = [(op != "renamed", first, path, op, now - last < pause) for path, (first, last, op) in self._pending.items()
                 if now - last >= pause or now - first >= MAX_WAIT_SECONDS]
        ready.sort()
        due = [(path, op, busy) for _renamed, _first, path, op, busy in ready[:BATCH_FILES if self._handled or not rush else FIRST_LOOK_FILES]]
        for path, _op, _busy in due:
            self._pending.pop(path, None)
        return due

    def _work(self) -> None:
        while not self._stop.is_set():
            self._take_events()
            due = self._due()
            if not due:
                continue
            self._checking = True
            try:
                self.process_paths([(path, op) for path, op, _busy in due], busy={path for path, _op, busy in due if busy})
            except Exception:
                logger.exception("live scan batch failed")
            finally:
                self._checking = False

    # ---------------------------------------------------------------- who is doing this?
    def trust_process(self, proc: dict[str, Any]) -> None:
        """An administrator resumed this program: do not pause it again while it runs."""
        self._trusted.add((proc.get("pid"), proc.get("create_time")))

    def identify_writer(self, paths: list[str]) -> dict[str, Any] | None:
        if not paths:
            return None
        self.sampler.sample(check_commands=False)
        touched = self._touched(ATTACK_WINDOW_SECONDS)
        best = None
        for path in paths[:4]:
            found = self.sampler.attribute(path, touched=touched if best is None else None)  # the folder is judged once
            if found and (best is None or CONFIDENCE_ORDER[found["confidence"]] > CONFIDENCE_ORDER[best["confidence"]]):
                best = found
            if best and best["confidence"] == "high":
                break
        return best

    def _halt_writer(self, batch: list[dict[str, Any]]) -> None:
        """Deal with the program behind freshly damaged files before anything slower happens."""
        from services.api.app.protection import PAUSED, PROTECTION, QUARANTINE_RISK

        suspicious = [item for item in batch if int(item["risk"]) >= 25]
        if not suspicious:
            return
        damaged = [item for item in suspicious if int(item["risk"]) >= QUARANTINE_RISK and _is_scrambled(item) and PROTECTION._released_match(item) is None]
        now = time.time()
        self._damage.extend((now, str(item["path"])) for item in damaged)
        writer = self.identify_writer([str(item["path"]) for item in damaged or suspicious])
        for item in suspicious:
            item["process"] = writer
        if not writer or not damaged or PROTECTION.mode != "automatic":
            return
        key = (writer["pid"], writer["create_time"])
        if key in self._trusted:
            return
        action = self._handled.get(key)
        if action is None or action["status"] == "failed":
            recent = {path for at, path in self._damage if now - at <= ATTACK_WINDOW_SECONDS}
            if writer["confidence"] == "medium" or len(recent) < ATTACK_MIN_FILES:
                return
            action = PAUSED.pause(writer, f"{len(recent)} files were scrambled within {ATTACK_WINDOW_SECONDS} seconds. Evidence against this program: {writer['method']}.")
            self._handled[key] = action
            logger.warning("attack response: %s", action["detail"])
        for item in damaged:
            item["process_action"] = action

    def process_paths(self, items: list[tuple[str, str]], *, source: str = "Live protection", busy: set[str] = frozenset()) -> list[dict[str, Any]]:  # type: ignore[assignment]
        from engine.scanner import scan_path
        from services.api.app.canary import CANARY

        started = time.time()
        batch: list[dict[str, Any]] = []
        for raw, op in items:
            path = Path(raw)
            if is_ignored(path) or CANARY.is_decoy(path):  # decoys have their own check (canary.py)
                continue
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_LIVE_BYTES:
                    continue
            except OSError:
                continue
            result = scan_path(path)
            if result is None:
                continue
            if raw in busy and result.risk < 75:  # a half-written file always looks damaged: decide when it is finished
                self._pending.setdefault(raw, (time.time(), time.time(), op))
                continue
            self.files_scanned += 1
            item = result.to_dict()
            item["id"] = f"live:{uuid4()}"
            item["operation"] = op
            _compare_with_backup(path, item)
            if _is_scrambled(item):
                now = time.time()
                self._burst.append(now)
                while self._burst and now - self._burst[0] > BURST_WINDOW_SECONDS:
                    self._burst.popleft()
                if len(self._burst) >= BURST_MIN_FILES:
                    item["indicators"] = list(item["indicators"]) + [{
                        "id": "entropy_burst", "title": "Mass encryption burst",
                        "evidence": f"{len(self._burst)} encrypted-looking files changed in the last {BURST_WINDOW_SECONDS} s", "points": 25}]
                    item["risk"] = min(100, int(item["risk"]) + 25)
                    item["severity"] = _severity(int(item["risk"]))
            batch.append(item)
        if not batch:
            return []
        checked = time.time()
        try:
            self._halt_writer(batch)
        except Exception:
            logger.exception("could not deal with the writing program")
        if time.time() - started > 2:
            logger.warning("slow check: %d files took %.1f s, finding the program behind them %.1f s", len(batch), checked - started, time.time() - checked)
        self._backup([item for item in batch if int(item["risk"]) < 25])
        ACTIVITY.add(len(batch), sum(1 for item in batch if int(item["risk"]) >= 25))
        folder_of = {item["id"]: self._folder_for(item.get("path") or "") for item in batch}
        for item in batch:
            item["relative_path"] = _relative(item.get("path") or item["name"], folder_of[item["id"]])
        created = self._record(batch, source=source)
        for item in batch:
            self._add_feed(item, kind="file", folder=folder_of[item["id"]], risk_event_id=created.get(item["id"]))
        return batch

    def _backup(self, items: list[dict[str, Any]]) -> None:
        """Continuous protection: keep the latest clean version of every file that changes."""
        from services.api.app.backup import BACKUP

        stored = 0
        for item in items:
            try:
                path = Path(str(item["path"]))
                info = path.stat()
                if info.st_size != item["size"] or abs(info.st_mtime - float(item["modified_at"])) > 0.001:
                    continue  # changed again since it was found clean: the next check decides
                if BACKUP.backup_file(path, risk=int(item["risk"]), reason="live", save=False):
                    stored += 1
            except OSError:
                continue
            except Exception:
                logger.exception("live backup failed")
        if stored:
            self.backed_up += stored
            BACKUP.save()  # the list is large, so it is written once for all of them

    def _record(self, batch: list[dict[str, Any]], *, source: str) -> dict[str, str]:
        """Store observations; suspicious files become one grouped detection."""
        from services.api.app.standalone import WORKER

        burst = any(any(ind["id"] == "entropy_burst" for ind in item["indicators"]) for item in batch)
        try:
            ids = WORKER._process(batch, burst, source=source)
        except Exception:
            logger.exception("could not record live observations")
            return {}
        if not ids:
            return {}
        flagged = [item["id"] for item in batch if int(item["risk"]) >= 25]
        self.threats += len(flagged)
        return {item_id: str(ids[0]) for item_id in flagged}

    def _folder_for(self, path: str) -> str:
        norm = _norm(path)
        best = ""
        for folder in self.watching + [str(_watch_root())]:
            f = _norm(folder)
            if (norm == f or norm.startswith(f + "/")) and len(f) > len(best):
                best = folder
        return best

    def _add_feed(self, item: dict[str, Any], *, kind: str, folder: str = "", risk_event_id: str | None = None) -> None:
        entry = {
            "id": item.get("id") or f"{kind}:{uuid4()}",
            "at": time.time(),
            "kind": kind,
            "operation": item.get("operation") or "observed",
            "path": item.get("path"),
            "name": item.get("name"),
            "relative_path": item.get("relative_path") or item.get("name"),
            "folder": folder,
            "risk": int(item.get("risk") or 0),
            "probability": file_probability(int(item.get("risk") or 0)) if kind in ("file", "watch", "upload", "scan") else None,
            "severity": item.get("severity") or "low",
            "verdict": item.get("verdict") or "",
            "entropy": item.get("entropy"),
            "indicators": [ind["title"] for ind in item.get("indicators", [])],
            "process": item.get("process"),
            "risk_event_id": risk_event_id,
            "source": item.get("source_label"),
            "ml": item.get("ml"),
            "response": None,
        }
        if entry["risk"] >= 25 and entry["path"]:
            try:
                from services.api.app.protection import PROTECTION

                threat = PROTECTION.find_by_path(str(entry["path"]))
                if threat:
                    entry["response"] = {"threat_id": threat["id"], "state": threat["state"], "reason": threat["decision"]["reasons"][-1]}
            except Exception:
                logger.exception("could not attach the response decision")
        with self._lock:
            self.feed.appendleft(entry)
            self.last_event_at = entry["at"]
        if entry["kind"] in ("file", "watch", "upload", "scan", "decoy") and entry["path"]:
            try:
                FILE_CHECKS.add(entry)
            except Exception:
                logger.exception("could not record the file check")

    def note(self, item: dict[str, Any], *, kind: str, folder: str = "", risk_event_id: str | None = None) -> None:
        """Called by the watch-folder worker and uploads so every source shows in one feed."""
        self._add_feed(item, kind=kind, folder=folder, risk_event_id=risk_event_id)

    def _command_alert(self, hit: dict[str, Any]) -> None:
        from rdp_common.schemas.risk import ContributingSignal, RiskScore
        from services.api.app.standalone import WORKER, host_id

        risk = min(100, int(hit["points"]) + 20)
        score = RiskScore(
            host_id=host_id(),
            process_guid=f"{hit['pid']}:{hit['create_time']}",
            risk=risk,
            confidence=0.85,
            contributing_signals=[hit["signal"]],
            signal_details=[ContributingSignal(
                signal=hit["signal"], source="process", weight=float(hit["points"]),
                evidence=f"{hit['title']}: {hit['name']} (PID {hit['pid']}) ran `{hit['cmdline'][:200]}`",
                details={"pid": hit["pid"], "name": hit["name"], "cmdline": hit["cmdline"]},
            )],
            recommended_actions=[
                "Stop the process and isolate the computer: this command is a common step right before encryption",
                "Check which user account and parent process launched it",
            ],
            explanation=f"Live protection: suspicious system command by {hit['name']} (PID {hit['pid']}).",
            model_info=_writer_info(hit, "process that ran the command"),
        )
        created = WORKER.record_score(score, files=[])
        self.threats += 1
        self._add_feed({
            "id": f"proc:{uuid4()}", "operation": "process started", "name": hit["name"], "path": hit.get("exe"),
            "relative_path": hit["cmdline"][:160], "risk": risk, "severity": _severity(risk), "verdict": hit["title"],
            "indicators": [{"title": hit["title"]}], "process": {k: hit.get(k) for k in ("pid", "name", "exe", "create_time")},
        }, kind="process", risk_event_id=str(created) if created else None)

    def packet_finding(self, finding: Any) -> None:
        """A packet-capture rule fired (traffic rate or many ports): record it as a live network detection."""
        risk = int(getattr(finding, "risk_score", 0) or 0)
        if risk < 25:
            return
        threading.Thread(target=self._packet_alert, args=(finding, risk), name="rdp-packet-alert", daemon=True).start()

    def _packet_alert(self, finding: Any, risk: int) -> None:
        from rdp_common.schemas.risk import ContributingSignal, RiskScore
        from services.api.app.standalone import WORKER, host_id

        try:
            score = RiskScore(
                host_id=host_id(),
                risk=min(100, risk),
                confidence=0.7,
                contributing_signals=[f"packet_{finding.rule_id}"],
                signal_details=[ContributingSignal(
                    signal=f"packet_{finding.rule_id}", source="network", weight=float(risk),
                    evidence=f"{finding.explanation} {finding.evidence}".strip(),
                    details={"source_ip": finding.source_ip, "destination_ip": finding.destination_ip,
                             "destination_port": finding.destination_port, "protocol": finding.protocol,
                             "observed_count": finding.observed_count},
                )],
                recommended_actions=[finding.recommended_response] if finding.recommended_response else [],
                explanation=f"Live packet capture: {finding.explanation}",
            )
            created = WORKER.record_score(score, files=[])
            target = f"{finding.destination_ip or '?'}:{finding.destination_port or ''}".rstrip(":")
            self.threats += 1
            self._add_feed({
                "id": f"net:{finding.id}", "operation": "network traffic", "name": f"{finding.protocol} → {target}",
                "path": None, "relative_path": finding.evidence[:160], "risk": risk, "severity": _severity(risk),
                "verdict": finding.explanation, "indicators": [{"title": finding.rule_id.replace("_", " ")}],
            }, kind="network", risk_event_id=str(created) if created else None)
        except Exception:
            logger.exception("could not record the packet finding")

    # ---------------------------------------------------------------- on-demand scan
    def quick_scan(self, folder: str) -> dict[str, Any]:
        from engine.scanner import scan_folder

        resolved, problem = validate_folder(folder)
        if problem:
            raise ValueError(problem)
        report = scan_folder(Path(resolved))
        from services.api.app.canary import CANARY

        # The platform's own stores (backups, quarantine) and the decoys are not somebody's files.
        files = [f for f in report.get("files", []) if not is_ignored(Path(str(f.get("path") or ""))) and not CANARY.is_decoy(str(f.get("path") or ""))]
        flagged = [f for f in files if int(f["risk"]) >= 25]
        ACTIVITY.add(len(files), len(flagged))
        for item in flagged:
            item["id"] = f"scan:{uuid4()}"
            item["operation"] = "on-demand scan"
        created = self._record(flagged, source=f"On-demand scan of {resolved}") if flagged else {}
        for item in flagged:
            self._add_feed(item, kind="scan", folder=resolved, risk_event_id=created.get(item["id"]))
        summary = dict(report.get("summary", {}))
        return {"folder": resolved, "summary": summary, "truncated": report.get("truncated", False),
                "flagged": [{k: f.get(k) for k in ("name", "relative_path", "risk", "severity", "verdict")} for f in flagged[:50]]}

    # ---------------------------------------------------------------- status
    def status(self) -> dict[str, Any]:
        watch = str(_watch_root())
        folders = [{"path": f, "watching": f in self.watching, "error": self.errors.get(f), "kind": "real-time"}
                   for f in self.config.get("folders", [])]
        folders.append({"path": watch, "watching": True, "error": None, "kind": "watch folder (scanned every few seconds)"})
        return {
            "running": bool(self._observer is not None and self._worker and self._worker.is_alive()),
            "enabled": self.config.get("enabled", True),
            "folders": folders,
            "events_seen": self.events_seen,
            "files_scanned": self.files_scanned,
            "threats": self.threats,
            "last_event_at": self.last_event_at,
            "started_at": self.started_at,
            "process_sampler": {
                "running": self.sampler.running,
                "processes": self.sampler.processes,
                "last_sample": self.sampler.last_sample,
                "sample_ms": self.sampler.sample_ms,
                "commands_flagged": self.sampler.commands_flagged,
                "command_rules": len(SUSPICIOUS_COMMANDS),
            },
            "errors": self.errors,
            "waiting": len(self._pending),
            "baseline": self.baseline,
            "files_backed_up": self.backed_up,
            "suggested_folders": default_folders(),
        }

    def feed_since(self, since: float = 0.0, limit: int = 200, min_risk: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            items = [item for item in self.feed if item["at"] > since and item["risk"] >= min_risk]
        return items[:limit]


def file_probability(risk: int) -> float | None:
    """The calibrated probability shown next to a file's risk score (extra information; no decision uses it)."""
    try:
        from engine.ml.calibration import probability_for

        return probability_for(risk)
    except Exception:
        logger.exception("risk calibration unavailable")
        return None


def _severity(risk: int) -> str:
    return "critical" if risk >= 75 else "high" if risk >= 50 else "medium" if risk >= 25 else "low"


def _relative(path: str, folder: str) -> str:
    if folder:
        try:
            return os.path.relpath(path, folder)
        except ValueError:
            pass
    return Path(path).name


def _watch_root() -> Path:
    from services.api.app.api_scanner import watch_root

    return watch_root()


def writer_is_guess(proc: dict[str, Any] | None) -> bool:
    """Only the busiest writer at that moment, not a program that was recognised."""
    return "guess" in str((proc or {}).get("method") or "") or (proc or {}).get("confidence") == "medium"


def writer_advice(proc: dict[str, Any], *, when: str = "") -> str:
    """The recommended step about the program. A guess is never turned into the instruction to stop something."""
    label = f"{proc.get('name')} (PID {proc.get('pid')})"
    if writer_is_guess(proc):
        return f"Check which program changed the files: not known for sure. {label} was writing the most at that moment, which can be a coincidence"
    return f"Stop {label}: {proc.get('method') or 'identified'}{when}"


def _writer_info(proc: dict[str, Any], method: str) -> dict[str, str]:
    return {
        "writer_pid": str(proc.get("pid")),
        "writer_name": str(proc.get("name") or ""),
        "writer_exe": str(proc.get("exe") or ""),
        "writer_create_time": repr(float(proc.get("create_time") or 0.0)),
        "writer_attribution": str(proc.get("method") or method),
    }


LIVE = LiveMonitor()
