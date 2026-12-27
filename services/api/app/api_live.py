"""Live protection: real-time folder monitoring feed, automatic response and the admin threat queue."""

from __future__ import annotations

import os
import threading
import time
from typing import Literal

import psutil

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from services.api.app.live_monitor import LIVE, validate_folder, writer_is_guess
from services.api.app.protection import MODES, PAUSED, PROTECTION

router = APIRouter(tags=["live protection"])


class FolderUpdate(BaseModel):
    folders: list[str] = Field(default_factory=list, max_length=12)
    enabled: bool = True


class ScanRequest(BaseModel):
    folder: str = Field(min_length=1, max_length=1024)


class ModeUpdate(BaseModel):
    mode: Literal["automatic", "manual", "simulate"]


def _user(request: Request) -> str:
    claims = getattr(request.state, "user", None) or {}
    return str(claims.get("sub") or "operator")


@router.get("/api/live/status")
def live_status() -> dict[str, object]:
    status = LIVE.status()
    status["protection"] = {"mode": PROTECTION.mode, "modes": list(MODES), "counts": PROTECTION.counts()}
    return status


class AlwaysOn(BaseModel):
    autostart: bool


@router.get("/api/protection/always-on")
def always_on() -> dict[str, object]:
    """Does protection run without a window, and does it start with Windows?"""
    from services.api.app import background

    return background.status()


@router.put("/api/protection/always-on")
def set_always_on(body: AlwaysOn) -> dict[str, object]:
    from services.api.app import background

    try:
        background.set_autostart(body.autostart, int(os.environ.get("RDP_PORT", "8000")))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return background.status()


@router.get("/api/live/decoys")
def decoy_status() -> dict[str, object]:
    """The decoy (canary) files and whether anything touched them."""
    from services.api.app.canary import CANARY

    return CANARY.status()


@router.post("/api/live/decoys/{action}")
def decoy_action(action: Literal["place", "remove"]) -> dict[str, object]:
    from services.api.app.canary import CANARY

    if action == "remove":
        return CANARY.remove()
    folders = [f for f in LIVE.config.get("folders", []) if f in LIVE.watching]
    if not folders:
        raise HTTPException(status_code=409, detail="No folder is being watched. Add one in Settings first.")
    return CANARY.place(folders)


@router.get("/api/live/activity")
def live_activity() -> dict[str, object]:
    from services.api.app.live_monitor import ACTIVITY

    return ACTIVITY.series()


@router.get("/api/live/feed")
def live_feed(since: float = Query(0.0, ge=0), limit: int = Query(200, ge=1, le=500), min_risk: int = Query(0, ge=0, le=100)) -> dict[str, object]:
    items = [dict(item) for item in LIVE.feed_since(since, limit, min_risk)]
    current = {entry["id"]: entry for entry in PROTECTION.queue(None, 1000)}
    for item in items:
        response = item.get("response")
        threat = current.get(response["threat_id"]) if response else None
        if threat:
            item["response"] = {**response, "state": threat["state"]}
    return {"items": items}


@router.get("/api/live/file-checks")
def file_checks(limit: int = Query(200, ge=1, le=1000), condition: str | None = Query(None, pattern="^(safe|suspicious|ransomware)$"), q: str = Query("", max_length=200)) -> dict[str, object]:
    """Every real file checked on this PC with its condition (safe / suspicious / ransomware) and why."""
    from services.api.app.live_monitor import FILE_CHECKS

    result = FILE_CHECKS.query(limit, condition, q)
    current = {entry["id"]: entry for entry in PROTECTION.queue(None, 1000)}
    for item in result["items"]:
        response = item.get("response")
        threat = current.get(response["threat_id"]) if response else None
        if threat:
            item["response"] = {**response, "state": threat["state"]}
    return result


class _ProcessTable:
    """Live process list for the Host Monitoring page (cached for 2 s; CPU % needs two readings)."""

    def __init__(self) -> None:
        self._procs: dict[tuple[int, float], psutil.Process] = {}
        self._cache: dict[str, object] | None = None
        self._at = 0.0
        self._lock = threading.Lock()

    def read(self) -> dict[str, object]:
        with self._lock:
            if self._cache is not None and time.time() - self._at < 2.0:
                return self._cache
            self._cache = self._build()
            self._at = time.time()
            return self._cache

    def _build(self) -> dict[str, object]:
        sampler = LIVE.sampler
        writes = sampler.write_rates(10.0)
        writers: dict[int, dict[str, object]] = {}
        for item in list(LIVE.feed)[:300]:
            proc = item.get("process") or {}
            pid = proc.get("pid") if isinstance(proc, dict) else None
            if pid and int(item.get("risk") or 0) >= 50 and time.time() - float(item.get("at") or 0) < 3600:
                entry = {"name": item.get("name"), "risk": item.get("risk"), "guess": writer_is_guess(proc)}
                if int(pid) not in writers or (writers[int(pid)]["guess"] and not entry["guess"]):
                    writers[int(pid)] = entry
        cpus = psutil.cpu_count() or 1
        seen: set[tuple[int, float]] = set()
        rows: list[dict[str, object]] = []
        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            info = proc.info
            if info["pid"] == 0:  # "System Idle Process" is idle time, not a program
                continue
            key = (info["pid"], round(info.get("create_time") or 0.0, 2))
            seen.add(key)
            cached = self._procs.setdefault(key, proc)
            try:
                with cached.oneshot():
                    cpu = cached.cpu_percent(None) / cpus
                    mem = cached.memory_info().rss
                    threads = cached.num_threads()
                    status = cached.status()
                    try:
                        user = cached.username()
                    except (psutil.Error, OSError):
                        user = None
                    try:
                        exe = cached.exe()
                    except (psutil.Error, OSError):
                        exe = None
            except (psutil.Error, OSError):
                continue
            pid = info["pid"]
            flags: list[dict[str, str]] = []
            hit = sampler.flagged.get(pid)
            if hit:
                flags.append({"level": "high", "reason": f"Ran a ransomware-style command: {hit['title']}"})
            if pid in writers and writers[pid]["guess"]:
                flags.append({"level": "medium", "reason": f"Was writing the most when {writers[pid]['name']} changed. This can be a coincidence"})
            elif pid in writers:
                flags.append({"level": "high", "reason": f"Wrote {writers[pid]['name']} (risk {writers[pid]['risk']}) in the last hour"})
            written = writes.get(pid, 0)
            if written > 50 * 1024 * 1024:
                flags.append({"level": "medium", "reason": f"Heavy disk writing: {written // (1024 * 1024)} MB in 10 s"})
            level = "high" if any(f["level"] == "high" for f in flags) else "medium" if flags else "normal"
            rows.append({
                "pid": pid, "name": info.get("name") or "?", "user": (user or "").split("\\")[-1] or None,
                "cpu_percent": round(cpu, 1), "memory_bytes": mem, "threads": threads, "status": status,
                "write_bytes_10s": written, "started": info.get("create_time"), "exe": exe,
                "level": level, "flags": flags,
            })
        for key in [key for key in self._procs if key not in seen]:
            del self._procs[key]
        rows.sort(key=lambda row: ({"high": 0, "medium": 1, "normal": 2}[str(row["level"])], -float(row["cpu_percent"]), -int(row["memory_bytes"])))
        vm = psutil.virtual_memory()
        return {
            "items": rows,
            "summary": {
                "processes": len(rows), "suspicious": sum(1 for row in rows if row["level"] == "high"),
                "watch": sum(1 for row in rows if row["level"] == "medium"),
                "cpu_percent": psutil.cpu_percent(None), "memory_percent": vm.percent,
                "memory_used": vm.used, "memory_total": vm.total, "cpus": cpus,
                "commands_flagged": sampler.commands_flagged, "sampler_running": sampler.running,
            },
            "at": time.time(),
        }


_PROCESS_TABLE = _ProcessTable()


@router.get("/api/live/processes")
async def live_processes() -> dict[str, object]:
    """Every running process with PID, CPU %, memory, disk writes, user and a suspicious flag."""
    return await run_in_threadpool(_PROCESS_TABLE.read)


@router.put("/api/live/folders")
def update_folders(body: FolderUpdate) -> dict[str, object]:
    resolved: list[str] = []
    problems: list[str] = []
    for raw in body.folders:
        path, problem = validate_folder(raw)
        if problem:
            problems.append(problem)
        elif path and path not in resolved:
            resolved.append(path)
    if problems:
        raise HTTPException(status_code=422, detail=" ".join(problems))
    return LIVE.set_folders(resolved, body.enabled)


@router.post("/api/live/scan")
async def scan_folder_now(body: ScanRequest) -> dict[str, object]:
    try:
        return await run_in_threadpool(LIVE.quick_scan, body.folder)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/api/protection/queue")
def threat_queue(state: str | None = Query(None, max_length=32), limit: int = Query(200, ge=1, le=1000)) -> dict[str, object]:
    from services.api.app.backup import BACKUP

    items = [dict(item) for item in PROTECTION.queue(state, limit)]
    for item in items:
        copy = BACKUP.find_clean_copy(item["path"]) if item.get("path") and not str(item["path"]).startswith("upload://") else None
        item["backup"] = {"available": copy is not None, "original_path": copy["original_path"] if copy else None,
                          "backed_up_at": copy["backed_up_at"] if copy else None}
    return {"mode": PROTECTION.mode, "counts": PROTECTION.counts(), "items": items}


@router.get("/api/protection/paused")
def paused_programs() -> dict[str, object]:
    """Programs that live protection froze because they behaved like ransomware."""
    return {"items": PAUSED.items()}


@router.post("/api/protection/paused/{pid}/{action}")
def decide_paused(pid: int, action: Literal["resume", "stop"]) -> dict[str, object]:
    try:
        return {**PAUSED.decide(pid, action), "items": PAUSED.items()}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.put("/api/protection/mode")
def set_mode(body: ModeUpdate) -> dict[str, object]:
    return {"mode": PROTECTION.set_mode(body.mode)}


@router.post("/api/protection/threats/{threat_id}/{action}")
def act_on_threat(threat_id: str, action: Literal["hold", "release", "quarantine", "delete", "recover", "stop_process"], request: Request) -> dict[str, object]:
    try:
        return PROTECTION.act(threat_id, action, _user(request))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
