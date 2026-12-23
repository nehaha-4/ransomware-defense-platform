"""Quick scanner endpoints: scan an uploaded file or the watch folder.

These work with only the API process running (no PostgreSQL, Redis or
monitoring workers), which makes them suitable for live demonstrations.
Uploaded bytes are analysed in memory and never written to disk.
"""

from __future__ import annotations

import logging
from collections import deque
from uuid import uuid4
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from engine.scanner import scan_bytes, scan_folder
from services.api.app.settings import get_settings

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/scanner", tags=["scanner"])

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
_history: deque[dict[str, object]] = deque(maxlen=100)


def watch_root() -> Path:
    """First configured watch path, resolved against the project root."""
    settings = get_settings()
    configured = settings.monitoring.filesystem.watch_paths or ["data/watch"]
    path = Path(configured[0])
    if not path.is_absolute():
        project_root = Path(settings.config_dir).resolve().parent if settings.config_dir else Path.cwd()
        path = project_root / path
    return path.resolve()


@router.post("/file")
async def scan_uploaded_file(request: Request, filename: str = Query(..., min_length=1, max_length=255)) -> dict[str, object]:
    """Scan raw file bytes sent as the request body (Content-Type: application/octet-stream)."""
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than the 50 MB scan limit.")
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="File is larger than the 50 MB scan limit.")
    result = scan_bytes(filename, bytes(data)).to_dict()
    result["source"] = "upload"
    # Each upload is its own observation, even when the same sample is scanned twice.
    result["id"] = f"upload:{uuid4()}"
    user = getattr(request.state, "user", None) or {}
    uploader = str(user.get("sub")) if isinstance(user, dict) and user.get("sub") else None
    result["uploaded_by"] = uploader
    from services.api.app.live_monitor import file_probability

    result["probability"] = file_probability(int(result["risk"]))  # type: ignore[call-overload]
    result["recorded"] = False
    result["risk_event_id"] = None
    from services.api.app.standalone import WORKER, is_standalone

    if is_standalone():
        try:
            event_id = await run_in_threadpool(WORKER.record_upload, result, uploader)
            result["recorded"] = True
            result["risk_event_id"] = str(event_id) if event_id else None
        except Exception:  # scanning must still answer if the database is unavailable
            logger.exception("could not record the uploaded file %s", filename)
    _history.appendleft(result)
    return result


@router.get("/history")
def scan_history() -> dict[str, object]:
    return {"items": list(_history)}


@router.get("/watch")
def scan_watch_folder() -> dict[str, object]:
    """Scan the watch folder (default data/watch). Unchanged files are served from a cache."""
    return scan_folder(watch_root())


SIMULATION_PREFIX = "SAFE_SCANNER_DEMO_"
SIMULATION_MARKER = "_SAFE_SCANNER_DEMO_MARKER.txt"


def _require_local(request: Request) -> None:
    client = request.client
    host = (client.host if client else "") or ""
    if host in {"testclient", "localhost"}:
        return
    import ipaddress

    try:
        if ipaddress.ip_address(host.split("%", 1)[0]).is_loopback:
            return
    except ValueError:
        pass
    raise HTTPException(status_code=403, detail="Simulation controls are only available from this computer.")


@router.post("/simulate")
def run_safe_simulation(request: Request, files: int = Query(8, ge=1, le=40)) -> dict[str, object]:
    """Create harmless random-byte files with ransomware-style names inside the watch folder.

    Nothing existing is touched: a new marked sub-folder is created and only
    files inside it are written. Remove it with DELETE /api/scanner/simulate.
    """
    import os
    import time

    _require_local(request)
    root = watch_root()
    root.mkdir(parents=True, exist_ok=True)
    folder = root / f"{SIMULATION_PREFIX}{time.strftime('%Y%m%d_%H%M%S')}"
    folder.mkdir(exist_ok=False)
    (folder / SIMULATION_MARKER).write_text(
        "Created by the Ransomware Defense Platform safe simulation. Harmless random bytes; no encryption.\n",
        encoding="utf-8",
    )
    names = ["invoice_2026", "payroll_q3", "thesis_final", "budget", "contract_signed", "photos_index",
             "client_list", "meeting_notes"]
    created = []
    for index in range(files):
        base = names[index % len(names)] + (f"_{index // len(names)}" if index >= len(names) else "")
        target = folder / f"{base}.docx.locked"
        with target.open("xb") as handle:
            handle.write(os.urandom(64 * 1024))
        created.append(target.name)
    note = folder / "HOW_TO_DECRYPT_FILES.txt"
    note.write_text(
        "TRAINING SIMULATION - NOT REAL.\nYour files have been encrypted. To decrypt your files pay in bitcoin "
        "using the Tor Browser. (This text exists only to exercise the ransom-note detector.)\n",
        encoding="utf-8",
    )
    created.append(note.name)
    return {"folder": str(folder), "files_created": created}


@router.delete("/simulate")
def cleanup_safe_simulation(request: Request) -> dict[str, object]:
    """Delete only folders created by /simulate (they carry the marker file)."""
    import shutil

    _require_local(request)
    root = watch_root()
    removed = []
    if root.exists():
        for child in root.iterdir():
            if child.is_dir() and child.name.startswith(SIMULATION_PREFIX) and (child / SIMULATION_MARKER).exists():
                shutil.rmtree(child)
                removed.append(child.name)
    return {"removed": removed}
