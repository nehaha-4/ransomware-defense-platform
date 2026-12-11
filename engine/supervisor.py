"""Start and stop the application processes this command owns.

The pid file lists only processes started here. Shutdown signals those pids
when their command line still matches the expected role. Processes that were
already running are not recorded and are not stopped.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import psutil

from rdp_common.settings import AppConfig, load_config

PID_PATH = Path(__file__).resolve().parents[1] / "data" / "run" / "rdp-owned-pids.json"

ROLES: dict[str, tuple[str, ...]] = {
    "api": ("-m", "uvicorn", "services.api.app.main:app", "--host", "127.0.0.1", "--port", "8000"),
    "detection": ("-m", "engine.detection.runner"),
    "filesystem": ("-m", "engine.monitoring.fs"),
    "host": ("-m", "engine.monitoring.host"),
    "network": ("-m", "engine.monitoring.net"),
}

MARKERS = {
    "api": "services.api.app.main",
    "detection": "engine.detection.runner",
    "filesystem": "engine.monitoring.fs",
    "host": "engine.monitoring.host",
    "network": "engine.monitoring.net",
}


def roles_for(config: AppConfig) -> list[str]:
    selected = ["api", "detection"]
    if config.monitoring.filesystem.enabled:
        selected.append("filesystem")
    if config.monitoring.host.enabled:
        selected.append("host")
    if config.monitoring.network.enabled:
        selected.append("network")
    return selected


def _redis_open(url: str) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 6379
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _read(pid_path: Path) -> list[dict[str, object]]:
    if not pid_path.is_file():
        return []
    payload = json.loads(pid_path.read_text(encoding="utf-8"))
    entries = payload.get("pids", [])
    return [item for item in entries if isinstance(item, dict)]


def _write(pid_path: Path, entries: list[dict[str, object]]) -> None:
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    pid_path.write_text(json.dumps({"pids": entries}, indent=2), encoding="utf-8")


def _running(list_processes) -> dict[str, int]:
    found: dict[str, int] = {}
    for proc in list_processes():
        command = " ".join(str(part) for part in (proc.get("cmdline") or []))
        for role, marker in MARKERS.items():
            if marker in command and role not in found:
                found[role] = int(proc["pid"])
    return found


def start(
    config: AppConfig,
    *,
    pid_path: Path = PID_PATH,
    python: str = sys.executable,
    popen=subprocess.Popen,
    list_processes=None,
    redis_open=None,
) -> dict[str, object]:
    """Start enabled roles that are not already running. Does not stop anything."""

    if redis_open is None:
        redis_open = _redis_open
    if not redis_open(config.redis_url):
        raise RuntimeError(f"Redis is not accepting connections at {config.redis_url}. This command does not start it.")
    if not config.hmac_secret:
        raise RuntimeError("RDP_ENVELOPE_HMAC_SECRET is empty.")
    if list_processes is None:
        list_processes = lambda: [
            {"pid": proc.info["pid"], "cmdline": proc.info.get("cmdline") or []}
            for proc in psutil.process_iter(["pid", "cmdline"])
        ]
    already = _running(list_processes)
    owned = {str(item.get("role")): int(item["pid"]) for item in _read(pid_path) if item.get("pid") is not None}
    entries = [item for item in _read(pid_path) if str(item.get("role")) in already]
    started: list[str] = []
    left_alone: list[int] = []
    for role in roles_for(config):
        if role in already:
            if role not in owned:
                left_alone.append(already[role])
            continue
        proc = popen([python, *ROLES[role]])
        entries.append({"pid": int(proc.pid), "role": role})
        started.append(role)
    _write(pid_path, entries)
    return {"started": started, "left_running": left_alone, "pid_file": str(pid_path)}


def stop(pid_path: Path = PID_PATH, *, lookup=None) -> dict[str, object]:
    """Terminate only pids recorded by start whose command line still matches."""

    if lookup is None:
        def lookup(pid: int):
            try:
                return psutil.Process(pid)
            except psutil.Error:
                return None

    stopped: list[int] = []
    skipped: list[int] = []
    for entry in _read(pid_path):
        pid = int(entry["pid"])
        role = str(entry.get("role"))
        proc = lookup(pid)
        if proc is None:
            continue
        try:
            command = " ".join(proc.cmdline())
        except (psutil.Error, OSError):
            skipped.append(pid)
            continue
        if MARKERS.get(role, "") not in command:
            skipped.append(pid)
            continue
        proc.terminate()
        stopped.append(pid)
    if pid_path.is_file():
        pid_path.unlink()
    return {"stopped": stopped, "skipped": skipped}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Start or stop application-owned RDP processes.")
    parser.add_argument("command", choices=("start", "stop"))
    args = parser.parse_args(argv)
    if args.command == "stop":
        print(json.dumps(stop()))
        return 0
    try:
        print(json.dumps(start(load_config())))
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
