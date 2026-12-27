#!/usr/bin/env python3
"""One-click launcher for the Ransomware Defense Platform.

Starts ONE process that contains the API, the built dashboard, a SQLite
database and the background folder detector, then opens the browser.
No PostgreSQL, Redis, Docker or separate frontend server is needed.

    python run.py            # http://127.0.0.1:8000
    python run.py --port 9000 --no-browser
    python run.py --background   # no window: keeps running, restarts itself (start.bat uses this)
    python run.py --stop         # ends a background run (stop.bat uses this)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / "packages")]


def ensure_frontend() -> None:
    dist = ROOT / "frontend" / "dist" / "index.html"
    if dist.exists():
        return
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm:
        print("! The dashboard is not built and Node.js is not installed.")
        print("  Install Node.js LTS from https://nodejs.org, then run start.bat again.")
        sys.exit(1)
    print("Building the dashboard (first run only, about a minute)...")
    subprocess.run([npm, "install", "--no-audit", "--no-fund"], cwd=ROOT / "frontend", check=True)
    subprocess.run([npm, "run", "build"], cwd=ROOT / "frontend", check=True)


def open_browser_when_ready(url: str) -> None:
    for _ in range(120):
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1):
                # A new address for every start, so the browser never shows an old saved copy of the dashboard.
                webbrowser.open(f"{url}/?v={int(time.time())}")
                return
        except Exception:
            time.sleep(0.5)


def running(port: int) -> dict | None:
    """What answers on this port: the platform's own health report, or None."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as answer:
            report = json.loads(answer.read())
            return report if report.get("service") == "api" else None
    except Exception:
        return None


def start_background(port: int, *, browser: bool) -> int:
    from engine.monitoring.net.packet_capture import is_elevated
    from services.api.app.background import data_dir, launch

    url = f"http://127.0.0.1:{port}"
    current = running(port)
    if current and not current.get("background"):
        print("\n  The platform is still running in an older window.")
        print("  Close that black window first, then double-click start.bat again.\n")
        return 1
    if current and not current.get("administrator") and is_elevated():
        # "Run as administrator" while a normal copy is running: replace it, or packet capture would stay blocked.
        print("\n  Restarting protection with administrator rights...")
        if stop(port) != 0:
            return 1
        current = None
    if current:
        print("\n  Protection is already running.")
    else:
        print("\n  Starting protection in the background...")
        launch(port)
        for _ in range(180):
            if running(port):
                break
            time.sleep(0.5)
        else:
            print(f"  It did not start. The reason is at the end of {data_dir() / 'logs' / 'platform.log'}")
            return 1
    if browser:
        webbrowser.open(f"{url}/?v={int(time.time())}")
    print(f"  Dashboard:     {url}")
    print("  Admin login:   admin   / Admin@123")
    print("  User login:    analyst / User@123")
    print("\n  Protection stays on. You can close this window.")
    print("  To turn protection off, double-click stop.bat.\n")
    return 0


def stop(port: int) -> int:
    from services.api.app.background import request_stop, stop_file

    if not running(port):
        print("\n  Protection is not running.")
        return 0
    request_stop()
    for _ in range(40):
        time.sleep(0.5)
        if not running(port):
            # The supervisor removes the request as its last step. Starting again before that would cancel the stop.
            for _ in range(40):
                if not stop_file().exists():
                    break
                time.sleep(0.5)
            print("\n  Protection is OFF. Double-click start.bat to turn it on again.")
            return 0
    stop_file().unlink(missing_ok=True)
    print("\n  It is still running in a window of its own. Close that window to stop it.")
    return 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the Ransomware Defense Platform (one window).")
    parser.add_argument("--port", type=int, default=int(os.environ.get("RDP_PORT", "8000")))
    parser.add_argument("--host", default=os.environ.get("RDP_HOST", "127.0.0.1"))
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--background", action="store_true", help="start without a window and return")
    parser.add_argument("--supervise", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--stop", action="store_true", help="stop a background run")
    args = parser.parse_args()

    data = Path(os.environ.get("RDP_DATA_DIR", ROOT / "data"))
    for folder in ("watch", "models", "quarantine", "logs", "recovery"):
        (data / folder).mkdir(parents=True, exist_ok=True)

    os.chdir(ROOT)
    os.environ.setdefault("RDP_STANDALONE", "1")
    os.environ.setdefault("RDP_AUTH_REQUIRED", "1")
    os.environ.setdefault("RDP_CONFIG_DIR", str(ROOT / "config"))
    os.environ.setdefault("RDP_DATA_DIR", str(data))
    os.environ.setdefault("DATABASE_URL", f"sqlite:///{(data / 'rdp.db').as_posix()}")
    os.environ.setdefault("RDP_FS_WATCH_PATH", str(data / "watch"))
    os.environ.setdefault("PYTHONPATH", os.pathsep.join([str(ROOT), str(ROOT / "packages")]))

    if args.stop:
        sys.exit(stop(args.port))
    if args.supervise:
        from services.api.app.background import supervise

        supervise(args.port)
        return
    os.environ["RDP_PORT"] = str(args.port)

    ensure_frontend()
    if args.background:
        sys.exit(start_background(args.port, browser=not args.no_browser))

    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '') else args.host}:{args.port}"
    line = "=" * 64
    print(f"\n{line}\n  Ransomware Defense Platform is starting\n{line}")
    print(f"  Open:          {url}")
    print("  Admin login:   admin   / Admin@123")
    print("  User login:    analyst / User@123")
    print(f"  Watch folder:  {data / 'watch'}")
    print("  Drop files into the watch folder (or use Live Scanner) to see detections.")
    print(f"  Stop:          close this window or press Ctrl+C\n{line}\n")

    if not args.no_browser:
        threading.Thread(target=open_browser_when_ready, args=(url,), daemon=True).start()

    import uvicorn

    server = uvicorn.Server(uvicorn.Config("services.api.app.main:app", host=args.host, port=args.port, log_level="warning",
                                           timeout_graceful_shutdown=3))
    if os.environ.get("RDP_BACKGROUND") == "1":
        from services.api.app.background import exit_on_request

        threading.Thread(target=exit_on_request, args=(server,), daemon=True).start()
    server.run()
    if not server.started:
        sys.exit(1)


if __name__ == "__main__":
    main()
