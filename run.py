#!/usr/bin/env python3
"""One-click launcher for the Ransomware Defense Platform.

Starts ONE process that contains the API, the built dashboard, a SQLite
database and the background folder detector, then opens the browser.
No PostgreSQL, Redis, Docker or separate frontend server is needed.

    python run.py            # http://127.0.0.1:8000
    python run.py --port 9000 --no-browser
"""

from __future__ import annotations

import argparse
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the Ransomware Defense Platform (one window).")
    parser.add_argument("--port", type=int, default=int(os.environ.get("RDP_PORT", "8000")))
    parser.add_argument("--host", default=os.environ.get("RDP_HOST", "127.0.0.1"))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    data = ROOT / "data"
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

    ensure_frontend()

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

    uvicorn.run("services.api.app.main:app", host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
