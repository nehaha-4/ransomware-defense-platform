#!/usr/bin/env python3
"""
Safe combined demo for ransomware-final.

Creates harmless filesystem activity under data/watch, then optionally runs
the project's existing synthetic high-risk fixture. No encryption, propagation,
or network activity is performed.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WATCH_ROOT = ROOT / "data" / "watch"
PREFIX = "SAFE_WANNACRY_HIGH_DEMO_"
FIXTURE = ROOT / "scripts" / "create_high_risk_fixture.py"
FILE_COUNT = 24
BYTES_PER_FILE = 512 * 1024
PAUSE = 0.04
RENAME_RETRIES = 12
RENAME_RETRY_DELAY = 0.25


def rename_with_retry(source: Path, target: Path) -> bool:
    """Retry transient Windows sharing violations; never overwrite a target."""
    for attempt in range(1, RENAME_RETRIES + 1):
        if target.exists():
            print(f"SKIP rename; target already exists: {target.name}")
            return False
        try:
            source.rename(target)
            return True
        except PermissionError as exc:
            if attempt == RENAME_RETRIES:
                print(
                    f"WARNING: Could not rename {source.name} after "
                    f"{RENAME_RETRIES} attempts ({exc}). Leaving it in place."
                )
                return False
            time.sleep(RENAME_RETRY_DELAY)
        except OSError as exc:
            print(f"WARNING: Could not rename {source.name}: {exc}. Leaving it in place.")
            return False
    return False


def create_real_filesystem_activity() -> Path:
    WATCH_ROOT.mkdir(parents=True, exist_ok=True)
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    demo_dir = WATCH_ROOT / f"{PREFIX}{run_id}"
    demo_dir.mkdir(exist_ok=False)

    marker = {
        "marker": "SAFE_WANNACRY_HIGH_DEMO_CREATED_BY_THIS_SCRIPT",
        "run_id": run_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": FILE_COUNT,
        "bytes_per_file": BYTES_PER_FILE,
        "note": "Harmless random data; no encryption, propagation, or network activity."
    }
    (demo_dir / "_SAFE_DEMO_MARKER.json").write_text(
        json.dumps(marker, indent=2), encoding="utf-8"
    )

    created: list[Path] = []
    for i in range(FILE_COUNT):
        p = demo_dir / f"sample_{i:02d}.demo"
        with p.open("xb") as f:
            f.write(os.urandom(BYTES_PER_FILE))
            f.flush()
            os.fsync(f.fileno())
        created.append(p)
        time.sleep(PAUSE)

    renames = []
    failed_renames = []
    for p in created:
        target = p.with_name(p.name + ".wannacry-demo")
        if rename_with_retry(p, target):
            renames.append({"from": p.name, "to": target.name})
        else:
            failed_renames.append(p.name)
        time.sleep(PAUSE)

    report = {
        "type": "safe filesystem simulation; not WannaCry",
        "directory": str(demo_dir),
        "files_created": len(created),
        "files_renamed": len(renames),
        "rename_failures_due_to_locks_or_conflicts": failed_renames,
        "bytes_written": FILE_COUNT * BYTES_PER_FILE,
        "network_activity": "none",
        "existing_files_touched": False,
        "renames": renames,
    }
    (demo_dir / "_SAFE_DEMO_REPORT.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    return demo_dir


def run_existing_high_risk_fixture() -> int:
    if not FIXTURE.is_file():
        print(f"\nCould not find existing fixture: {FIXTURE}")
        print("Filesystem activity was created, but the high-risk fixture was skipped.")
        return 2

    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT), str(ROOT / "packages"), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)
    env.setdefault("RDP_ENVELOPE_HMAC_SECRET", "change-me-in-development")

    print("\nRunning the project's existing high-risk test fixture...")
    print("The fixture submits synthetic high-risk signals; it does not create real network attacks.")
    result = subprocess.run([sys.executable, str(FIXTURE)], cwd=ROOT, env=env)
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--filesystem-only", action="store_true",
        help="create safe filesystem events without running the synthetic fixture"
    )
    args = parser.parse_args()

    if not (ROOT / "scripts").is_dir():
        print(f"ERROR: expected project scripts folder at {ROOT / 'scripts'}")
        print("Place this script in your project's scripts folder before running it.")
        return 2

    print(f"Project root: {ROOT}")
    print("Creating harmless filesystem activity in data/watch...")
    create_real_filesystem_activity()

    if args.filesystem_only:
        print("\nFilesystem-only mode: synthetic fixture was not run.")
        print("A score of 100 is not guaranteed from filesystem events alone.")
        return 0

    return run_existing_high_risk_fixture()


if __name__ == "__main__":
    raise SystemExit(main())
